package netfetch

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"time"
)

// Bounds of Save and Get. Vars for the tests.
var (
	// wayLimit is what each way of the chain gets for the whole file.
	wayLimit = 3 * time.Minute
	// stallLimit is how long a download may go without a single byte.
	stallLimit = 30 * time.Second
)

// Save downloads rawURL into the file dest: what a script would use curl for. It
// goes through the ways of Client, but gives one up for whatever goes wrong on it
// and not only for a failure to connect: an error page (GitHub counts requests per
// address, and the tunnel has another one), or an answer that starts and stalls. A
// file that did not arrive whole is removed.
func Save(ctx context.Context, rawURL, dest string, maxBytes int64) error {
	f, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	err = download(ctx, rawURL, maxBytes, f, func() error {
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return err
		}
		return f.Truncate(0)
	})
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(dest)
	}
	return err
}

// Get is Save into memory.
func Get(ctx context.Context, rawURL string, maxBytes int64) ([]byte, error) {
	var b bytes.Buffer
	if err := download(ctx, rawURL, maxBytes, &b, func() error { b.Reset(); return nil }); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// download writes rawURL to w over the first way that delivers all of it. again
// takes back what the way before has written.
func download(ctx context.Context, rawURL string, maxBytes int64, w io.Writer, again func() error) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return err
	}
	var errs []error
	for _, s := range ways() {
		if len(errs) > 0 {
			if err := again(); err != nil {
				errs = append(errs, err)
				break
			}
		}
		err := downloadOver(ctx, s.rt, rawURL, maxBytes, w)
		if err == nil {
			if len(errs) > 0 && Logf != nil {
				Logf("netfetch: %s: напрямую не вышло (%v) — получилось %s", u.Host, errs[0], s.name)
			}
			return nil
		}
		errs = append(errs, fmt.Errorf("%s: %w", s.name, err))
		if ctx.Err() != nil {
			break
		}
	}
	return errors.Join(errs...)
}

func downloadOver(ctx context.Context, rt http.RoundTripper, rawURL string, maxBytes int64, w io.Writer) error {
	ctx, cancel := context.WithTimeout(ctx, wayLimit)
	defer cancel()
	ctx, stop := context.WithCancelCause(ctx)
	defer stop(nil)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	resp, err := (&http.Client{Transport: rt}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errors.New(resp.Status)
	}
	stall := time.AfterFunc(stallLimit, func() { stop(fmt.Errorf("за %s ни байта", stallLimit)) })
	defer stall.Stop()
	n, err := io.Copy(w, io.LimitReader(aliveReader{resp.Body, stall}, maxBytes+1))
	if err != nil {
		if cause := context.Cause(ctx); cause != nil {
			return cause // the reader itself only says "context canceled"
		}
		return err
	}
	if n > maxBytes {
		return fmt.Errorf("больше %d байт", maxBytes)
	}
	return nil
}

// aliveReader winds the stall timer up again with every read that brings anything.
type aliveReader struct {
	r     io.Reader
	stall *time.Timer
}

func (a aliveReader) Read(p []byte) (int, error) {
	n, err := a.r.Read(p)
	if n > 0 {
		a.stall.Reset(stallLimit)
	}
	return n, err
}
