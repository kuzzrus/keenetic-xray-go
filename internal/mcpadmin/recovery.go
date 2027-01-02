package mcpadmin

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/atomicfile"
)

const maxFile = 1 << 20

var validName = regexp.MustCompile("^[a-zA-Z0-9]{1,32}$").MatchString

type snapshot struct {
	Path    string
	Data    []byte
	Mode    os.FileMode
	Missing bool
}
type transaction struct {
	Attempted bool
	ID        string
	Until     int64
	Before    *snapshot
	Undo      string
}

func regular(path string) (*os.File, error) {
	fi, err := os.Lstat(path)
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || err != nil || !fi.Mode().IsRegular() {
		return nil, errors.New("expected absolute regular file path")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errors.New("open failed")
	}
	stat, err := f.Stat()
	if err != nil || !os.SameFile(fi, stat) {
		f.Close()
		return nil, errors.New("file changed")
	}
	return f, nil
}

func capture(path string) (snapshot, error) {
	b := snapshot{Path: path, Mode: 0600}
	if filepath.IsAbs(path) && filepath.Clean(path) == path {
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			b.Missing = true
			return b, nil
		}
	}
	f, e := regular(path)
	if e != nil {
		return b, e
	}
	defer f.Close()
	fi, e := f.Stat()
	if e != nil {
		return b, e
	}
	b.Mode = fi.Mode().Perm()
	b.Data, e = io.ReadAll(io.LimitReader(f, maxFile+1))
	if e != nil || len(b.Data) > maxFile {
		return b, errors.New("cannot snapshot file larger than 1 MiB")
	}
	return b, nil
}

func (s *server) revert(ctx context.Context, p transaction) error {
	// Arbitrary compensation is not idempotent. Persist the attempt
	// before starting it so crashes never cause an endless replay.
	p.Attempted = true
	if err := s.dir.Save("pending", p); err != nil {
		return errors.New("cannot record rollback attempt")
	}
	var err error
	if b := p.Before; b != nil {
		if b.Missing {
			err = os.Remove(b.Path)
			if errors.Is(err, os.ErrNotExist) {
				err = nil
			}
		} else {
			err = atomicfile.Write(b.Path, b.Data, b.Mode)
		}
	} else if p.Undo != "" {
		out, e := s.run(ctx, "sh", nil, p.Undo)
		if e != nil || out.Code != 0 {
			err = errors.New("compensation failed")
		}
	} else {
		return errors.New("invalid rollback record")
	}
	if err != nil {
		s.audit("rollback", "failed")
		return errors.New("rollback failed; check router locally")
	}
	s.audit("rollback", "done")
	return os.Remove(s.dir.Path("pending"))
}

// The supervised worker checks the same journal after process loss or
// cold boot. Never discard an unsuccessful rollback.
func (s *server) recoverExpired(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var p transaction
	err := s.dir.Read("pending", &p)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if p.Attempted || time.Now().Unix() < p.Until {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return s.revert(ctx, p)
}
