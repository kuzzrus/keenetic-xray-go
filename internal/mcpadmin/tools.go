package mcpadmin

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/kuzzrus/keenetic-xray-go/internal/atomicfile"
	"github.com/kuzzrus/keenetic-xray-go/internal/mcpstate"
)

func catalog() []toolSpec {
	var tools []toolSpec
	add := func(name, desc, required, optional string) {
		fields := map[string]string{}
		for _, k := range strings.Fields(required + " " + optional) {
			kind := "string"
			switch k {
			case "timeout", "offset":
				kind = "integer"
			case "commands":
				kind = "array"
			}
			fields[k] = kind
		}
		tools = append(tools, toolSpec{name, desc, fields, strings.Fields(required)})
	}
	const change = " Owner approval required. Supply rollback as an Entware shell script. Confirm within 120s after checking connectivity."
	add("diagnose", "Read one section: resources, connections, iptables, ipset, dns, tunnels, logs, xray, wireguard, proxy, routes, packages or services.", "section", "")
	add("shell", "Entware sh script on stdin. timeout in seconds (1–30)."+change, "script rollback", "timeout")
	add("cli", "KeeneticOS ndmc CLI commands on stdin, one per line."+change, "script rollback", "timeout")
	add("rci", "Send a JSON array of KeeneticOS RCI commands to local /rci/."+change, "commands rollback", "timeout")
	add("file_read", "Read a regular file in base64 chunks of up to 49152 bytes. Requires owner approval.", "path", "offset")
	add("file_write", "Atomic base64 upload, offset zero replaces, positive offset appends at exact size. Confirm each block. Max file 1 MiB.", "path data", "offset")
	add("backup", "Save a named copy of a regular file (up to 1 MiB). Use config.json for agent settings.", "path name", "")
	add("restore", "Restore a named backup to its original path, with automatic rollback.", "name", "")
	add("confirm", "Commit the pending change by transaction ID after verifying reachability.", "id", "")
	add("rollback", "Revert the pending change now.", "id", "")
	add("pending", "Check whether a change is waiting for confirmation.", "", "")
	return tools
}

// Fixed commands only. No untrusted arguments enter the diagnostic scripts.
var diagnostics = map[string]string{
	"resources":   "uptime; cat /proc/meminfo; df -k /opt",
	"connections": "netstat -nt",
	"iptables":    "iptables -S",
	"ipset":       "ipset list -name",
	"dns":         "nslookup example.org",
	"tunnels":     "ip -s link",
	"logs":        "tail -n 80 /opt/var/log/keenetic-xray/daemon.log",
	"xray":        "keenetic-xray status",
	"wireguard":   "keenetic-xray transport wg show",
	"proxy":       "keenetic-xray proxy0 show",
	"routes":      "ip route show; ip rule show",
	"packages":    "opkg list-installed",
	"services":    "ls /opt/etc/init.d",
}

type arguments struct {
	Script, Rollback, Path, Data, Name, ID, Section string
	Commands                                        json.RawMessage
	Offset, Timeout                                 int
}

func (s *server) approve(name string, raw []byte, binding string) error {
	hash := mcpstate.Hash(name + "\n" + string(raw))
	q, ok := s.dir.Pending()
	if ok && q.Binding == binding && q.Tool == name && q.Hash == hash {
		var approved mcpstate.Request
		if s.dir.Read("approved", &approved) == nil && approved == q {
			if os.Remove(s.dir.Path("request")) != nil {
				return errors.New("approval already used")
			}
			_ = os.Remove(s.dir.Path("approved"))
			return nil
		}
	} else {
		q = mcpstate.Request{ID: mcpstate.Token()[:22], Tool: name, Hash: hash, Binding: binding, Until: time.Now().Unix() + 180}
		if err := s.dir.Save("request", q); err != nil {
			return errors.New("approval unavailable")
		}
	}
	s.audit(name, "approval-required")
	return fmt.Errorf("owner approval required for %s. ID %s SHA-256 %s. Show owner exact arguments including rollback. On router: keenetic-xray mcp approve %s. Retry unchanged within 180 seconds", name, q.ID, q.Hash, q.ID)
}

func (s *server) call(ctx context.Context, name string, m map[string]json.RawMessage, binding string) (any, error) {
	raw, err := json.Marshal(m)
	var a arguments
	if err != nil || json.Unmarshal(raw, &a) != nil || a.Timeout < 0 || a.Timeout > 30 || a.Offset < 0 {
		return nil, errors.New("invalid arguments")
	}
	if a.Timeout == 0 {
		a.Timeout = 15
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(a.Timeout)*time.Second)
	defer cancel()
	var p transaction
	err = s.dir.Read("pending", &p)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("invalid recovery journal")
	}
	active := err == nil
	switch name {
	case "pending":
		return map[string]any{"pending": active, "until": p.Until, "rollbackAttempted": p.Attempted}, nil
	case "confirm", "rollback":
		if !active || a.ID == "" || p.ID != a.ID {
			return nil, errors.New("invalid transaction")
		}
		if name == "rollback" {
			return "reverted", s.revert(ctx, p)
		}
		if p.Attempted || time.Now().Unix() >= p.Until {
			return nil, errors.New("expired")
		}
		return "committed", os.Remove(s.dir.Path("pending"))
	case "diagnose":
		cmd, ok := diagnostics[a.Section]
		if !ok {
			return nil, errors.New("unknown section")
		}
		if a.Section == "logs" {
			if err := s.approve(name, raw, binding); err != nil {
				return nil, err
			}
		}
		return s.run(ctx, "sh", nil, cmd)
	}
	if active {
		return nil, errors.New("confirm or roll back the previous change first")
	}
	if err := s.approve(name, raw, binding); err != nil {
		return nil, err
	}
	p = transaction{ID: mcpstate.Token()[:22], Until: time.Now().Unix() + 120}
	var write []byte
	var mode os.FileMode
	switch name {
	case "file_read":
		f, err := regular(a.Path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		buf := make([]byte, maxChunk)
		n, err := f.ReadAt(buf, int64(a.Offset))
		if err != nil && err != io.EOF {
			return nil, errors.New("read failed")
		}
		return map[string]any{"data": buf[:n], "next": a.Offset + n, "eof": err == io.EOF}, nil
	case "backup", "restore", "file_write":
		var src snapshot
		if name == "backup" || name == "restore" {
			if !validName(a.Name) {
				return nil, errors.New("backup name must contain 1–32 ASCII letters or digits")
			}
			path := "backup-" + a.Name
			if name == "backup" {
				src, err = capture(a.Path)
				if err != nil || src.Missing {
					return nil, errors.New("cannot back up file")
				}
				return "saved", s.dir.Save(path, src)
			}
			if s.dir.Read(path, &src) != nil {
				return nil, errors.New("backup unavailable")
			}
			a.Path = src.Path
		}
		if strings.HasPrefix(filepath.Clean(a.Path)+string(os.PathSeparator), string(s.dir)+string(os.PathSeparator)) {
			return nil, errors.New("reserved location")
		}
		before, err := capture(a.Path)
		if err != nil {
			return nil, err
		}
		p.Before = &before
		write, mode = src.Data, src.Mode
		if name == "file_write" {
			block, e := base64.StdEncoding.DecodeString(a.Data)
			if e != nil || len(block) > maxChunk {
				return nil, errors.New("invalid or oversized base64")
			}
			write, mode = block, before.Mode
			if a.Offset > 0 {
				if a.Offset != len(before.Data) || a.Offset+len(block) > maxFile {
					return nil, errors.New("wrong offset or file too large")
				}
				write = append(append([]byte(nil), before.Data...), block...)
			}
		}
	case "cli", "rci", "shell":
		if strings.TrimSpace(a.Rollback) == "" || name != "rci" && strings.TrimSpace(a.Script) == "" {
			return nil, errors.New("missing script or rollback")
		}
		if name == "rci" && (len(a.Commands) == 0 || a.Commands[0] != '[') {
			return nil, errors.New("expected RCI array")
		}
		p.Undo = a.Rollback
		// Keep the actual router configuration as a separate recovery aid.
		rc, e := s.run(ctx, "ndmc", []string{"-c", "show running-config"}, "")
		if e != nil || rc.Code != 0 || rc.Truncated || rc.Stdout == "" {
			return nil, errors.New("cannot capture running-config")
		}
		if atomicfile.Write(s.dir.Path("running-config.bak"), []byte(rc.Stdout), 0600) != nil {
			return nil, errors.New("cannot save running-config")
		}
	default:
		return nil, errors.New("unsupported operation")
	}
	if s.dir.Save("pending", p) != nil {
		return nil, errors.New("cannot arm rollback")
	}
	var result any
	switch name {
	case "file_write", "restore":
		err = atomicfile.Write(a.Path, write, mode)
		result = len(write)
	case "rci":
		result, err = s.rci(ctx, a.Commands)
	default:
		program := "sh"
		if name == "cli" {
			program = "ndmc"
		}
		var out output
		out, err = s.run(ctx, program, nil, a.Script+"\n")
		result = out
	}
	if err != nil {
		return nil, fmt.Errorf("operation failed; rollback armed, transaction %s", p.ID)
	}
	return map[string]any{"transaction": p.ID, "confirmBefore": p.Until, "result": result}, nil
}
