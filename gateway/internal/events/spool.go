package events

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

var (
	spoolFile  int64 = 8 << 20   // a new file after this many bytes
	spoolTotal int64 = 256 << 20 // for all gateways that share the directory
)

// spool keeps events on disk while the broker is away. Gateways may share the
// directory. Each writes its own files and holds a lock on the open one, so
// files left behind by a gateway that is gone can be told apart and delivered.
type spool struct {
	dir  string
	file *os.File
	size int64
}

func newSpool(dir string) *spool { return &spool{dir: dir} }

func (s *spool) files() []string {
	// Names start with the time, so this is oldest first.
	found, _ := filepath.Glob(filepath.Join(s.dir, "*.jsonl"))
	return found
}

func (s *spool) append(list []Event) error {
	var data bytes.Buffer
	enc := json.NewEncoder(&data)
	for _, e := range list {
		if err := enc.Encode(e); err != nil {
			return err
		}
	}
	if s.file != nil && s.size > spoolFile {
		s.close()
	}
	if s.file == nil {
		if err := s.open(); err != nil {
			return err
		}
	}
	if s.used()+int64(data.Len()) > spoolTotal {
		return errors.New("the event directory is full")
	}
	n, err := s.file.Write(data.Bytes())
	s.size += int64(n)
	if err != nil {
		s.close() // a broken last line must not be continued
		return err
	}
	return s.file.Sync()
}

func (s *spool) used() (total int64) {
	for _, name := range s.files() {
		if info, err := os.Stat(name); err == nil {
			total += info.Size()
		}
	}
	return total
}

func (s *spool) open() error {
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	name := filepath.Join(s.dir, fmt.Sprintf("%020d-%d.jsonl", time.Now().UnixNano(), os.Getpid()))
	f, err := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) // #nosec G304 -- our own directory
	if err != nil {
		return err
	}
	if err := lock(f); err != nil {
		_ = f.Close()
		return err
	}
	s.file, s.size = f, 0
	return nil
}

func lock(f *os.File) error { return syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) }

func (s *spool) close() {
	if s.file != nil {
		_ = s.file.Close()
		s.file = nil
	}
}

// recover delivers all files that no gateway is writing. It reports false when
// the broker failed again; the file then stays, and some events arrive twice.
func (s *spool) recover(send func([]Event) []Event) bool {
	s.close()
	for _, name := range s.files() {
		ok, err := deliverFile(name, send)
		if err != nil {
			slog.Warn("saved events not read", "file", name, "error", err)
		} else if !ok {
			return false
		}
	}
	return true
}

func deliverFile(name string, send func([]Event) []Event) (bool, error) {
	f, err := os.Open(name) // #nosec G304 -- our own directory
	if errors.Is(err, os.ErrNotExist) {
		return true, nil // another gateway was faster
	}
	if err != nil {
		return true, err
	}
	defer f.Close()
	if lock(f) != nil {
		return true, nil // in use
	}
	if _, err := os.Stat(name); err != nil {
		return true, nil // delivered between opening and locking
	}
	data, err := os.ReadFile(name) // #nosec G304
	if err != nil {
		return true, err
	}
	var batch []Event
	count := 0
	for line := range bytes.Lines(data) {
		var e Event
		if err := json.Unmarshal(line, &e); err != nil {
			// A crash while writing can leave half a line at the end.
			lost.WithLabelValues("important", "damaged").Inc()
			continue
		}
		if batch = append(batch, e); len(batch) == batchSize {
			if len(send(batch)) > 0 {
				return false, nil
			}
			count, batch = count+len(batch), nil
		}
	}
	if len(batch) > 0 && len(send(batch)) > 0 {
		return false, nil
	}
	slog.Info("saved events delivered", "events", count+len(batch))
	return true, os.Remove(name)
}
