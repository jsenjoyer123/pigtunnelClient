package logging

import (
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"sync"
	"time"
)

const (
	maxLogBytes = 2 * 1024 * 1024
	maxRingSize = 400
)

type Entry struct {
	Timestamp string `json:"timestamp"`
	Level     string `json:"level"`
	Source    string `json:"source"`
	Message   string `json:"message"`
}

// Logger writes formatted lines to an auto-flushed log file and keeps an
// in-memory ring buffer for live CLI/Web UI inspection.
type Logger struct {
	mu      sync.Mutex
	path    string
	file    *os.File
	ring    []Entry
	stdout  bool
	onEntry func(Entry)
}

func DefaultLogPath() string {
	if os.Geteuid() == 0 {
		if sudoUser := os.Getenv("SUDO_USER"); sudoUser != "" {
			if u, err := user.Lookup(sudoUser); err == nil && u.HomeDir != "" {
				return filepath.Join(u.HomeDir, ".local", "state", "pigtunnel", "client.log")
			}
			home := filepath.Join("/home", sudoUser)
			if info, err := os.Stat(home); err == nil && info.IsDir() {
				return filepath.Join(home, ".local", "state", "pigtunnel", "client.log")
			}
		}
		if pkUID := os.Getenv("PKEXEC_UID"); pkUID != "" {
			if u, err := user.LookupId(pkUID); err == nil && u.HomeDir != "" {
				return filepath.Join(u.HomeDir, ".local", "state", "pigtunnel", "client.log")
			}
		}
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".local", "state", "pigtunnel", "client.log")
	}
	return filepath.Join(os.TempDir(), "pigtunnel-client.log")
}

func New(logPath string, mirrorStdout bool) *Logger {
	if logPath == "" {
		logPath = DefaultLogPath()
	}
	l := &Logger{
		path:   logPath,
		ring:   make([]Entry, 0, maxRingSize),
		stdout: mirrorStdout,
	}
	l.openFileLocked()
	return l
}

func (l *Logger) Path() string {
	return l.path
}

func (l *Logger) SetCallback(fn func(Entry)) {
	l.mu.Lock()
	l.onEntry = fn
	l.mu.Unlock()
}

func (l *Logger) Write(source, level, msg string) {
	ts := time.Now().Format("2006-01-02 15:04:05.000")
	entry := Entry{
		Timestamp: ts,
		Level:     level,
		Source:    source,
		Message:   msg,
	}
	line := fmt.Sprintf("[%s] [%-5s] [%s] %s\n", ts, level, source, msg)

	l.mu.Lock()
	if len(l.ring) >= maxRingSize {
		copy(l.ring, l.ring[1:])
		l.ring[len(l.ring)-1] = entry
	} else {
		l.ring = append(l.ring, entry)
	}
	if l.file != nil {
		_, _ = l.file.WriteString(line)
	}
	cb := l.onEntry
	mirror := l.stdout
	l.mu.Unlock()

	if mirror {
		fmt.Print(line)
	}
	if cb != nil {
		cb(entry)
	}
}

func (l *Logger) Recent() []Entry {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]Entry, len(l.ring))
	copy(out, l.ring)
	return out
}

func (l *Logger) ClearMemory() {
	l.mu.Lock()
	l.ring = l.ring[:0]
	l.mu.Unlock()
}

func (l *Logger) Close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file != nil {
		_ = l.file.Close()
		l.file = nil
	}
}

func (l *Logger) openFileLocked() {
	dir := filepath.Dir(l.path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return
	}
	if info, err := os.Stat(l.path); err == nil && info.Size() > maxLogBytes {
		prev := filepath.Join(dir, "client.prev.log")
		_ = os.Rename(l.path, prev)
	}
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err == nil {
		l.file = f
	}
}
