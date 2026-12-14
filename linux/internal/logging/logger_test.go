package logging

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoggerWritesFileAndRing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "client.log")
	l := New(path, false)
	defer l.Close()

	l.Write("engine", "INFO", "hello linux tunnel")
	l.Write("probe", "WARN", "timeout test")

	recent := l.Recent()
	if len(recent) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(recent))
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "hello linux tunnel") || !strings.Contains(string(data), "timeout test") {
		t.Fatalf("log file missing lines: %s", string(data))
	}
}
