package webui

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jsenjoyer123/pigtunnelClient/linux/internal/engine"
	"github.com/jsenjoyer123/pigtunnelClient/linux/internal/logging"
	"github.com/jsenjoyer123/pigtunnelClient/linux/internal/store"
)

func TestWebUIRoutesAndParseAPI(t *testing.T) {
	dir := t.TempDir()
	st := store.New(dir)
	lg := logging.New(filepath.Join(dir, "client.log"), false)
	defer lg.Close()
	eng := engine.New(st, lg, "")
	s := New(eng, "127.0.0.1:0")

	// 1. GET /
	rec := httptest.NewRecorder()
	s.srv.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "PingTunnel Linux") {
		t.Fatalf("unexpected index response: code=%d", rec.Code)
	}

	// 2. GET /api/state
	rec = httptest.NewRecorder()
	s.srv.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/state", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"disconnected"`) {
		t.Fatalf("unexpected state response: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// 3. POST /api/parse
	body, _ := json.Marshal(map[string]string{"uri": "pingtunnel://203.0.113.10? lport=1080&mode=vpn&key=123456"})
	rec = httptest.NewRecorder()
	s.srv.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/parse", bytes.NewReader(body)))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"valid":true`) {
		t.Fatalf("unexpected parse response: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// 4. Reject foreign Origin
	req := httptest.NewRequest(http.MethodPost, "/api/disconnect", nil)
	req.Header.Set("Origin", "https://evil.example")
	rec = httptest.NewRecorder()
	s.srv.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for foreign origin, got %d", rec.Code)
	}
}
