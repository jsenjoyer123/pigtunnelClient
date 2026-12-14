package webui

import (
	"context"
	_ "embed"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/jsenjoyer123/pigtunnelClient/linux/internal/engine"
	"github.com/jsenjoyer123/pigtunnelClient/linux/internal/uri"
)

//go:embed index.html
var indexHTML []byte

type Server struct {
	eng        *engine.Engine
	srv        *http.Server
	onShutdown func()
}

func New(eng *engine.Engine, addr string) *Server {
	return NewWithShutdown(eng, addr, nil)
}

func NewWithShutdown(eng *engine.Engine, addr string, onShutdown func()) *Server {
	if addr == "" {
		addr = "127.0.0.1:19080"
	}
	s := &Server{eng: eng, onShutdown: onShutdown}
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/api/state", s.handleState)
	mux.HandleFunc("/api/parse", s.handleParse)
	mux.HandleFunc("/api/connect", s.handleConnect)
	mux.HandleFunc("/api/disconnect", s.handleDisconnect)
	mux.HandleFunc("/api/shutdown", s.handleShutdown)
	mux.HandleFunc("/api/test", s.handleTest)
	mux.HandleFunc("/api/logs", s.handleLogs)

	s.srv = &http.Server{
		Addr:              addr,
		Handler:           localhostOnly(mux),
		ReadHeaderTimeout: 5 * time.Second,
	}
	return s
}

func (s *Server) ListenAndServe() error {
	return s.srv.ListenAndServe()
}

func (s *Server) Shutdown(ctx context.Context) error {
	return s.srv.Shutdown(ctx)
}

func localhostOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" && !strings.HasPrefix(origin, "http://127.0.0.1") && !strings.HasPrefix(origin, "http://localhost") {
			http.Error(w, "forbidden origin", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(indexHTML)
}

func (s *Server) handleState(w http.ResponseWriter, r *http.Request) {
	snap := s.eng.Snapshot()
	type stateResp struct {
		engine.Snapshot
		SavedURI string `json:"saved_uri,omitempty"`
	}
	resp := stateResp{Snapshot: snap}
	if snap.ProfileURI != "" {
		resp.SavedURI = snap.ProfileURI
	} else if saved, err := s.eng.Store().LoadLastProfile(); err == nil && saved != nil {
		resp.SavedURI = uri.ToURI(saved)
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleParse(w http.ResponseWriter, r *http.Request) {
	var body struct {
		URI string `json:"uri"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	p, err := uri.Parse(body.URI)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"valid": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"valid": true, "profile": p})
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		URI  string `json:"uri"`
		Mode string `json:"mode"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "некорректный JSON"})
		return
	}
	p, err := uri.Parse(body.URI)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	switch strings.ToLower(strings.TrimSpace(body.Mode)) {
	case "vpn":
		p.Mode = uri.ModeVPN
	case "system_proxy":
		p.Mode = uri.ModeSystemProxy
	case "proxy":
		p.Mode = uri.ModeProxy
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	if err := s.eng.Connect(ctx, p); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, s.eng.Snapshot())
}

func (s *Server) handleDisconnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.eng.Disconnect()
	writeJSON(w, http.StatusOK, s.eng.Snapshot())
}

func (s *Server) handleShutdown(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.eng.Disconnect()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	if s.onShutdown != nil {
		go func() {
			time.Sleep(150 * time.Millisecond)
			s.onShutdown()
		}()
	}
}

func (s *Server) handleTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	writeJSON(w, http.StatusOK, s.eng.TestTunnel(ctx))
}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.eng.Logger().Recent())
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
