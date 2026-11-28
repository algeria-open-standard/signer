// Package localapi lets other software on this computer ask AOS Signer for a
// seal. It listens on 127.0.0.1 only, and nothing it offers signs without the
// person: a seal waits for an approval in the window, which shows who asks and
// whose file it is. No answer ever holds a private key. The contract is API.md.
package localapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/algeria-open-standard/signer/internal/aos"
	"github.com/algeria-open-standard/signer/internal/core"
)

// Server is the local API.
type Server struct {
	App  *core.App
	Port int

	mu      sync.Mutex
	running *http.Server
}

// Running says whether the API is listening.
func (s *Server) Running() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.running != nil
}

// Sync starts or stops the listener to follow the settings.
func (s *Server) Sync() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	want := s.App.APIOn()
	if want == (s.running != nil) {
		return nil
	}
	if !want {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = s.running.Shutdown(ctx)
		s.running = nil
		return nil
	}
	// the loopback address, never every interface: nothing outside this computer reaches it
	listener, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(s.Port)))
	if err != nil {
		return err
	}
	server := &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 5 * time.Second, MaxHeaderBytes: 16 << 10}
	s.running = server
	go func() { _ = server.Serve(listener) }()
	return nil
}

// Stop closes the listener.
func (s *Server) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running != nil {
		_ = s.running.Close()
		s.running = nil
	}
}

type caller struct {
	origin    string // empty for software that is not a browser
	requester core.Requester
	allowed   bool
}

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, status int, code string) {
	reply(w, status, map[string]string{"error": code})
}

// secureOrigin: a page served over https, or from this computer.
func secureOrigin(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.User != nil {
		return false
	}
	host := u.Hostname()
	return u.Scheme == "https" || (u.Scheme == "http" && (host == "localhost" || host == "127.0.0.1"))
}

// Handler is the API as a handler, for the listener and for tests.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/status", s.status)
	mux.HandleFunc("POST /v1/access", s.access)
	mux.HandleFunc("GET /v1/access/{id}", s.accessState)
	mux.HandleFunc("DELETE /v1/access/{id}", s.accessWithdraw)
	mux.HandleFunc("POST /v1/pair", s.pair)
	mux.HandleFunc("POST /v1/seals", s.seal)
	mux.HandleFunc("GET /v1/seals/{id}", s.sealState)
	mux.HandleFunc("DELETE /v1/seals/{id}", s.sealWithdraw)
	mux.HandleFunc("GET /v1/seals/{id}/file", s.sealFile)
	open := map[string]bool{"/v1/status": true, "/v1/access": true}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// a page of another site that was made to resolve to this computer is refused here: it names its own host
		if r.Host != fmt.Sprintf("127.0.0.1:%d", s.Port) && r.Host != fmt.Sprintf("localhost:%d", s.Port) {
			fail(w, http.StatusMisdirectedRequest, "host")
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		origin := r.Header.Get("Origin")
		who := caller{origin: origin}
		if origin != "" {
			w.Header().Add("Vary", "Origin")
			if !secureOrigin(origin) {
				fail(w, http.StatusForbidden, "origin")
				return
			}
			who.requester, who.allowed = s.App.Origin(origin)
			// an origin that is not allowed yet may learn that the tool is here and ask to be allowed, nothing more
			if who.allowed || open[r.URL.Path] || strings.HasPrefix(r.URL.Path, "/v1/access/") {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Access-Control-Expose-Headers", "Content-Disposition")
			}
		} else if tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
			who.requester, who.allowed = s.App.Software(tok)
		}
		if r.Method == http.MethodOptions {
			if origin == "" || w.Header().Get("Access-Control-Allow-Origin") == "" {
				fail(w, http.StatusForbidden, "origin")
				return
			}
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, X-AOS-Signer, X-AOS-Filename")
			w.Header().Set("Access-Control-Max-Age", "600")
			if r.Header.Get("Access-Control-Request-Private-Network") == "true" {
				w.Header().Set("Access-Control-Allow-Private-Network", "true")
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		// a header a form cannot send: a page must have passed the preflight to get here
		if (r.Method == http.MethodPost || r.Method == http.MethodDelete) && r.Header.Get("X-AOS-Signer") != "1" {
			fail(w, http.StatusBadRequest, "header")
			return
		}
		mux.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), callerKey{}, who)))
	})
}

type callerKey struct{}

func from(r *http.Request) caller { return r.Context().Value(callerKey{}).(caller) }

func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	who := from(r)
	out := map[string]any{"app": "AOS Signer", "version": core.Version, "api": 1, "allowed": who.allowed}
	if who.allowed {
		active := 0
		for _, k := range s.App.Store.Keys() {
			if k.ReplacedAt == "" {
				active++
			}
		}
		out["locked"], out["keys"] = !s.App.Store.Unlocked(), active
	}
	reply(w, http.StatusOK, out)
}

func (s *Server) access(w http.ResponseWriter, r *http.Request) {
	who := from(r)
	if who.origin == "" {
		fail(w, http.StatusBadRequest, "pair_instead")
		return
	}
	if who.allowed {
		reply(w, http.StatusOK, map[string]string{"status": "approved"})
		return
	}
	req, err := s.App.AskAccess(who.origin)
	if err != nil {
		fail(w, http.StatusTooManyRequests, "busy")
		return
	}
	reply(w, http.StatusAccepted, map[string]string{"id": req.ID, "status": req.Status})
}

func wait(r *http.Request) time.Duration {
	n, _ := strconv.Atoi(r.URL.Query().Get("wait"))
	if n < 0 {
		n = 0
	}
	if n > 30 {
		n = 30
	}
	return time.Duration(n) * time.Second
}

// asked gives the question of access this origin asked, and nothing of anyone else's.
func (s *Server) asked(w http.ResponseWriter, r *http.Request) *core.Request {
	who := from(r)
	req, err := s.App.Request(r.PathValue("id"))
	if err != nil || req.Kind != "access" || who.origin == "" || req.Requester != who.origin {
		fail(w, http.StatusNotFound, "not_found")
		return nil
	}
	return req
}

// withdraw takes a request back for the caller that made it, and says what state it is left in.
func (s *Server) withdraw(w http.ResponseWriter, req *core.Request) {
	status, withdrawn, err := s.App.Withdraw(req.ID)
	if err != nil {
		fail(w, http.StatusNotFound, "not_found")
		return
	}
	reply(w, http.StatusOK, map[string]any{"id": req.ID, "status": status, "withdrawn": withdrawn})
}

func (s *Server) accessWithdraw(w http.ResponseWriter, r *http.Request) {
	if req := s.asked(w, r); req != nil {
		s.withdraw(w, req)
	}
}

func (s *Server) sealWithdraw(w http.ResponseWriter, r *http.Request) {
	if req := s.mine(w, r); req != nil {
		s.withdraw(w, req)
	}
}

func (s *Server) accessState(w http.ResponseWriter, r *http.Request) {
	req := s.asked(w, r)
	if req == nil {
		return
	}
	if req.Status == "pending" {
		s.App.Wait(req.ID, wait(r))
		req, _ = s.App.Request(req.ID)
	}
	reply(w, http.StatusOK, map[string]string{"id": req.ID, "status": req.Status})
}

func (s *Server) pair(w http.ResponseWriter, r *http.Request) {
	// a browser is allowed by its origin, in the window; a code is for software that has none
	if from(r).origin != "" {
		fail(w, http.StatusForbidden, "origin")
		return
	}
	var body struct {
		Name string `json:"name"`
		Code string `json:"code"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<10)).Decode(&body); err != nil {
		fail(w, http.StatusBadRequest, "invalid")
		return
	}
	tok, err := s.App.Pair(body.Name, body.Code)
	if err != nil {
		fail(w, http.StatusForbidden, "code")
		return
	}
	reply(w, http.StatusOK, map[string]string{"token": tok})
}

func (s *Server) seal(w http.ResponseWriter, r *http.Request) {
	who := from(r)
	if !who.allowed {
		fail(w, http.StatusForbidden, "not_allowed")
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, core.MaxFile))
	if err != nil {
		fail(w, http.StatusRequestEntityTooLarge, "too_large")
		return
	}
	name, err := url.PathUnescape(r.Header.Get("X-AOS-Filename"))
	if err != nil || strings.TrimSpace(name) == "" {
		// no name given: the file is named after its format, which its first entry states
		name = "file"
		if opened, err := aos.Open(data); err == nil {
			name = "file." + opened.Format
		}
	}
	req, err := s.App.AskSeal(who.requester, name, data)
	switch {
	case errors.Is(err, core.ErrBusy):
		fail(w, http.StatusTooManyRequests, "busy")
		return
	case err != nil:
		fail(w, http.StatusBadRequest, "invalid")
		return
	}
	// what cannot be sealed is said at once: the person is not asked about it
	if !req.File.CanSeal {
		_ = s.App.Deny(req.ID)
		reply(w, http.StatusUnprocessableEntity, map[string]string{"error": "not_sealable", "reason": req.File.WhyNot})
		return
	}
	reply(w, http.StatusAccepted, map[string]string{"id": req.ID, "status": req.Status})
}

func (s *Server) mine(w http.ResponseWriter, r *http.Request) *core.Request {
	who := from(r)
	req, err := s.App.Request(r.PathValue("id"))
	if err != nil || req.Kind != "seal" || !who.allowed || req.Requester != who.requester.Name || req.From != who.requester.Kind {
		fail(w, http.StatusNotFound, "not_found")
		return nil
	}
	return req
}

func (s *Server) sealState(w http.ResponseWriter, r *http.Request) {
	req := s.mine(w, r)
	if req == nil {
		return
	}
	if req.Status == "pending" {
		s.App.Wait(req.ID, wait(r))
		req, _ = s.App.Request(req.ID)
	}
	out := map[string]any{"id": req.ID, "status": req.Status}
	// with which key it was sealed, and how its holder stands to the issuer of the file: nothing that the sealed file does not say itself
	if req.Status == "approved" && req.Seal != nil {
		out["seal"] = req.Seal
	}
	reply(w, http.StatusOK, out)
}

func (s *Server) sealFile(w http.ResponseWriter, r *http.Request) {
	req := s.mine(w, r)
	if req == nil {
		return
	}
	name, data, err := s.App.Result(req.ID, from(r).requester.ID)
	if err != nil {
		fail(w, http.StatusConflict, "not_ready")
		return
	}
	kind := "application/octet-stream"
	if req.File != nil && req.File.Report != nil && req.File.Report.Format != "" {
		kind = "application/vnd.aos." + req.File.Report.Format + "+zip"
	}
	w.Header().Set("Content-Type", kind)
	w.Header().Set("Content-Disposition", "attachment; filename*=UTF-8''"+url.PathEscape(name))
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(data)
}
