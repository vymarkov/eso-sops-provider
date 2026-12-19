// Copyright 2026.

// Package githook serves verified Git host webhook callbacks.
package githook

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// maxBodyBytes caps webhook request bodies (GitHub itself caps payloads at 25 MiB;
// we only need the signature over a small push event).
const maxBodyBytes = 1 << 20

// Route holds webhook verification material and the refresh callback.
type Route struct {
	Secret  []byte
	OnValid func(pathID string)
}

// HandlerConfig wires the webhook HTTP handler.
type HandlerConfig struct {
	Lookup   func(pathID string) (Route, bool)
	Debounce time.Duration
}

// NewHandler returns an http.Handler for POST /hooks/{pathID}.
func NewHandler(cfg HandlerConfig) http.Handler {
	debounce := cfg.Debounce
	if debounce <= 0 {
		debounce = 2 * time.Second
	}
	h := &handler{
		lookup:   cfg.Lookup,
		debounce: debounce,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /hooks/{pathID}", h.postHook)
	return mux
}

type handler struct {
	lookup   func(pathID string) (Route, bool)
	debounce time.Duration

	mu      sync.Mutex
	pending map[string]*debounceState
}

type debounceState struct {
	timer *time.Timer
}

func (h *handler) postHook(w http.ResponseWriter, r *http.Request) {
	pathID := r.PathValue("pathID")
	route, ok := h.lookup(pathID)
	if !ok {
		http.NotFound(w, r)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			http.Error(w, "payload too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}

	if !verifySignature(route.Secret, body, r.Header) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	h.scheduleRefresh(pathID, route.OnValid)
	w.WriteHeader(http.StatusOK)
}

func (h *handler) scheduleRefresh(pathID string, onValid func(string)) {
	if onValid == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.pending == nil {
		h.pending = make(map[string]*debounceState)
	}
	st, ok := h.pending[pathID]
	if ok {
		st.timer.Reset(h.debounce)
		return
	}
	st = &debounceState{}
	st.timer = time.AfterFunc(h.debounce, func() {
		h.mu.Lock()
		delete(h.pending, pathID)
		h.mu.Unlock()
		onValid(pathID)
	})
	h.pending[pathID] = st
}

func verifySignature(secret, body []byte, hdr http.Header) bool {
	if len(secret) == 0 {
		return false
	}

	if v := hdr.Get("X-Hub-Signature-256"); v != "" {
		return verifyHub256(secret, body, v)
	}
	if v := hdr.Get("X-Gitea-Signature"); v != "" {
		return verifyHexHMAC(secret, body, v)
	}
	if v := hdr.Get("X-Forgejo-Signature"); v != "" {
		return verifyHexHMAC(secret, body, v)
	}
	if v := hdr.Get("X-Gitlab-Token"); v != "" {
		return subtle.ConstantTimeCompare([]byte(v), secret) == 1
	}
	if v := hdr.Get("Webhook-Signature"); v != "" {
		return verifyStandardWebhook(secret, body, v)
	}
	return false
}

func verifyHub256(secret, body []byte, headerVal string) bool {
	const prefix = "sha256="
	if !strings.HasPrefix(headerVal, prefix) {
		return false
	}
	wantHex := headerVal[len(prefix):]
	got := hmacSHA256Hex(secret, body)
	return subtle.ConstantTimeCompare([]byte(got), []byte(wantHex)) == 1
}

func verifyHexHMAC(secret, body []byte, wantHex string) bool {
	got := hmacSHA256Hex(secret, body)
	return subtle.ConstantTimeCompare([]byte(got), []byte(wantHex)) == 1
}

func verifyStandardWebhook(secret, body []byte, headerVal string) bool {
	parts := strings.SplitN(headerVal, ",", 2)
	if len(parts) != 2 || parts[0] != "v1" {
		return false
	}
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(body)
	got := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	return subtle.ConstantTimeCompare([]byte(got), []byte(parts[1])) == 1
}

func hmacSHA256Hex(secret, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}
