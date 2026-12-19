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
	"strconv"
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
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			http.Error(w, "payload too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}

	if !verifySignature(route.Secret, body, r.Header, time.Now()) {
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

func verifySignature(secret, body []byte, hdr http.Header, now time.Time) bool {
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
		return verifyStandardWebhook(secret, body, hdr.Get("Webhook-Id"), hdr.Get("Webhook-Timestamp"), v, now)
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

// standardWebhookTolerance bounds the age of a Standard Webhooks timestamp (replay window).
const standardWebhookTolerance = 5 * time.Minute

// verifyStandardWebhook checks a Standard Webhooks signature (GitLab signing tokens):
// HMAC-SHA256 over "{id}.{timestamp}.{body}" keyed by the base64 secret after "whsec_",
// with any of the space-separated "v1,<base64>" signatures accepted.
func verifyStandardWebhook(secret, body []byte, id, timestamp, headerVal string, now time.Time) bool {
	if id == "" || timestamp == "" {
		return false
	}
	ts, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil {
		return false
	}
	if d := now.Sub(time.Unix(ts, 0)); d > standardWebhookTolerance || d < -standardWebhookTolerance {
		return false
	}
	key := secret
	if s, ok := strings.CutPrefix(string(secret), "whsec_"); ok {
		key, err = base64.StdEncoding.DecodeString(s)
		if err != nil {
			return false
		}
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(id + "." + timestamp + "."))
	_, _ = mac.Write(body)
	want := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	for sig := range strings.FieldsSeq(headerVal) {
		v, b64, ok := strings.Cut(sig, ",")
		if ok && v == "v1" && subtle.ConstantTimeCompare([]byte(b64), []byte(want)) == 1 {
			return true
		}
	}
	return false
}

func hmacSHA256Hex(secret, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}
