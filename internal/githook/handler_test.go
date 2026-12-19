// Copyright 2026.

package githook

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	testPathID = "repo-abc"
	testSecret = "webhook-secret"
)

func testHandler(t *testing.T, debounce time.Duration) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	lookup := func(pathID string) (Route, bool) {
		if pathID != testPathID {
			return Route{}, false
		}
		return Route{
			Secret: []byte(testSecret),
			OnValid: func(id string) {
				calls.Add(1)
			},
		}, true
	}
	h := NewHandler(HandlerConfig{
		Lookup:   lookup,
		Debounce: debounce,
	})
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv, &calls
}

func postHook(t *testing.T, srv *httptest.Server, pathID string, body []byte, setHdr func(*http.Request)) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, srv.URL+"/hooks/"+pathID, bytes.NewReader(body))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	if setHdr != nil {
		setHdr(req)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	return resp
}

func hub256Sig(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func giteaHexSig(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

func standardWebhookSig(secret, id, ts string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(id + "." + ts + "."))
	_, _ = mac.Write(body)
	return "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func TestHandler_validHub256_triggersRefreshOnceOnBurst(t *testing.T) {
	srv, calls := testHandler(t, 50*time.Millisecond)
	body := []byte(`{"zen":"test"}`)

	const burst = 5
	var wg sync.WaitGroup
	var badStatus atomic.Int32
	for range burst {
		wg.Go(func() {
			req, err := http.NewRequest(http.MethodPost, srv.URL+"/hooks/"+testPathID, bytes.NewReader(body))
			if err != nil {
				badStatus.Add(1)
				return
			}
			req.Header.Set("X-Hub-Signature-256", hub256Sig(testSecret, body))
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				badStatus.Add(1)
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				badStatus.Add(1)
			}
		})
	}
	wg.Wait()
	if badStatus.Load() != 0 {
		t.Fatalf("burst hook requests: %d non-OK or failed", badStatus.Load())
	}

	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if calls.Load() == 1 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("OnValid called %d times, want 1", calls.Load())
}

func TestHandler_invalidSignature_noCallback(t *testing.T) {
	srv, calls := testHandler(t, 50*time.Millisecond)
	body := []byte(`{}`)

	resp := postHook(t, srv, testPathID, body, func(r *http.Request) {
		r.Header.Set("X-Hub-Signature-256", hub256Sig("wrong-secret", body))
	})
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status %d want 401", resp.StatusCode)
	}

	time.Sleep(100 * time.Millisecond)
	if calls.Load() != 0 {
		t.Fatalf("OnValid called %d times, want 0", calls.Load())
	}
}

func TestHandler_missingSignature_noCallback(t *testing.T) {
	srv, calls := testHandler(t, 50*time.Millisecond)
	resp := postHook(t, srv, testPathID, []byte("{}"), nil)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status %d want 401", resp.StatusCode)
	}
	time.Sleep(100 * time.Millisecond)
	if calls.Load() != 0 {
		t.Fatalf("OnValid called %d times, want 0", calls.Load())
	}
}

func TestHandler_unknownPathID_404(t *testing.T) {
	srv, calls := testHandler(t, 50*time.Millisecond)
	body := []byte("{}")
	resp := postHook(t, srv, "missing-id", body, func(r *http.Request) {
		r.Header.Set("X-Hub-Signature-256", hub256Sig(testSecret, body))
	})
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status %d want 404", resp.StatusCode)
	}
	if calls.Load() != 0 {
		t.Fatalf("OnValid should not run")
	}
}

func TestHandler_giteaSignature(t *testing.T) {
	srv, calls := testHandler(t, 50*time.Millisecond)
	body := []byte(`{"ref":"refs/heads/main"}`)
	resp := postHook(t, srv, testPathID, body, func(r *http.Request) {
		r.Header.Set("X-Gitea-Signature", giteaHexSig(testSecret, body))
	})
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d want 200", resp.StatusCode)
	}
	time.Sleep(100 * time.Millisecond)
	if calls.Load() != 1 {
		t.Fatalf("calls %d want 1", calls.Load())
	}
}

func TestHandler_gitlabToken(t *testing.T) {
	srv, calls := testHandler(t, 50*time.Millisecond)
	body := []byte(`{}`)
	resp := postHook(t, srv, testPathID, body, func(r *http.Request) {
		r.Header.Set("X-Gitlab-Token", testSecret)
	})
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d want 200", resp.StatusCode)
	}
	time.Sleep(100 * time.Millisecond)
	if calls.Load() != 1 {
		t.Fatalf("calls %d want 1", calls.Load())
	}
}

func TestHandler_standardWebhooks(t *testing.T) {
	srv, calls := testHandler(t, 50*time.Millisecond)
	body := []byte(`{"event":"push"}`)
	resp := postHook(t, srv, testPathID, body, func(r *http.Request) {
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		r.Header.Set("Webhook-Id", "msg_1")
		r.Header.Set("Webhook-Timestamp", ts)
		r.Header.Set("Webhook-Signature", "v1,bm90LWl0 "+standardWebhookSig(testSecret, "msg_1", ts, body))
	})
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d want 200", resp.StatusCode)
	}
	time.Sleep(100 * time.Millisecond)
	if calls.Load() != 1 {
		t.Fatalf("calls %d want 1", calls.Load())
	}
}
func TestHandler_oversizedBody_413_noCallback(t *testing.T) {
	srv, calls := testHandler(t, 50*time.Millisecond)
	body := bytes.Repeat([]byte("a"), maxBodyBytes+1)

	resp := postHook(t, srv, testPathID, body, func(r *http.Request) {
		r.Header.Set("X-Hub-Signature-256", hub256Sig(testSecret, body))
	})
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("status %d want 413", resp.StatusCode)
	}

	time.Sleep(100 * time.Millisecond)
	if calls.Load() != 0 {
		t.Fatalf("OnValid called %d times, want 0", calls.Load())
	}
}

// Vector from the Standard Webhooks / Svix documentation.
func TestVerifyStandardWebhook_specVector(t *testing.T) {
	secret := []byte("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw")
	body := []byte(`{"test": 2432232314}`)
	const id, ts = "msg_p5jXN8AQM9LWM0D4loKWxJek", "1614265330"
	const sig = "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE="
	at := time.Unix(1614265330, 0)
	if !verifyStandardWebhook(secret, body, id, ts, sig, at) {
		t.Fatal("spec vector should verify")
	}
	if verifyStandardWebhook(secret, body, id, ts, sig, at.Add(10*time.Minute)) {
		t.Fatal("stale timestamp must be rejected")
	}
	if verifyStandardWebhook(secret, []byte(`{"test": 1}`), id, ts, sig, at) {
		t.Fatal("tampered body must be rejected")
	}
}
