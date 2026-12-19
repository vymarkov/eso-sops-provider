// Copyright 2026.

package secretsapi

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"github.com/vymarkov/eso-sops-provider/internal/address"
	"github.com/vymarkov/eso-sops-provider/internal/authn"
	"github.com/vymarkov/eso-sops-provider/internal/authz"
	"github.com/vymarkov/eso-sops-provider/internal/snapshot"
)

// HandlerConfig wires dependencies for the secrets HTTP API.
type HandlerConfig struct {
	Store  *snapshot.Store
	AuthN  authn.Authenticator
	AuthZ  *authz.Authorizer
	Logger *slog.Logger
	Reg    prometheus.Registerer
}

// NewHandler returns an http.Handler serving GET /v1/secrets/{namespace}/{name}.
func NewHandler(cfg HandlerConfig) http.Handler {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	reg := cfg.Reg
	if reg == nil {
		reg = prometheus.DefaultRegisterer
	}

	counter := promauto.With(reg).NewCounterVec(prometheus.CounterOpts{
		Name: "eso_sops_provider_secrets_requests_total",
		Help: "Total secrets API requests by HTTP status code.",
	}, []string{"code"})

	h := &handler{
		store:  cfg.Store,
		authN:  cfg.AuthN,
		authZ:  cfg.AuthZ,
		logger: cfg.Logger,
		reqs:   counter,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/secrets/{namespace}/{name}", h.getSecret)
	return mux
}

type handler struct {
	store  *snapshot.Store
	authN  authn.Authenticator
	authZ  *authz.Authorizer
	logger *slog.Logger
	reqs   *prometheus.CounterVec
}

func (h *handler) getSecret(w http.ResponseWriter, r *http.Request) {
	ns, err := url.PathUnescape(r.PathValue("namespace"))
	if err != nil {
		h.finish(w, "", "", http.StatusBadRequest, "deny")
		return
	}
	name, err := url.PathUnescape(r.PathValue("name"))
	if err != nil {
		h.finish(w, "", "", http.StatusBadRequest, "deny")
		return
	}
	addr := address.FromParts(ns, name)
	addrStr := addr.String()

	rawToken, ok := bearerToken(r.Header.Get("Authorization"))
	if !ok {
		h.audit("", addrStr, "deny", http.StatusUnauthorized)
		h.inc(http.StatusUnauthorized)
		http.Error(w, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
		return
	}

	principal, err := h.authN.Authenticate(r.Context(), rawToken)
	if err != nil {
		h.audit("", addrStr, "deny", http.StatusUnauthorized)
		h.inc(http.StatusUnauthorized)
		http.Error(w, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
		return
	}
	principalStr := formatPrincipal(principal)

	data, repoID, err := h.store.GetClaim(addr)
	if err != nil {
		code := storeErrorStatus(err)
		// Missing or conflicting addresses look the same as forbidden ones to a
		// client that may not read them (no probing of other namespaces).
		if code != http.StatusServiceUnavailable && !h.authZ.MayRead(principal, addr) {
			code = http.StatusForbidden
		}
		h.audit(principalStr, addrStr, "deny", code)
		h.inc(code)
		http.Error(w, http.StatusText(code), code)
		return
	}

	if !h.authZ.Allow(principal, addr, repoID) {
		h.audit(principalStr, addrStr, "deny", http.StatusForbidden)
		h.inc(http.StatusForbidden)
		http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
		return
	}

	resp, err := secretResponseFromData(data)
	if err != nil {
		h.audit(principalStr, addrStr, "deny", http.StatusInternalServerError)
		h.inc(http.StatusInternalServerError)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}

	body, err := json.Marshal(resp)
	if err != nil {
		h.audit(principalStr, addrStr, "deny", http.StatusInternalServerError)
		h.inc(http.StatusInternalServerError)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(body); err != nil {
		return
	}
	h.audit(principalStr, addrStr, "allow", http.StatusOK)
	h.inc(http.StatusOK)
}

func (h *handler) finish(w http.ResponseWriter, principal, addrStr string, code int, decision string) {
	h.audit(principal, addrStr, decision, code)
	h.inc(code)
	http.Error(w, http.StatusText(code), code)
}

func (h *handler) audit(principal, addr, decision string, code int) {
	h.logger.Info("secrets access",
		slog.String("principal", principal),
		slog.String("address", addr),
		slog.String("decision", decision),
		slog.Int("code", code),
	)
}

func (h *handler) inc(code int) {
	h.reqs.WithLabelValues(statusLabel(code)).Inc()
}

func statusLabel(code int) string {
	return strconv.Itoa(code)
}

func storeErrorStatus(err error) int {
	switch {
	case errors.Is(err, snapshot.ErrNotReady):
		return http.StatusServiceUnavailable
	case errors.Is(err, snapshot.ErrNotFound):
		return http.StatusNotFound
	case errors.Is(err, snapshot.ErrConflict):
		return http.StatusConflict
	default:
		return http.StatusInternalServerError
	}
}

func bearerToken(authorization string) (string, bool) {
	const prefix = "Bearer "
	if !strings.HasPrefix(authorization, prefix) {
		return "", false
	}
	token := strings.TrimSpace(strings.TrimPrefix(authorization, prefix))
	if token == "" {
		return "", false
	}
	return token, true
}

func formatPrincipal(p authn.Principal) string {
	switch v := p.(type) {
	case authn.ServiceAccount:
		return "system:serviceaccount:" + v.Namespace + ":" + v.Name
	case authn.BearerClient:
		return "bearer:" + v.ID
	default:
		return ""
	}
}

func secretResponseFromData(data map[string][]byte) (SecretResponse, error) {
	out := SecretResponse{Data: make(map[string]string, len(data))}
	for k, v := range data {
		if !utf8.Valid(v) {
			return SecretResponse{}, errors.New("secret value is not valid UTF-8")
		}
		out.Data[k] = string(v)
	}
	return out, nil
}
