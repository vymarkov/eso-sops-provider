/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	// Import all Kubernetes client auth plugins (e.g. Azure, GCP, OIDC, etc.)
	// to ensure that exec-entrypoint and run can make use of them.
	_ "k8s.io/client-go/plugin/pkg/client/auth"

	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	"k8s.io/client-go/kubernetes"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/certwatcher"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	"sigs.k8s.io/controller-runtime/pkg/metrics/filters"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/webhook"

	esosopsv1alpha1 "github.com/vymarkov/eso-sops-provider/api/v1alpha1"
	"github.com/vymarkov/eso-sops-provider/controllers"
	"github.com/vymarkov/eso-sops-provider/internal/authn"
	"github.com/vymarkov/eso-sops-provider/internal/authz"
	"github.com/vymarkov/eso-sops-provider/internal/forcesync"
	"github.com/vymarkov/eso-sops-provider/internal/githook"
	"github.com/vymarkov/eso-sops-provider/internal/secretsapi"
	"github.com/vymarkov/eso-sops-provider/internal/snapshot"
	// +kubebuilder:scaffold:imports
)

var (
	scheme   = runtime.NewScheme()
	setupLog = ctrl.Log.WithName("setup")
)

func init() {
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))
	utilruntime.Must(esosopsv1alpha1.AddToScheme(scheme))

	// +kubebuilder:scaffold:scheme
}

// nolint:gocyclo
func main() {
	var metricsAddr string
	var metricsCertPath, metricsCertName, metricsCertKey string
	var webhookCertPath, webhookCertName, webhookCertKey string
	var webhookPort int
	var enableLeaderElection bool
	var probeAddr string
	var secureMetrics bool
	var enableHTTP2 bool
	var tlsOpts []func(*tls.Config)
	var secretsAddr, gitWebhookAddr, secretsCertDir, secretsCertName, secretsCertKey string
	var secretsNamespace, bearerClientsFile string
	var httpPlain, forceSync bool
	flag.StringVar(&metricsAddr, "metrics-bind-address", "0", "The address the metrics endpoint binds to. "+
		"Use :8443 for HTTPS or :8080 for HTTP, or leave as 0 to disable the metrics service.")
	flag.StringVar(&probeAddr, "health-probe-bind-address", ":8081", "The address the probe endpoint binds to.")
	flag.BoolVar(&enableLeaderElection, "leader-elect", false,
		"Enable leader election for controller manager. "+
			"Enabling this will ensure there is only one active controller manager.")
	flag.BoolVar(&secureMetrics, "metrics-secure", true,
		"If set, the metrics endpoint is served securely via HTTPS. Use --metrics-secure=false to use HTTP instead.")
	flag.StringVar(&webhookCertPath, "webhook-cert-path", "", "The directory that contains the webhook certificate.")
	flag.StringVar(&webhookCertName, "webhook-cert-name", "tls.crt", "The name of the webhook certificate file.")
	flag.StringVar(&webhookCertKey, "webhook-cert-key", "tls.key", "The name of the webhook key file.")
	flag.IntVar(&webhookPort, "webhook-port", 9443, "Port the webhook server listens on. "+
		"Defaults to 9443. Set -1 to disable the webhook server.")
	flag.StringVar(&metricsCertPath, "metrics-cert-path", "",
		"The directory that contains the metrics server certificate.")
	flag.StringVar(&metricsCertName, "metrics-cert-name", "tls.crt", "The name of the metrics server certificate file.")
	flag.StringVar(&metricsCertKey, "metrics-cert-key", "tls.key", "The name of the metrics server key file.")
	flag.BoolVar(&enableHTTP2, "enable-http2", false,
		"If set, HTTP/2 will be enabled for the metrics and webhook servers")
	flag.StringVar(&secretsAddr, "secrets-addr", ":8443", "Address of the ESO secrets API listener.")
	flag.StringVar(&gitWebhookAddr, "git-webhook-addr", ":8080",
		"Address of the Git host webhook listener (plain HTTP). Empty, \"off\", or \"disabled\" skips the listener.")
	flag.StringVar(&secretsCertDir, "secrets-cert-dir", "", "Directory with the secrets API TLS certificate and key.")
	flag.StringVar(&secretsCertName, "secrets-cert-name", "tls.crt", "Secrets API certificate file name.")
	flag.StringVar(&secretsCertKey, "secrets-cert-key", "tls.key", "Secrets API key file name.")
	flag.BoolVar(&httpPlain, "http-plain", false,
		"Serve the secrets API over plain HTTP instead of TLS. Development only: tokens and secrets travel in clear text.")
	flag.BoolVar(&forceSync, "force-sync", true,
		"Annotate ExternalSecrets whose remoteRef.key changed so ESO refreshes them immediately.")
	flag.StringVar(&secretsNamespace, "secrets-namespace", envOr("POD_NAMESPACE", "eso-sops-provider-system"),
		"Namespace holding Secrets referenced by ClusterGitRepository objects.")
	flag.StringVar(&bearerClientsFile, "bearer-clients-file", "",
		`Optional JSON file: [{"clientID":"x","tokenHash":"<sha256 hex>"}]. Empty means TokenReview only.`)
	opts := zap.Options{
		Development: true,
	}
	opts.BindFlags(flag.CommandLine)
	flag.Parse()

	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&opts)))

	// if the enable-http2 flag is false (the default), http/2 should be disabled
	// due to its vulnerabilities. More specifically, disabling http/2 will
	// prevent from being vulnerable to the HTTP/2 Stream Cancellation and
	// Rapid Reset CVEs. For more information see:
	// - https://github.com/advisories/GHSA-qppj-fm5r-hxr3
	// - https://github.com/advisories/GHSA-4374-p667-p6c8
	disableHTTP2 := func(c *tls.Config) {
		setupLog.Info("Disabling HTTP/2")
		c.NextProtos = []string{"http/1.1"}
	}

	if !enableHTTP2 {
		tlsOpts = append(tlsOpts, disableHTTP2)
	}

	// Initial webhook TLS options
	webhookTLSOpts := tlsOpts
	webhookServerOptions := webhook.Options{
		TLSOpts: webhookTLSOpts,
		Port:    webhookPort,
	}

	if len(webhookCertPath) > 0 {
		setupLog.Info("Initializing webhook certificate watcher using provided certificates",
			"webhook-cert-path", webhookCertPath, "webhook-cert-name", webhookCertName, "webhook-cert-key", webhookCertKey)

		webhookServerOptions.CertDir = webhookCertPath
		webhookServerOptions.CertName = webhookCertName
		webhookServerOptions.KeyName = webhookCertKey
	}

	webhookServer := webhook.NewServer(webhookServerOptions)

	// Metrics endpoint is enabled in 'config/default/kustomization.yaml'. The Metrics options configure the server.
	// More info:
	// - https://pkg.go.dev/sigs.k8s.io/controller-runtime@v0.25.0/pkg/metrics/server
	// - https://book.kubebuilder.io/reference/metrics.html
	metricsServerOptions := metricsserver.Options{
		BindAddress:   metricsAddr,
		SecureServing: secureMetrics,
		TLSOpts:       tlsOpts,
	}

	if secureMetrics {
		// FilterProvider is used to protect the metrics endpoint with authn/authz.
		// These configurations ensure that only authorized users and service accounts
		// can access the metrics endpoint. The RBAC are configured in 'config/rbac/kustomization.yaml'. More info:
		// https://pkg.go.dev/sigs.k8s.io/controller-runtime@v0.25.0/pkg/metrics/filters#WithAuthenticationAndAuthorization
		metricsServerOptions.FilterProvider = filters.WithAuthenticationAndAuthorization
	}

	// If the certificate is not specified, controller-runtime will automatically
	// generate self-signed certificates for the metrics server. While convenient for development and testing,
	// this setup is not recommended for production.
	//
	// TODO(user): If you enable certManager, uncomment the following lines:
	// - [METRICS-WITH-CERTS] at config/default/kustomization.yaml to generate and use certificates
	// managed by cert-manager for the metrics server.
	// - [PROMETHEUS-WITH-CERTS] at config/prometheus/kustomization.yaml for TLS certification.
	if len(metricsCertPath) > 0 {
		setupLog.Info("Initializing metrics certificate watcher using provided certificates",
			"metrics-cert-path", metricsCertPath, "metrics-cert-name", metricsCertName, "metrics-cert-key", metricsCertKey)

		metricsServerOptions.CertDir = metricsCertPath
		metricsServerOptions.CertName = metricsCertName
		metricsServerOptions.KeyName = metricsCertKey
	}

	mgr, err := ctrl.NewManager(ctrl.GetConfigOrDie(), ctrl.Options{
		Scheme:                 scheme,
		Metrics:                metricsServerOptions,
		WebhookServer:          webhookServer,
		HealthProbeBindAddress: probeAddr,
		LeaderElection:         enableLeaderElection,
		LeaderElectionID:       "886cb50b.vymarkov.github.io",
		// LeaderElectionReleaseOnCancel defines if the leader should step down voluntarily
		// when the Manager ends. This requires the binary to immediately end when the
		// Manager is stopped, otherwise, this setting is unsafe. Setting this significantly
		// speeds up voluntary leader transitions as the new leader don't have to wait
		// LeaseDuration time first.
		//
		// In the default scaffold provided, the program ends immediately after
		// the manager stops, so would be fine to enable this option. However,
		// if you are doing or is intended to do any operation such as perform cleanups
		// after the manager stops then its usage might be unsafe.
		// LeaderElectionReleaseOnCancel: true,
	})
	if err != nil {
		setupLog.Error(err, "Failed to start manager")
		os.Exit(1)
	}

	restCfg := mgr.GetConfig()
	kube, err := kubernetes.NewForConfig(restCfg)
	if err != nil {
		setupLog.Error(err, "Failed to build kubernetes client")
		os.Exit(1)
	}
	bearer, err := loadBearerClients(bearerClientsFile)
	if err != nil {
		setupLog.Error(err, "Failed to load bearer clients")
		os.Exit(1)
	}

	store := snapshot.NewStore()
	authorizer, err := authz.NewAuthorizer()
	if err != nil {
		setupLog.Error(err, "Failed to build authorizer")
		os.Exit(1)
	}
	if err := mgr.AddReadyzCheck("readyz", func(*http.Request) error {
		if !store.Ready() {
			return errors.New("snapshot not ready: no repository has synced yet")
		}
		return nil
	}); err != nil {
		setupLog.Error(err, "Failed to set up ready check")
		os.Exit(1)
	}
	registry := controllers.NewWebhookRegistry()
	deps := controllers.Deps{
		Loader: controllers.GitLoader{}, Store: store, Registry: registry, Authorizer: authorizer,
	}
	if forceSync {
		deps.Annotator = &forcesync.Annotator{Client: mgr.GetClient()}
	}

	if err := controllers.NewClusterGitRepositoryReconciler(mgr.GetClient(), deps, secretsNamespace).
		SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "Failed to create controller", "controller", "ClusterGitRepository")
		os.Exit(1)
	}
	if err := controllers.NewGitRepositoryReconciler(mgr.GetClient(), deps).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "Failed to create controller", "controller", "GitRepository")
		os.Exit(1)
	}
	if err := (&controllers.AccessPolicyReconciler{Client: mgr.GetClient(), Authorizer: authorizer}).
		SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "Failed to create controller", "controller", "AccessPolicy")
		os.Exit(1)
	}

	secretsHandler := secretsapi.NewHandler(secretsapi.HandlerConfig{
		Store: store,
		AuthN: authn.Authenticator{Reviewer: &authn.K8sTokenReviewer{Client: kube}, Bearer: bearer},
		AuthZ: authorizer,
	})
	secretsSrv := &http.Server{Addr: secretsAddr, Handler: secretsHandler, ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 120 * time.Second}
	if !httpPlain {
		if secretsCertDir == "" {
			setupLog.Error(errors.New("--secrets-cert-dir is required"),
				"Secrets API needs TLS; use --http-plain for development only")
			os.Exit(1)
		}
		cw, err := certwatcher.New(
			filepath.Join(secretsCertDir, secretsCertName), filepath.Join(secretsCertDir, secretsCertKey))
		if err != nil {
			setupLog.Error(err, "Failed to load secrets API certificate")
			os.Exit(1)
		}
		secretsSrv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: cw.GetCertificate}
		for _, o := range tlsOpts {
			o(secretsSrv.TLSConfig)
		}
		if err := mgr.Add(manager.RunnableFunc(cw.Start)); err != nil {
			setupLog.Error(err, "Failed to add certificate watcher")
			os.Exit(1)
		}
	} else {
		setupLog.Info("WARNING: secrets API served over plain HTTP (--http-plain)")
	}
	if err := mgr.Add(httpRunnable("secrets-api", secretsSrv, !httpPlain)); err != nil {
		setupLog.Error(err, "Failed to add HTTP server", "server", "secrets-api")
		os.Exit(1)
	}
	if gitWebhookListenEnabled(gitWebhookAddr) {
		hookSrv := &http.Server{
			Addr:              gitWebhookAddr,
			Handler:           githook.NewHandler(githook.HandlerConfig{Lookup: registry.Lookup}),
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      30 * time.Second,
			IdleTimeout:       120 * time.Second,
		}
		if err := mgr.Add(httpRunnable("git-webhook", hookSrv, false)); err != nil {
			setupLog.Error(err, "Failed to add HTTP server", "server", "git-webhook")
			os.Exit(1)
		}
	} else {
		setupLog.Info("Git webhook listener disabled", "git-webhook-addr", gitWebhookAddr)
	}

	// +kubebuilder:scaffold:builder

	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		setupLog.Error(err, "Failed to set up health check")
		os.Exit(1)
	}
	// readyz is registered below, once the snapshot store exists.

	setupLog.Info("Starting manager")
	if err := mgr.Start(ctrl.SetupSignalHandler()); err != nil {
		setupLog.Error(err, "Failed to run manager")
		os.Exit(1)
	}
}

// envOr returns the environment variable key, or def when unset or empty.
func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// gitWebhookListenEnabled reports whether --git-webhook-addr should start the
// plain-HTTP Git webhook listener. Empty, "off", and "disabled" skip the listener.
func gitWebhookListenEnabled(addr string) bool {
	switch strings.ToLower(strings.TrimSpace(addr)) {
	case "", "off", "disabled":
		return false
	default:
		return true
	}
}

// loadBearerClients reads optional bearer client credentials (hashes only).
func loadBearerClients(path string) ([]authn.BearerClientCredential, error) {
	if path == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var in []struct {
		ClientID  string `json:"clientID"`
		TokenHash string `json:"tokenHash"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	out := make([]authn.BearerClientCredential, 0, len(in))
	for _, c := range in {
		out = append(out, authn.BearerClientCredential{ClientID: c.ClientID, TokenHash: strings.ToLower(c.TokenHash)})
	}
	return out, nil
}

// httpRunnable runs srv under the manager lifecycle; it serves on all replicas (no leader election).
func httpRunnable(name string, srv *http.Server, tlsOn bool) manager.Runnable {
	return &serverRunnable{name: name, srv: srv, tlsOn: tlsOn}
}

type serverRunnable struct {
	name  string
	srv   *http.Server
	tlsOn bool
}

func (s *serverRunnable) NeedLeaderElection() bool { return false }

func (s *serverRunnable) Start(ctx context.Context) error {
	errc := make(chan error, 1)
	go func() {
		setupLog.Info("Starting HTTP server", "server", s.name, "addr", s.srv.Addr, "tls", s.tlsOn)
		if s.tlsOn {
			errc <- s.srv.ListenAndServeTLS("", "")
		} else {
			errc <- s.srv.ListenAndServe()
		}
	}()
	select {
	case err := <-errc:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return s.srv.Shutdown(shutdownCtx)
	}
}
