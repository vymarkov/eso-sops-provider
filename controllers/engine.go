// Copyright 2026.

// Package controllers reconciles Git repository and access policy CRs into the snapshot store.
package controllers

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"filippo.io/age"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/event"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	esosopsv1alpha1 "github.com/vymarkov/eso-sops-provider/api/v1alpha1"
	"github.com/vymarkov/eso-sops-provider/internal/address"
	"github.com/vymarkov/eso-sops-provider/internal/gitrepo"
	"github.com/vymarkov/eso-sops-provider/internal/snapshot"
	"github.com/vymarkov/eso-sops-provider/internal/sopssecret"
)

// Finalizer guards store cleanup on repository deletion.
const Finalizer = "eso-sops-provider.vymarkov.github.io/finalizer"

// Default keys inside referenced Secrets when SecretKeyRef.Key is empty.
const (
	DefaultGitTokenKey = "token"
	DefaultAgeKey      = "keys.txt"
	DefaultWebhookKey  = "secret"
)

const defaultPollInterval = time.Minute

// LoadInput is everything a Loader needs to fetch and decrypt one repository.
type LoadInput struct {
	Spec     esosopsv1alpha1.GitRepositoryCommonSpec
	Token    string
	AgeKeys  []byte
	NSFilter *string
}

// LoadResult is one loaded repository revision.
type LoadResult struct {
	Secrets map[address.Address]map[string][]byte
	// Sources names the file each address came from (used to keep the last good
	// version of a file that later fails to load).
	Sources map[address.Address]string
	Rev     string
}

// Loader syncs a repository and returns decrypted secrets (test seam). A
// sopssecret.FileErrors error comes with a usable partial result.
type Loader interface {
	Load(ctx context.Context, in LoadInput) (LoadResult, error)
}

// GitLoader is the production Loader: Git sync followed by SOPS decryption.
type GitLoader struct {
	Syncer interface {
		Sync(ctx context.Context, spec gitrepo.SyncSpec) (map[string][]byte, string, error)
	}
}

// Load implements Loader.
func (l GitLoader) Load(ctx context.Context, in LoadInput) (LoadResult, error) {
	syncer := l.Syncer
	if syncer == nil {
		syncer = &gitrepo.Syncer{}
	}
	path := gitrepo.NormalizePath(in.Spec.Path)
	files, rev, err := syncer.Sync(ctx, gitrepo.SyncSpec{
		URL: in.Spec.URL, Branch: in.Spec.Branch, Token: in.Token, Path: path,
	})
	if err != nil {
		return LoadResult{}, err
	}
	ids, err := age.ParseIdentities(bytes.NewReader(in.AgeKeys))
	if err != nil {
		return LoadResult{}, fmt.Errorf("parse age identities: %w", err)
	}
	secrets, src, err := sopssecret.LoadTree(files, ids, in.NSFilter)
	return LoadResult{Secrets: secrets, Sources: src, Rev: rev}, err
}

// Annotator refreshes ExternalSecrets for changed addresses (forcesync.Annotator satisfies it).
type Annotator interface {
	Annotate(ctx context.Context, changed map[address.Address]struct{}) error
}

// engine holds the state shared by both repository reconcilers.
type engine struct {
	client    client.Client
	loader    Loader
	store     *snapshot.Store
	registry  *WebhookRegistry
	annotator Annotator
	now       func() time.Time

	mu      sync.Mutex
	applied map[string]map[address.Address]string // repoID -> addr -> content hash
	// lastGood keeps, per repo, the templates of each file from its last good load,
	// so a file that breaks keeps serving its previous version.
	lastGood map[string]map[string]map[address.Address]map[string][]byte // repoID -> path -> addr -> data
}

func newEngine(c client.Client, l Loader, s *snapshot.Store, r *WebhookRegistry, a Annotator) *engine {
	return &engine{client: c, loader: l, store: s, registry: r, annotator: a, now: time.Now,
		applied:  map[string]map[address.Address]string{},
		lastGood: map[string]map[string]map[address.Address]map[string][]byte{}}
}

// target describes one repository CR for the shared reconcile pipeline.
type target struct {
	obj      client.Object
	spec     *esosopsv1alpha1.GitRepositoryCommonSpec
	status   *esosopsv1alpha1.RepositoryStatus
	repoID   string
	secretNS string
	nsFilter *string
	// wake enqueues this repo for reconciliation (webhook refresh).
	wake func()
}

// finalizeDelete applies removalPolicy and drops the finalizer. Never syncs.
func (e *engine) finalizeDelete(ctx context.Context, t target) error {
	if !controllerutil.ContainsFinalizer(t.obj, Finalizer) {
		return nil
	}
	e.store.RemoveRepo(t.repoID, t.spec.RemovalPolicy, t.spec.RemovalGracePeriod.Duration, e.now())
	e.registry.Remove(t.repoID)
	e.mu.Lock()
	prior := make(map[address.Address]struct{}, len(e.applied[t.repoID]))
	for a := range e.applied[t.repoID] {
		prior[a] = struct{}{}
	}
	delete(e.applied, t.repoID)
	delete(e.lastGood, t.repoID)
	e.mu.Unlock()
	// StopServing: addresses vanish now, so make ESO re-fetch and observe the 404.
	// Retain keeps serving, and StopServingAfter is still inside its grace period
	// (no refresh when the grace ends; ESO sees it on its next poll).
	if e.annotator != nil && len(prior) > 0 && t.spec.RemovalPolicy == esosopsv1alpha1.RemovalPolicyStopServing {
		if err := e.annotator.Annotate(ctx, prior); err != nil {
			logf.FromContext(ctx).Error(err, "force-sync on delete failed", "repo", t.repoID)
		}
	}
	controllerutil.RemoveFinalizer(t.obj, Finalizer)
	return client.IgnoreNotFound(e.client.Update(ctx, t.obj))
}

// sync runs one sync pass; the caller already ensured the finalizer and a live object.
// It returns the requeue delay.
func (e *engine) sync(ctx context.Context, t target) (time.Duration, error) {
	log := logf.FromContext(ctx)
	poll := t.spec.PollInterval.Duration
	if poll <= 0 {
		poll = defaultPollInterval
	}

	token, err := e.secretValue(ctx, t.secretNS, t.spec.GitTokenSecretRef, DefaultGitTokenKey)
	if err != nil {
		return poll, e.fail(ctx, t, fmt.Errorf("git token: %w", err))
	}
	ageKeys, err := e.secretValue(ctx, t.secretNS, t.spec.AgeKeySecretRef, DefaultAgeKey)
	if err != nil {
		return poll, e.fail(ctx, t, fmt.Errorf("age key: %w", err))
	}
	if wh := t.spec.Webhook; wh != nil {
		secret, err := e.secretValue(ctx, t.secretNS, wh.SecretRef, DefaultWebhookKey)
		if err != nil {
			e.registry.Remove(t.repoID)
			return poll, e.fail(ctx, t, fmt.Errorf("webhook secret: %w", err))
		}
		e.registry.Set(t.repoID, wh.PathID, []byte(secret), t.wake)
	} else {
		e.registry.Remove(t.repoID)
	}

	res, err := e.loader.Load(ctx, LoadInput{
		Spec: *t.spec, Token: token, AgeKeys: []byte(ageKeys), NSFilter: t.nsFilter,
	})
	var fileErrs sopssecret.FileErrors
	if err != nil && !errors.As(err, &fileErrs) {
		return poll, e.fail(ctx, t, err)
	}
	secrets, rev := e.keepLastGood(t.repoID, res, fileErrs), res.Rev
	if t.nsFilter != nil {
		// Defence in depth: a namespaced repo never serves other namespaces.
		for addr := range secrets {
			if addr.Namespace != *t.nsFilter {
				delete(secrets, addr)
			}
		}
	}

	if err := e.store.ReplaceRepo(t.repoID, secrets); err != nil {
		return poll, e.fail(ctx, t, err)
	}
	e.store.MarkReady()
	changed := e.diff(t.repoID, secrets)
	log.Info("repository synced", "repo", t.repoID, "revision", rev, "secrets", len(secrets), "changed", len(changed))

	if e.annotator != nil && len(changed) > 0 {
		if err := e.annotator.Annotate(ctx, changed); err != nil {
			log.Error(err, "force-sync failed", "repo", t.repoID)
		}
	}

	if len(fileErrs) > 0 {
		// Serving the good files plus the last good version of the broken ones.
		return poll, e.fail(ctx, t, fileErrs)
	}
	t.status.Ready = true
	t.status.LastSyncError = ""
	t.status.LastSyncTime = metav1.NewTime(e.now())
	return poll, e.client.Status().Update(ctx, t.obj)
}

// keepLastGood records each loaded file as last good and adds back the last
// good templates of files that failed this time. An address now served by
// another file wins over the stale copy.
func (e *engine) keepLastGood(
	repoID string, res LoadResult, failed sopssecret.FileErrors,
) map[address.Address]map[string][]byte {
	secrets := res.Secrets
	if secrets == nil {
		secrets = map[address.Address]map[string][]byte{}
	}
	byFile := map[string]map[address.Address]map[string][]byte{}
	for a, d := range secrets {
		p := res.Sources[a]
		if byFile[p] == nil {
			byFile[p] = map[address.Address]map[string][]byte{}
		}
		byFile[p][a] = d
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	prev := e.lastGood[repoID]
	for p := range failed {
		for a, d := range prev[p] {
			if _, taken := secrets[a]; !taken {
				secrets[a] = d
			}
		}
		if old, ok := prev[p]; ok {
			byFile[p] = old
		}
	}
	e.lastGood[repoID] = byFile
	return secrets
}

// fail records the error in status (keeping last-good snapshot) and returns the sync error
// so controller-runtime requeues with backoff.
func (e *engine) fail(ctx context.Context, t target, cause error) error {
	t.status.Ready = false
	t.status.LastSyncError = cause.Error()
	if err := e.client.Status().Update(ctx, t.obj); err != nil && !apierrors.IsNotFound(err) {
		logf.FromContext(ctx).Error(err, "update status")
	}
	return cause
}

func (e *engine) secretValue(
	ctx context.Context, ns string, ref esosopsv1alpha1.SecretKeyRef, defKey string,
) (string, error) {
	key := ref.Key
	if key == "" {
		key = defKey
	}
	var s corev1.Secret
	if err := e.client.Get(ctx, client.ObjectKey{Namespace: ns, Name: ref.Name}, &s); err != nil {
		return "", fmt.Errorf("secret %s/%s: %w", ns, ref.Name, err)
	}
	v, ok := s.Data[key]
	if !ok {
		return "", fmt.Errorf("secret %s/%s has no key %q", ns, ref.Name, key)
	}
	return string(v), nil
}

// diff records new content hashes and returns addresses added, changed or removed.
func (e *engine) diff(repoID string, secrets map[address.Address]map[string][]byte) map[address.Address]struct{} {
	next := make(map[address.Address]string, len(secrets))
	for a, d := range secrets {
		next[a] = hashData(d)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	prev := e.applied[repoID]
	e.applied[repoID] = next
	changed := map[address.Address]struct{}{}
	for a, h := range next {
		if prev[a] != h {
			changed[a] = struct{}{}
		}
	}
	for a := range prev {
		if _, ok := next[a]; !ok {
			changed[a] = struct{}{}
		}
	}
	// First sync after restart: everything looks new; that is a harmless extra refresh.
	return changed
}

func hashData(d map[string][]byte) string {
	keys := make([]string, 0, len(d))
	for k := range d {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	h := sha256.New()
	for _, k := range keys {
		_, _ = fmt.Fprintf(h, "%d:%s=%d:", len(k), k, len(d[k]))
		h.Write(d[k])
	}
	return hex.EncodeToString(h.Sum(nil))
}

// wakeChannel returns a non-blocking enqueue func for a generic event channel.
func wakeChannel(ch chan event.GenericEvent, obj client.Object) func() {
	return func() {
		ev := event.GenericEvent{Object: obj}
		select {
		case ch <- ev:
		default: // queue full: the poll interval will catch up
		}
	}
}
