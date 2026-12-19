// Copyright 2026.

package controllers

import (
	"context"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"

	esosopsv1alpha1 "github.com/vymarkov/eso-sops-provider/api/v1alpha1"
	"github.com/vymarkov/eso-sops-provider/internal/authz"
)

// ClusterRepoID returns the store ID for a ClusterGitRepository.
func ClusterRepoID(name string) string { return "cluster/" + name }

// ClusterGitRepositoryReconciler reconciles ClusterGitRepository objects.
type ClusterGitRepositoryReconciler struct {
	client.Client
	eng *engine
	// SecretNamespace is where referenced Secrets live (the operator namespace).
	SecretNamespace string
	Authorizer      *authz.Authorizer

	wake chan event.GenericEvent

	mu    sync.Mutex
	ownNS map[string]bool
}

// NewClusterGitRepositoryReconciler builds the reconciler.
func NewClusterGitRepositoryReconciler(c client.Client, d Deps, secretNS string) *ClusterGitRepositoryReconciler {
	e := newEngine(c, d.Loader, d.Store, d.Registry, d.Annotator)
	return &ClusterGitRepositoryReconciler{
		Client: c, eng: e, SecretNamespace: secretNS, Authorizer: d.Authorizer,
		wake: make(chan event.GenericEvent, 256), ownNS: map[string]bool{},
	}
}

// +kubebuilder:rbac:groups=eso-sops-provider.vymarkov.github.io,resources=clustergitrepositories,verbs=get;list;watch;patch;update
// +kubebuilder:rbac:groups=eso-sops-provider.vymarkov.github.io,resources=clustergitrepositories/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=eso-sops-provider.vymarkov.github.io,resources=clustergitrepositories/finalizers,verbs=update
// +kubebuilder:rbac:groups="",resources=secrets,verbs=get;list;watch;patch
// +kubebuilder:rbac:groups=authentication.k8s.io,resources=tokenreviews,verbs=create
// +kubebuilder:rbac:groups=external-secrets.io,resources=externalsecrets,verbs=get;list;patch

// Reconcile implements reconcile.Reconciler.
func (r *ClusterGitRepositoryReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var repo esosopsv1alpha1.ClusterGitRepository
	if err := r.Get(ctx, req.NamespacedName, &repo); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	esosopsv1alpha1.SetClusterGitRepositoryDefaults(&repo)
	id := ClusterRepoID(repo.Name)
	t := target{
		obj: &repo, spec: &repo.Spec.GitRepositoryCommonSpec, status: &repo.Status.RepositoryStatus,
		repoID: id, secretNS: r.SecretNamespace,
		wake: wakeChannel(r.wake, repo.DeepCopy()),
	}

	if !repo.DeletionTimestamp.IsZero() {
		r.setOwnNS(id, false)
		return ctrl.Result{}, r.eng.finalizeDelete(ctx, t)
	}
	if !controllerutil.ContainsFinalizer(&repo, Finalizer) {
		controllerutil.AddFinalizer(&repo, Finalizer)
		if err := r.Update(ctx, &repo); err != nil {
			if apierrors.IsConflict(err) {
				return ctrl.Result{RequeueAfter: time.Second}, nil
			}
			return ctrl.Result{}, err
		}
	}
	r.setOwnNS(id, repo.Spec.AllowOwnNamespace)

	after, err := r.eng.sync(ctx, t)
	if err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{RequeueAfter: after}, nil
}

func (r *ClusterGitRepositoryReconciler) setOwnNS(id string, allow bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if allow {
		r.ownNS[id] = true
	} else {
		delete(r.ownNS, id)
	}
	if r.Authorizer != nil {
		r.Authorizer.SetOwnNamespaceRepos(r.ownNS)
	}
}

// SetupWithManager registers the controller.
func (r *ClusterGitRepositoryReconciler) SetupWithManager(mgr ctrl.Manager) error {
	secretToRepos := handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, o client.Object) []reconcile.Request {
		if o.GetNamespace() != r.SecretNamespace {
			return nil
		}
		var list esosopsv1alpha1.ClusterGitRepositoryList
		if err := r.List(ctx, &list); err != nil {
			return nil
		}
		var reqs []reconcile.Request
		for i := range list.Items {
			if refsSecret(&list.Items[i].Spec.GitRepositoryCommonSpec, o.GetName()) {
				reqs = append(reqs, reconcile.Request{NamespacedName: types.NamespacedName{Name: list.Items[i].Name}})
			}
		}
		return reqs
	})
	return ctrl.NewControllerManagedBy(mgr).
		Named("clustergitrepository").
		For(&esosopsv1alpha1.ClusterGitRepository{}, builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Watches(&corev1.Secret{}, secretToRepos).
		WatchesRawSource(source.Channel(r.wake, &handler.EnqueueRequestForObject{})).
		Complete(r)
}

func refsSecret(spec *esosopsv1alpha1.GitRepositoryCommonSpec, name string) bool {
	if spec.GitTokenSecretRef.Name == name || spec.AgeKeySecretRef.Name == name {
		return true
	}
	return spec.Webhook != nil && spec.Webhook.SecretRef.Name == name
}
