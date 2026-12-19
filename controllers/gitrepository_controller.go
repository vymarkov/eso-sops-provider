// Copyright 2026.

package controllers

import (
	"context"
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
)

// NamespacedRepoID returns the store ID for a GitRepository.
func NamespacedRepoID(namespace, name string) string { return namespace + "/" + name }

// GitRepositoryReconciler reconciles namespaced GitRepository objects.
type GitRepositoryReconciler struct {
	client.Client
	eng  *engine
	wake chan event.GenericEvent
}

// NewGitRepositoryReconciler builds the reconciler.
func NewGitRepositoryReconciler(c client.Client, d Deps) *GitRepositoryReconciler {
	return &GitRepositoryReconciler{
		Client: c, eng: newEngine(c, d.Loader, d.Store, d.Registry, d.Annotator),
		wake: make(chan event.GenericEvent, 256),
	}
}

// +kubebuilder:rbac:groups=eso-sops-provider.vymarkov.github.io,resources=gitrepositories,verbs=get;list;watch;patch;update
// +kubebuilder:rbac:groups=eso-sops-provider.vymarkov.github.io,resources=gitrepositories/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=eso-sops-provider.vymarkov.github.io,resources=gitrepositories/finalizers,verbs=update

// Reconcile implements reconcile.Reconciler.
func (r *GitRepositoryReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var repo esosopsv1alpha1.GitRepository
	if err := r.Get(ctx, req.NamespacedName, &repo); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	esosopsv1alpha1.SetGitRepositoryDefaults(&repo)
	ns := repo.Namespace
	t := target{
		obj: &repo, spec: &repo.Spec.GitRepositoryCommonSpec, status: &repo.Status.RepositoryStatus,
		repoID: NamespacedRepoID(ns, repo.Name), secretNS: ns, nsFilter: &ns,
		wake: wakeChannel(r.wake, repo.DeepCopy()),
	}

	if !repo.DeletionTimestamp.IsZero() {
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

	after, err := r.eng.sync(ctx, t)
	if err != nil {
		return ctrl.Result{}, err
	}
	return ctrl.Result{RequeueAfter: after}, nil
}

// SetupWithManager registers the controller.
func (r *GitRepositoryReconciler) SetupWithManager(mgr ctrl.Manager) error {
	secretToRepos := handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, o client.Object) []reconcile.Request {
		var list esosopsv1alpha1.GitRepositoryList
		if err := r.List(ctx, &list, client.InNamespace(o.GetNamespace())); err != nil {
			return nil
		}
		var reqs []reconcile.Request
		for i := range list.Items {
			if refsSecret(&list.Items[i].Spec.GitRepositoryCommonSpec, o.GetName()) {
				reqs = append(reqs, reconcile.Request{NamespacedName: types.NamespacedName{
					Namespace: list.Items[i].Namespace, Name: list.Items[i].Name}})
			}
		}
		return reqs
	})
	return ctrl.NewControllerManagedBy(mgr).
		Named("gitrepository").
		For(&esosopsv1alpha1.GitRepository{}, builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Watches(&corev1.Secret{}, secretToRepos).
		WatchesRawSource(source.Channel(r.wake, &handler.EnqueueRequestForObject{})).
		Complete(r)
}
