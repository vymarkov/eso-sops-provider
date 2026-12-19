// Copyright 2026.

package controllers

import (
	"context"

	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	esosopsv1alpha1 "github.com/vymarkov/eso-sops-provider/api/v1alpha1"
	"github.com/vymarkov/eso-sops-provider/internal/authz"
)

// AccessPolicyReconciler recompiles all AccessPolicies into the Authorizer on any change.
type AccessPolicyReconciler struct {
	client.Client
	Authorizer *authz.Authorizer
}

// +kubebuilder:rbac:groups=eso-sops-provider.vymarkov.github.io,resources=accesspolicies,verbs=get;list;watch;patch

// Reconcile lists every AccessPolicy and swaps the compiled set. Invalid policies are
// skipped (logged); valid ones take effect.
func (r *AccessPolicyReconciler) Reconcile(ctx context.Context, _ ctrl.Request) (ctrl.Result, error) {
	var list esosopsv1alpha1.AccessPolicyList
	if err := r.List(ctx, &list); err != nil {
		return ctrl.Result{}, err
	}
	// Invalid policies are skipped by SetPolicies; the valid set is already applied,
	// so log instead of retrying with backoff.
	if err := r.Authorizer.SetPolicies(list.Items); err != nil {
		log.FromContext(ctx).Error(err, "skipped invalid AccessPolicies")
	}
	return ctrl.Result{}, nil
}

// SetupWithManager registers the controller; every event maps to one fixed request.
func (r *AccessPolicyReconciler) SetupWithManager(mgr ctrl.Manager) error {
	one := handler.EnqueueRequestsFromMapFunc(func(context.Context, client.Object) []reconcile.Request {
		return []reconcile.Request{{}}
	})
	return ctrl.NewControllerManagedBy(mgr).
		Named("accesspolicy").
		Watches(&esosopsv1alpha1.AccessPolicy{}, one).
		Complete(r)
}
