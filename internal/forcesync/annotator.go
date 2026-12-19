// Copyright 2026.

// Package forcesync asks External Secrets Operator to re-reconcile ExternalSecrets
// whose remote keys changed.
package forcesync

import (
	"context"
	"errors"
	"fmt"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/vymarkov/eso-sops-provider/internal/address"
)

// ESOAnnotation is the standard ESO force-sync annotation key.
const ESOAnnotation = "reconcile.external-secrets.io/force-sync"

var externalSecretListGVK = schema.GroupVersionKind{
	Group: "external-secrets.io", Version: "v1", Kind: "ExternalSecretList",
}

// Annotator patches ExternalSecrets that reference changed addresses.
type Annotator struct {
	Client client.Client
	// Namespaces limits the search; empty means all namespaces.
	Namespaces []string
	Now        func() time.Time
}

// Annotate sets the ESO force-sync annotation on every ExternalSecret whose
// data[].remoteRef.key or dataFrom[].extract.key equals a changed address.
func (a *Annotator) Annotate(ctx context.Context, changed map[address.Address]struct{}) error {
	if len(changed) == 0 {
		return nil
	}
	keys := make(map[string]struct{}, len(changed))
	for addr := range changed {
		keys[addr.String()] = struct{}{}
	}
	now := a.Now
	if now == nil {
		now = time.Now
	}
	stamp := now().UTC().Format(time.RFC3339Nano)

	namespaces := a.Namespaces
	if len(namespaces) == 0 {
		namespaces = []string{""}
	}

	var errs []error
	for _, ns := range namespaces {
		list := &unstructured.UnstructuredList{}
		list.SetGroupVersionKind(externalSecretListGVK)
		opts := []client.ListOption{}
		if ns != "" {
			opts = append(opts, client.InNamespace(ns))
		}
		if err := a.Client.List(ctx, list, opts...); err != nil {
			errs = append(errs, fmt.Errorf("list ExternalSecrets in %q: %w", ns, err))
			continue
		}
		for i := range list.Items {
			es := &list.Items[i]
			if !referencesAny(es, keys) {
				continue
			}
			patch := client.MergeFrom(es.DeepCopy())
			ann := es.GetAnnotations()
			if ann == nil {
				ann = map[string]string{}
			}
			ann[ESOAnnotation] = stamp
			es.SetAnnotations(ann)
			if err := a.Client.Patch(ctx, es, patch); err != nil {
				errs = append(errs, fmt.Errorf("patch ExternalSecret %s/%s: %w", es.GetNamespace(), es.GetName(), err))
			}
		}
	}
	return errors.Join(errs...)
}

func referencesAny(es *unstructured.Unstructured, keys map[string]struct{}) bool {
	data, _, _ := unstructured.NestedSlice(es.Object, "spec", "data")
	for _, d := range data {
		m, ok := d.(map[string]any)
		if !ok {
			continue
		}
		if k, _, _ := unstructured.NestedString(m, "remoteRef", "key"); k != "" {
			if _, hit := keys[k]; hit {
				return true
			}
		}
	}
	from, _, _ := unstructured.NestedSlice(es.Object, "spec", "dataFrom")
	for _, d := range from {
		m, ok := d.(map[string]any)
		if !ok {
			continue
		}
		if k, _, _ := unstructured.NestedString(m, "extract", "key"); k != "" {
			if _, hit := keys[k]; hit {
				return true
			}
		}
	}
	return false
}
