// Copyright 2026.

package forcesync

import (
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/vymarkov/eso-sops-provider/internal/address"
)

var esGVK = schema.GroupVersionKind{Group: "external-secrets.io", Version: "v1", Kind: "ExternalSecret"}

func newES(ns, name string, spec map[string]any) *unstructured.Unstructured {
	u := &unstructured.Unstructured{Object: map[string]any{"spec": spec}}
	u.SetGroupVersionKind(esGVK)
	u.SetNamespace(ns)
	u.SetName(name)
	return u
}

func TestAnnotateMatchesChangedKeys(t *testing.T) {
	t.Parallel()

	scheme := runtime.NewScheme()
	scheme.AddKnownTypeWithName(esGVK, &unstructured.Unstructured{})
	scheme.AddKnownTypeWithName(externalSecretListGVK, &unstructured.UnstructuredList{})

	hit := newES("app", "hit", map[string]any{
		"data": []any{map[string]any{"remoteRef": map[string]any{"key": "team/db"}}},
	})
	hitFrom := newES("app", "hit-from", map[string]any{
		"dataFrom": []any{map[string]any{"extract": map[string]any{"key": "team/db"}}},
	})
	miss := newES("app", "miss", map[string]any{
		"data": []any{map[string]any{"remoteRef": map[string]any{"key": "team/other"}}},
	})
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(hit, hitFrom, miss).Build()

	fixed := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	a := &Annotator{Client: c, Now: func() time.Time { return fixed }}
	changed := map[address.Address]struct{}{address.FromParts("team", "db"): {}}
	if err := a.Annotate(t.Context(), changed); err != nil {
		t.Fatal(err)
	}

	for name, want := range map[string]bool{"hit": true, "hit-from": true, "miss": false} {
		got := &unstructured.Unstructured{}
		got.SetGroupVersionKind(esGVK)
		if err := c.Get(t.Context(), client.ObjectKey{Namespace: "app", Name: name}, got); err != nil {
			t.Fatal(err)
		}
		v, ok := got.GetAnnotations()[ESOAnnotation]
		if ok != want {
			t.Fatalf("%s: annotated=%v want %v", name, ok, want)
		}
		if ok && v != fixed.Format(time.RFC3339Nano) {
			t.Fatalf("%s: annotation %q", name, v)
		}
	}
}

func TestAnnotateNoChangesIsNoop(t *testing.T) {
	t.Parallel()
	a := &Annotator{}
	if err := a.Annotate(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
}
