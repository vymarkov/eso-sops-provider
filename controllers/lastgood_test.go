// Copyright 2026.

package controllers

import (
	"errors"
	"testing"

	"github.com/vymarkov/eso-sops-provider/internal/address"
	"github.com/vymarkov/eso-sops-provider/internal/sopssecret"
)

func TestKeepLastGood_brokenFileServesPreviousVersion(t *testing.T) {
	e := &engine{lastGood: map[string]map[string]map[address.Address]map[string][]byte{}}
	a := address.FromParts("ns", "a")
	b := address.FromParts("ns", "b")

	got := e.keepLastGood("r", LoadResult{
		Secrets: map[address.Address]map[string][]byte{a: {"k": []byte("a1")}, b: {"k": []byte("b1")}},
		Sources: map[address.Address]string{a: "a.yaml", b: "b.yaml"},
	}, nil)
	if len(got) != 2 {
		t.Fatalf("first load: %v", got)
	}

	// b.yaml breaks while a.yaml changes: a gets the new value, b keeps b1.
	got = e.keepLastGood("r", LoadResult{
		Secrets: map[address.Address]map[string][]byte{a: {"k": []byte("a2")}},
		Sources: map[address.Address]string{a: "a.yaml"},
	}, sopssecret.FileErrors{"b.yaml": errors.New("mac mismatch")})
	if string(got[a]["k"]) != "a2" || string(got[b]["k"]) != "b1" {
		t.Fatalf("second load: %v", got)
	}

	// Still broken next time: b1 is remembered, not lost after one round.
	got = e.keepLastGood("r", LoadResult{
		Secrets: map[address.Address]map[string][]byte{a: {"k": []byte("a2")}},
		Sources: map[address.Address]string{a: "a.yaml"},
	}, sopssecret.FileErrors{"b.yaml": errors.New("mac mismatch")})
	if string(got[b]["k"]) != "b1" {
		t.Fatalf("third load lost b: %v", got)
	}

	// b.yaml deleted from Git (not a failure): b stops being served.
	got = e.keepLastGood("r", LoadResult{
		Secrets: map[address.Address]map[string][]byte{a: {"k": []byte("a2")}},
		Sources: map[address.Address]string{a: "a.yaml"},
	}, nil)
	if _, ok := got[b]; ok {
		t.Fatalf("deleted file still served: %v", got)
	}
}
