// Copyright 2026.

package gitrepo

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestSyncer_Sync_localRepo(t *testing.T) {
	bareURL, wantRev := initBareRepoFixture(t, map[string]string{
		"secrets/a.yaml": "key: val",
		"README.md":      "hello",
	})

	s := &Syncer{}
	files, rev, err := s.Sync(context.Background(), SyncSpec{
		URL:    bareURL,
		Branch: "main",
	})
	if err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if rev == "" {
		t.Fatal("expected non-empty rev")
	}
	if rev != wantRev {
		t.Fatalf("rev %q want %q", rev, wantRev)
	}
	if string(files["secrets/a.yaml"]) != "key: val" {
		t.Fatalf("secrets/a.yaml: %q", files["secrets/a.yaml"])
	}
	if string(files["README.md"]) != "hello" {
		t.Fatalf("README.md: %q", files["README.md"])
	}
}

func TestSyncer_Sync_pathPrefix(t *testing.T) {
	bareURL, _ := initBareRepoFixture(t, map[string]string{
		"secrets/a.yaml": "a",
		"other/b.yaml":   "b",
	})

	s := &Syncer{}
	files, _, err := s.Sync(context.Background(), SyncSpec{
		URL:    bareURL,
		Branch: "main",
		Path:   "secrets/",
	})
	if err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if len(files) != 1 {
		t.Fatalf("got %d files, want 1: %v", len(files), files)
	}
	if _, ok := files["secrets/a.yaml"]; !ok {
		t.Fatalf("missing secrets/a.yaml in %v", files)
	}
}

func TestNormalizePath(t *testing.T) {
	for in, want := range map[string]string{
		"": "", " ": "", ".": "", "./": "", "/": "", "./.": "",
		"foo": "foo/", "foo/": "foo/", "/foo": "foo/", "./foo": "foo/", " ./foo/bar ": "foo/bar/",
		"//foo//bar": "foo/bar/", "../foo": "foo/",
	} {
		if got := NormalizePath(in); got != want {
			t.Errorf("NormalizePath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSyncer_Sync_normalizedPaths(t *testing.T) {
	bareURL, _ := initBareRepoFixture(t, map[string]string{
		"secrets/a.yaml": "a",
		"other/b.yaml":   "b",
	})

	for _, p := range []string{"secrets", "/secrets", "./secrets", "secrets/"} {
		files, _, err := (&Syncer{}).Sync(context.Background(), SyncSpec{URL: bareURL, Branch: "main", Path: p})
		if err != nil {
			t.Fatalf("path %q: %v", p, err)
		}
		if len(files) != 1 || files["secrets/a.yaml"] == nil {
			t.Fatalf("path %q: got %v", p, files)
		}
	}
	for _, p := range []string{"", ".", "./", "/"} {
		files, _, err := (&Syncer{}).Sync(context.Background(), SyncSpec{URL: bareURL, Branch: "main", Path: p})
		if err != nil || len(files) != 2 {
			t.Fatalf("path %q: files=%d err=%v, want whole tree", p, len(files), err)
		}
	}
}

func TestSyncer_Sync_pathMatchingNothingErrors(t *testing.T) {
	bareURL, _ := initBareRepoFixture(t, map[string]string{"secrets/a.yaml": "a"})

	_, _, err := (&Syncer{}).Sync(context.Background(), SyncSpec{URL: bareURL, Branch: "main", Path: "nope"})
	if err == nil {
		t.Fatal("want error when a non-empty path matches no files")
	}
}

func TestSyncer_Sync_missingBranch(t *testing.T) {
	bareURL, _ := initBareRepoFixture(t, map[string]string{"a.txt": "x"})

	s := &Syncer{}
	_, _, err := s.Sync(context.Background(), SyncSpec{
		URL:    bareURL,
		Branch: "no-such-branch",
	})
	if err == nil {
		t.Fatal("expected error for missing branch")
	}
}

func TestSyncer_Sync_wrongToken(t *testing.T) {
	dir := t.TempDir()
	runGit(t, dir, "init", "--bare")
	runGit(t, dir, "symbolic-ref", "HEAD", "refs/heads/main")

	// Minimal dumb HTTP backend is heavy; use go-git smart HTTP via a tiny server.
	// Serve the bare repo with auth required.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user != "x-access-token" || pass != "good-token" {
			w.Header().Set("WWW-Authenticate", `Basic realm="git"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		http.Error(w, "clone not implemented in stub", http.StatusNotImplemented)
	}))
	t.Cleanup(srv.Close)

	s := &Syncer{}
	_, _, err := s.Sync(context.Background(), SyncSpec{
		URL:    srv.URL + "/repo.git",
		Branch: "main",
		Token:  "bad-token",
	})
	if err == nil {
		t.Fatal("expected error for wrong token")
	}
	if !strings.Contains(strings.ToLower(err.Error()), "auth") &&
		!strings.Contains(strings.ToLower(err.Error()), "401") &&
		!strings.Contains(strings.ToLower(err.Error()), "unauthorized") {
		t.Fatalf("expected auth-related error, got: %v", err)
	}
}

// initBareRepoFixture creates a bare repo with main branch and returns file:// URL and HEAD commit hash.
func initBareRepoFixture(t *testing.T, files map[string]string) (bareURL, headHash string) {
	t.Helper()
	root := t.TempDir()
	work := filepath.Join(root, "work")
	bare := filepath.Join(root, "bare.git")

	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit(t, work, "init")
	runGit(t, work, "checkout", "-b", "main")
	for rel, content := range files {
		p := filepath.Join(work, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		runGit(t, work, "add", rel)
	}
	runGit(t, work, "commit", "-m", "init")
	headHash = strings.TrimSpace(gitOutput(t, work, "rev-parse", "HEAD"))

	if err := os.MkdirAll(bare, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit(t, bare, "init", "--bare")
	runGit(t, work, "remote", "add", "origin", bare)
	runGit(t, work, "push", "-u", "origin", "main")

	return "file://" + bare, headHash
}

func runGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	// CI runners have no global git identity; commits in fixtures need one.
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=test", "GIT_AUTHOR_EMAIL=test@example.invalid",
		"GIT_COMMITTER_NAME=test", "GIT_COMMITTER_EMAIL=test@example.invalid")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s in %s: %v\n%s", strings.Join(args, " "), dir, err, out)
	}
}

func gitOutput(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}
