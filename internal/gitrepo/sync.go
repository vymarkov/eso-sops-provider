// Copyright 2026.

// Package gitrepo clones Git repositories over HTTPS for secret manifests.
package gitrepo

import (
	"context"
	"fmt"
	"io"
	"os"
	"path"
	"strings"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"
	githttp "github.com/go-git/go-git/v5/plumbing/transport/http"
)

// SyncSpec describes a shallow single-branch sync operation.
type SyncSpec struct {
	URL, Branch, Token string
	// Path limits returned files to repo-relative paths with this prefix (optional).
	Path string
	// AuthUsername is the HTTP basic auth user for the token (default x-access-token).
	AuthUsername string
}

// NormalizePath turns a user-supplied SyncSpec.Path into a repo-relative directory
// prefix with a trailing slash, or "" for the whole repository. It trims space,
// strips leading "./" and "/", cleans ".." and duplicate separators, and treats
// "", "." and "/" as no filter.
func NormalizePath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	// Clean against a virtual root so ".." cannot escape the repository.
	p = strings.TrimPrefix(path.Clean("/"+p), "/")
	if p == "" || p == "." {
		return ""
	}
	return p + "/"
}

// Syncer performs shallow Git clones.
type Syncer struct{}

// Sync clones the repository at spec.URL at depth 1 for spec.Branch and returns
// all file blobs as a map of repo-relative path to raw bytes, plus the commit hash.
func (s *Syncer) Sync(ctx context.Context, spec SyncSpec) (files map[string][]byte, rev string, err error) {
	if spec.URL == "" {
		return nil, "", fmt.Errorf("gitrepo: empty URL")
	}
	branch := spec.Branch
	if branch == "" {
		branch = "main"
	}

	dir, err := os.MkdirTemp("", "eso-sops-git-*")
	if err != nil {
		return nil, "", fmt.Errorf("gitrepo: temp dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(dir) }()

	user := spec.AuthUsername
	if user == "" {
		user = "x-access-token"
	}

	cloneOpts := &git.CloneOptions{
		URL:           spec.URL,
		Depth:         1,
		SingleBranch:  true,
		ReferenceName: plumbing.NewBranchReferenceName(branch),
	}
	if spec.Token != "" {
		cloneOpts.Auth = &githttp.BasicAuth{Username: user, Password: spec.Token}
	}

	_, err = git.PlainCloneContext(ctx, dir, false, cloneOpts)
	if err != nil {
		return nil, "", fmt.Errorf("gitrepo: clone: %w", err)
	}

	repo, err := git.PlainOpen(dir)
	if err != nil {
		return nil, "", fmt.Errorf("gitrepo: open: %w", err)
	}

	head, err := repo.Head()
	if err != nil {
		return nil, "", fmt.Errorf("gitrepo: head: %w", err)
	}
	rev = head.Hash().String()

	commit, err := repo.CommitObject(head.Hash())
	if err != nil {
		return nil, "", fmt.Errorf("gitrepo: commit: %w", err)
	}

	prefix := NormalizePath(spec.Path)
	files = make(map[string][]byte)
	treeFiles, err := commit.Files()
	if err != nil {
		return nil, "", fmt.Errorf("gitrepo: list files: %w", err)
	}
	err = treeFiles.ForEach(func(f *object.File) error {
		if prefix != "" && !strings.HasPrefix(f.Name, prefix) {
			return nil
		}
		data, err := readBlob(f)
		if err != nil {
			return err
		}
		files[f.Name] = data
		return nil
	})
	if err != nil {
		return nil, "", fmt.Errorf("gitrepo: walk files: %w", err)
	}

	if prefix != "" && len(files) == 0 {
		return nil, "", fmt.Errorf("gitrepo: path %q matched no files at %s", spec.Path, rev)
	}

	return files, rev, nil
}

func readBlob(f *object.File) ([]byte, error) {
	r, err := f.Reader()
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(r)
	closeErr := r.Close()
	if err != nil {
		return nil, err
	}
	if closeErr != nil {
		return nil, closeErr
	}
	return data, nil
}
