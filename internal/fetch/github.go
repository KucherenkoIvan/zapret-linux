// Package fetch downloads the Flowseal release and the matching nfqws or
// nfqws2 build from GitHub and installs them atomically.
package fetch

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// FlowsealRepo publishes the strategies; the repository of the matching
// nfqws comes from the engine.
const FlowsealRepo = "Flowseal/zapret-discord-youtube"

// maxDownload bounds an asset; real ones are under 10 MB.
const maxDownload = 64 << 20

// Asset is a release file with GitHub's published digest.
type Asset struct {
	Name   string `json:"name"`
	URL    string `json:"browser_download_url"`
	Digest string `json:"digest"`
}

// Release is a tagged GitHub release.
type Release struct {
	Tag    string  `json:"tag_name"`
	Assets []Asset `json:"assets"`
}

// Asset returns the asset with the given name.
func (r *Release) Asset(name string) (Asset, error) {
	for _, a := range r.Assets {
		if a.Name == name {
			return a, nil
		}
	}
	return Asset{}, fmt.Errorf("release %s has no asset %s", r.Tag, name)
}

// GitHub is a minimal release client.
type GitHub struct {
	HTTP *http.Client
	// API is the API base URL; tests point it at httptest.
	API string
}

// NewGitHub returns a client with sane timeouts.
func NewGitHub() *GitHub {
	return &GitHub{HTTP: &http.Client{Timeout: 2 * time.Minute}, API: "https://api.github.com"}
}

// Release fetches a release by tag, or the latest one when tag is empty.
func (g *GitHub) Release(ctx context.Context, repo, tag string) (*Release, error) {
	url := fmt.Sprintf("%s/repos/%s/releases/latest", g.API, repo)
	if tag != "" {
		url = fmt.Sprintf("%s/repos/%s/releases/tags/%s", g.API, repo, tag)
	}
	body, err := g.get(ctx, url, "application/vnd.github+json")
	if err != nil {
		return nil, err
	}
	var r Release
	if err := json.Unmarshal(body, &r); err != nil {
		return nil, fmt.Errorf("decode %s: %w", url, err)
	}
	if r.Tag == "" {
		return nil, fmt.Errorf("%s: release without a tag", url)
	}
	return &r, nil
}

// Download fetches an asset and verifies it against GitHub's sha256 digest.
// Assets without a digest are refused.
func (g *GitHub) Download(ctx context.Context, a Asset) ([]byte, error) {
	want, ok := strings.CutPrefix(a.Digest, "sha256:")
	if !ok || len(want) != sha256.Size*2 {
		return nil, fmt.Errorf("%s: no sha256 digest published, refusing to install", a.Name)
	}
	body, err := g.get(ctx, a.URL, "application/octet-stream")
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(body)
	if got := hex.EncodeToString(sum[:]); !strings.EqualFold(got, want) {
		return nil, fmt.Errorf("%s: sha256 mismatch: got %s, want %s", a.Name, got, want)
	}
	return body, nil
}

func (g *GitHub) get(ctx context.Context, url, accept string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", "zapret-linux")
	resp, err := g.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDownload+1))
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", url, err)
	}
	if len(body) > maxDownload {
		return nil, fmt.Errorf("GET %s: larger than %d bytes", url, maxDownload)
	}
	return body, nil
}
