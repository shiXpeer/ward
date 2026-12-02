package database

import (
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"shixpeer.com/ward/internal/atomicfile"
	"shixpeer.com/ward/internal/filelock"
	"shixpeer.com/ward/internal/netpolicy"
	"shixpeer.com/ward/internal/snapshot"
)

// NewsManifest downloads only authenticated metadata. Its replay checkpoint is
// independent of installed database state; no objects are fetched or installed.
func (c *Client) NewsManifest(ctx context.Context) (snapshot.Manifest, error) {
	var empty snapshot.Manifest
	ctx, cancel := context.WithTimeout(ctx, 18*time.Second)
	defer cancel()
	if len(c.TrustedKey) != ed25519.PublicKeySize || c.Dir == "" {
		return empty, errors.New("news requires trusted key and state directory")
	}
	dir := filepath.Join(c.Dir, "news")
	unlock, err := filelock.Acquire(ctx, filepath.Join(dir, "news.lock"), false)
	if err != nil {
		return empty, err
	}
	defer unlock()
	old, previous, err := current(dir, c.TrustedKey, false, c.now())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return empty, err
	}
	installedPointer, installed, err := current(c.Dir, c.TrustedKey, false, c.now())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return empty, err
	}
	u, err := url.Parse(c.URL)
	if err != nil {
		return empty, err
	}
	hosts := append([]string{u.Hostname()}, c.AllowedHosts...)
	if err = netpolicy.URL(c.URL, hosts); err != nil {
		return empty, err
	}
	h := c.HTTP
	if h == nil {
		h, err = netpolicy.Client("", hosts)
		if err != nil {
			return empty, err
		}
	}
	hc := *h
	hc.Timeout = 18 * time.Second
	hc.CheckRedirect = func(r *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		return netpolicy.URL(r.URL.String(), hosts)
	}
	defer hc.CloseIdleConnections()
	etag := ""
	if previous.ExpiresAt.After(c.now()) {
		etag = snapshot.ManifestETag(old.Envelope)
	}
	response, err := request(ctx, &hc, c.URL, snapshot.MaxManifest, etag)
	if err != nil {
		return empty, err
	}
	defer response.Body.Close()
	raw := old.Envelope
	if response.StatusCode != http.StatusNotModified {
		raw, err = io.ReadAll(io.LimitReader(response.Body, snapshot.MaxManifest+1))
		if err != nil {
			return empty, err
		}
	}
	m, err := snapshot.Verify(raw, c.TrustedKey, c.now())
	if err != nil {
		return empty, err
	}
	for _, prior := range []struct {
		m   snapshot.Manifest
		raw []byte
	}{{previous, old.Envelope}, {installed, installedPointer.Envelope}} {
		if m.Revision < prior.m.Revision {
			return empty, errors.New("news rollback rejected")
		}
		if prior.m.Profile != "" && prior.m.Profile != m.Profile {
			return empty, errors.New("news publication profile changed")
		}
		if prior.raw != nil && m.Revision == prior.m.Revision && snapshot.PayloadDigest(raw) != snapshot.PayloadDigest(prior.raw) {
			return empty, errors.New("conflicting news revision rejected")
		}
	}
	// Check equal installed revision as well without advancing its pointer.
	if _, base, err := current(c.Dir, c.TrustedKey, false, c.now()); err == nil && base.Revision > m.Revision {
		return empty, errors.New("database advanced during news refresh")
	}
	if response.StatusCode != http.StatusNotModified {
		if err = atomicfile.JSON(filepath.Join(dir, "current.json"), pointer{Envelope: raw, Key: c.TrustedKey}); err != nil {
			return empty, err
		}
	}
	return m, nil
}
