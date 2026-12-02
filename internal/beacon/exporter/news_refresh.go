package exporter

import (
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	"shixpeer.com/ward/internal/atomicfile"
	"shixpeer.com/ward/internal/filelock"
	"shixpeer.com/ward/internal/snapshot"
)

// RefreshNews updates editorial metadata in an existing authenticated publication.
// It never extends rule expiry or changes database freshness, policy or objects.
func RefreshNews(ctx context.Context, dir string, key ed25519.PrivateKey, now time.Time, stories *snapshot.ThreatCatalog) (snapshot.Manifest, error) {
	var m snapshot.Manifest
	if err := ctx.Err(); err != nil {
		return m, err
	}
	if len(key) != ed25519.PrivateKeySize || stories == nil {
		return m, errors.New("news refresh requires signing key and explicit catalog")
	}
	if err := stories.Validate(); err != nil {
		return m, err
	}
	unlock, err := filelock.Acquire(ctx, filepath.Join(dir, ".export.lock"), false)
	if err != nil {
		return m, err
	}
	defer unlock()
	f, err := os.Open(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return m, err
	}
	raw, err := io.ReadAll(io.LimitReader(f, snapshot.MaxManifest+1))
	f.Close()
	if err != nil {
		return m, err
	}
	m, err = snapshot.Verify(raw, key.Public().(ed25519.PublicKey), now)
	if err != nil {
		return m, err
	}
	m.Threats = stories
	if now.UnixNano() > m.Revision {
		m.Revision = now.UnixNano()
	} else {
		m.Revision++
	}
	raw, err = snapshot.Sign(m, key)
	if err != nil {
		return m, err
	}
	if _, err = snapshot.Verify(raw, key.Public().(ed25519.PublicKey), now); err != nil {
		return m, err
	}
	if err := ctx.Err(); err != nil {
		return m, err
	}
	return m, atomicfile.Write(filepath.Join(dir, "manifest.json"), raw, 0644)
}
