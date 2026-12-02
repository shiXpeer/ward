package news

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"shixpeer.com/ward/internal/atomicfile"
	"shixpeer.com/ward/internal/filelock"
)

type feedCacheMeta struct {
	Checked time.Time `json:"checked"`
	Failed  bool      `json:"failed"`
}

// Shared by both backend publishers. No client request triggers this collection.
// API windows use one-hour caching to respect unauthenticated upstream quotas.
func feedPayload(ctx context.Context, client *http.Client, f Feed, dir string) ([]byte, error) {
	if dir == "" {
		return downloadFeed(ctx, client, f)
	}
	sum := sha256.Sum256([]byte(f.Type + "\x00" + f.URL))
	key := hex.EncodeToString(sum[:])
	dir = filepath.Join(dir, ".news-feed-cache")
	unlock, err := filelock.Acquire(ctx, filepath.Join(dir, key+".lock"), false)
	if err != nil {
		return nil, err
	}
	defer unlock()
	metaPath, bodyPath := filepath.Join(dir, key+".json"), filepath.Join(dir, key+".data")
	var meta feedCacheMeta
	if file, e := os.Open(metaPath); e == nil {
		raw, e := io.ReadAll(io.LimitReader(file, 1024))
		file.Close()
		if e == nil && len(raw) < 1024 {
			_ = json.Unmarshal(raw, &meta)
		}
	}
	ttl := 15 * time.Minute
	if f.Type == "github-advisories" {
		ttl = time.Hour
	}
	if meta.Failed {
		ttl = 2 * time.Minute
	}
	if age := time.Since(meta.Checked); age >= 0 && age < ttl {
		if meta.Failed {
			return nil, errors.New("upstream feed temporarily unavailable (cached)")
		}
		if file, e := os.Open(bodyPath); e == nil {
			limit := f.MaxBytes
			if limit == 0 {
				limit = 2 << 20
			}
			raw, e := io.ReadAll(io.LimitReader(file, limit+1))
			file.Close()
			if e == nil && int64(len(raw)) <= limit {
				return raw, nil
			}
		}
	}
	raw, err := downloadFeed(ctx, client, f)
	meta = feedCacheMeta{Checked: time.Now().UTC(), Failed: err != nil}
	if err == nil {
		if e := atomicfile.Write(bodyPath, raw, 0600); e != nil {
			return nil, e
		}
	}
	b, _ := json.Marshal(meta)
	_ = atomicfile.Write(metaPath, b, 0600)
	return raw, err
}

// Only the explicitly configured URLs survive cache maintenance. Per-key lock
// files are tiny and remain for safe inter-process locking across configuration changes.
func pruneFeedCache(dir string, feeds []Feed) {
	keep := map[string]bool{}
	for _, f := range feeds {
		h := sha256.Sum256([]byte(f.Type + "\x00" + f.URL))
		keep[hex.EncodeToString(h[:])] = true
	}
	dir = filepath.Join(dir, ".news-feed-cache")
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if (strings.HasSuffix(e.Name(), ".data") || strings.HasSuffix(e.Name(), ".json")) && !keep[strings.TrimSuffix(strings.TrimSuffix(e.Name(), ".data"), ".json")] {
			info, err := e.Info()
			if err == nil && time.Since(info.ModTime()) > 24*time.Hour {
				_ = os.Remove(filepath.Join(dir, e.Name()))
			}
		}
	}
}
