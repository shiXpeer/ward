package news

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"shixpeer.com/ward/internal/atomicfile"
	"shixpeer.com/ward/internal/filelock"
	"shixpeer.com/ward/internal/netpolicy"
	"shixpeer.com/ward/internal/snapshot"
)

type articleCacheEntry struct {
	Extractor int                   `json:"extractor"`
	Attempted time.Time             `json:"attempted"`
	Seen      time.Time             `json:"seen"`
	Article   *snapshot.NewsArticle `json:"article,omitempty"`
	Preview   string                `json:"preview,omitempty"`
}
type articleGet func(context.Context, string, []string) ([]byte, error)

func fetchArticle(ctx context.Context, page string, hosts []string) ([]byte, error) {
	if err := netpolicy.URL(page, hosts); err != nil {
		return nil, err
	}
	client, err := netpolicy.Client("", hosts)
	if err != nil {
		return nil, err
	}
	defer client.CloseIdleConnections()
	client.Timeout = 12 * time.Second
	req, err := http.NewRequestWithContext(ctx, "GET", page, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Ward-News/1.0 (+https://ward.shixpeer.com)")
	req.Header.Set("Accept", "text/html,application/xhtml+xml")
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	mime := strings.ToLower(strings.Split(res.Header.Get("Content-Type"), ";")[0])
	if res.StatusCode != 200 || (mime != "text/html" && mime != "application/xhtml+xml") || res.ContentLength > 2<<20 {
		return nil, errors.New("article status/type/size rejected")
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, (2<<20)+1))
	if err != nil || len(raw) > 2<<20 {
		return nil, errors.New("article exceeds size limit")
	}
	return raw, nil
}

// Both publishing workers share this lock/cache; a reader never triggers upstream
// work. Failures are negatively cached, rather than refetched for every client.
func enrichArticles(ctx context.Context, dir string, c *snapshot.ThreatCatalog, config Config, rss map[string][]snapshot.NewsBlock, get articleGet) map[string]string {
	previews := map[string]string{}
	cacheDir := filepath.Join(dir, ".news-content-cache")
	unlock, err := filelock.Acquire(ctx, filepath.Join(cacheDir, "lock"), false)
	if err != nil {
		return previews
	}
	defer unlock()
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	now := time.Now().UTC()
	index := map[string]articleCacheEntry{}
	if f, err := os.Open(filepath.Join(cacheDir, "index.json")); err == nil {
		raw, _ := io.ReadAll(io.LimitReader(f, (1<<20)+1))
		f.Close()
		if len(raw) <= 1<<20 {
			if json.Unmarshal(raw, &index) != nil || index == nil || len(index) > 1000 {
				index = map[string]articleCacheEntry{}
			}
		}
	}
	hosts := map[string][]string{}
	for _, f := range config.Feeds {
		hosts[f.ID] = f.Hosts
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	slots := make(chan struct{}, 6)
	pending := map[string]bool{}
	hits, fetched, unavailable := 0, 0, 0
	for i := range c.Items {
		item := &c.Items[i]
		// Preserve reviewed editorial text; source pages must not replace its meaning.
		if item.Summary != "" && item.Summary != item.Dek {
			continue
		}
		if len(item.References) == 0 || len(hosts[item.Source]) == 0 {
			continue
		}
		page := item.References[0]
		key := canonicalArticle(page)
		mu.Lock()
		if pending[key] {
			mu.Unlock()
			continue
		}
		old, known := index[key]
		old.Seen = now
		if known && old.Extractor == 2 && old.Article != nil && cachedArticleValid(dir, old.Article) {
			item.Article = old.Article
			previews[key] = old.Preview
			index[key] = old
			hits++
			mu.Unlock()
			continue
		}
		if known && old.Article == nil && now.Sub(old.Attempted) < 6*time.Hour && !old.Attempted.After(now) && blockLength(rss[key]) < 400 {
			previews[key] = old.Preview
			index[key] = old
			hits++
			unavailable++
			mu.Unlock()
			continue
		}
		pending[key] = true
		mu.Unlock()
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			continue
		}
		wg.Add(1)
		go func(item *snapshot.ThreatItem, page, key string) {
			defer wg.Done()
			defer func() { <-slots }()
			entry := articleCacheEntry{Extractor: 2, Attempted: now, Seen: now}
			body := rss[key]
			if blockLength(body) < 400 {
				raw, err := get(ctx, page, hosts[item.Source])
				mu.Lock()
				fetched++
				mu.Unlock()
				if err == nil {
					body = articleBlocks(raw)
					entry.Preview = previewImage(raw, page)
					if len(entry.Preview) > 2048 {
						entry.Preview = ""
					}
				}
			}
			if blockLength(body) >= 400 {
				doc := snapshot.NewsArticleDocument{Version: 1, SourceURL: page, Blocks: body, Truncated: blockLength(body) > 46<<10 || len(body) >= 96}
				if doc.Validate() == nil {
					raw, _ := json.Marshal(doc)
					hash := snapshot.Digest(raw)
					descriptor := &snapshot.NewsArticle{Name: "news-article-" + hash + ".json", SHA256: hash, Bytes: len(raw), SourceURL: page}
					if atomicfile.Write(filepath.Join(dir, descriptor.Name), raw, 0644) == nil {
						entry.Article = descriptor
						item.Article = descriptor
					}
				}
			}
			mu.Lock()
			defer mu.Unlock()
			if entry.Article == nil {
				unavailable++
			}
			index[key] = entry
			previews[key] = entry.Preview
		}(item, page, key)
	}
	wg.Wait()
	for i := range c.Items {
		item := &c.Items[i]
		if item.Article == nil && len(item.References) > 0 {
			if entry, ok := index[canonicalArticle(item.References[0])]; ok && entry.Article != nil {
				item.Article = entry.Article
			}
		}
	}
	keys := make([]string, 0, len(index))
	for key := range index {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool { return index[keys[i]].Seen.After(index[keys[j]].Seen) })
	retained := map[string]articleCacheEntry{}
	budget := 2
	for _, key := range keys {
		if len(retained) >= 1000 {
			break
		}
		entryJSON, _ := json.Marshal(index[key])
		keyJSON, _ := json.Marshal(key)
		size := len(entryJSON) + len(keyJSON) + 2
		if budget+size > 1<<20 {
			continue
		}
		retained[key] = index[key]
		budget += size
	}
	index = retained
	raw, _ := json.Marshal(index)
	_ = atomicfile.Write(filepath.Join(cacheDir, "index.json"), raw, 0600)
	pruneArticleFiles(dir, index)
	log.Printf("news article cache_hits=%d pages_fetched=%d unavailable=%d", hits, fetched, unavailable)
	return previews
}
func cachedArticleValid(dir string, descriptor *snapshot.NewsArticle) bool {
	if descriptor.Validate() != nil {
		return false
	}
	f, err := os.Open(filepath.Join(dir, descriptor.Name))
	if err != nil {
		return false
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, snapshot.MaxNewsArticleBytes+1))
	return err == nil && len(raw) == descriptor.Bytes && snapshot.Digest(raw) == descriptor.SHA256
}
func pruneArticleFiles(dir string, index map[string]articleCacheEntry) {
	keep := map[string]bool{}
	for _, entry := range index {
		if entry.Article != nil && entry.Article.Validate() == nil {
			keep[entry.Article.Name] = true
		}
	}
	// Keep documents referenced by the currently served publication during a swap.
	if f, err := os.Open(filepath.Join(dir, "manifest.json")); err == nil {
		raw, _ := io.ReadAll(io.LimitReader(f, snapshot.MaxManifest+1))
		f.Close()
		var envelope snapshot.Envelope
		var m snapshot.Manifest
		if len(raw) <= snapshot.MaxManifest && json.Unmarshal(raw, &envelope) == nil && json.Unmarshal(envelope.Payload, &m) == nil && m.Threats != nil {
			for _, item := range m.Threats.Items {
				if item.Article != nil && item.Article.Validate() == nil {
					keep[item.Article.Name] = true
				}
			}
		}
	}
	entries, _ := os.ReadDir(dir)
	for _, entry := range entries {
		if snapshot.NewsArticleName.MatchString(entry.Name()) && !keep[entry.Name()] {
			_ = os.Remove(filepath.Join(dir, entry.Name()))
		}
	}
}
