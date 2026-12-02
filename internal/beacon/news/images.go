package news

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"image"
	_ "image/gif"
	"image/jpeg"
	_ "image/png"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/image/draw"
	_ "golang.org/x/image/webp"
	"golang.org/x/net/html"
	"shixpeer.com/ward/internal/atomicfile"
	"shixpeer.com/ward/internal/netpolicy"
	"shixpeer.com/ward/internal/snapshot"
)

// Only publisher-declared preview images are fetched, from explicit image hosts.
// They become small re-encoded JPEGs on Ward; the Mac never contacts the publisher.
func enrichImages(ctx context.Context, dir string, c *snapshot.ThreatCatalog, hosts []string, articlePreviews ...map[string]string) {
	if len(hosts) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	client, e := netpolicy.Client("", hosts)
	if e != nil {
		return
	}
	client.Timeout = 12 * time.Second
	index := map[string]snapshot.NewsImage{}
	if raw, e := os.ReadFile(filepath.Join(dir, ".news-image-index.json")); e == nil && len(raw) <= 256<<10 {
		_ = json.Unmarshal(raw, &index)
	}
	next := map[string]snapshot.NewsImage{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	slots := make(chan struct{}, 4)
	for i := range c.Items {
		item := &c.Items[i]
		key := item.Source + "\x00" + item.ID
		if old, ok := index[key]; ok && snapshot.NewsImageName.MatchString(old.Name) {
			if data, e := os.ReadFile(filepath.Join(dir, old.Name)); e == nil && len(data) <= 512<<10 {
				digest := sha256.Sum256(data)
				if hex.EncodeToString(digest[:]) == old.SHA256 {
					item.Image = &old
					mu.Lock()
					next[key] = old
					mu.Unlock()
					continue
				}
			}
		}
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			continue
		}
		wg.Add(1)
		go func(item *snapshot.ThreatItem, key string) {
			defer wg.Done()
			defer func() { <-slots }()
			if len(item.References) == 0 {
				return
			}
			page := item.References[0]
			if netpolicy.URL(page, hosts) != nil {
				return
			}
			source := ""
			known := false
			if len(articlePreviews) > 0 {
				source, known = articlePreviews[0][canonicalArticle(page)]
			}
			if !known {
				raw, err := imageGET(ctx, client, page, 2<<20)
				if err != nil {
					return
				}
				source = previewImage(raw, page)
			}
			if netpolicy.URL(source, hosts) != nil {
				return
			}
			raw, e := imageGET(ctx, client, source, 4<<20)
			if e != nil {
				return
			}
			data, e := normalizeImage(raw)
			if e != nil {
				return
			}
			digest := sha256.Sum256(data)
			hash := hex.EncodeToString(digest[:])
			name := "news-" + hash + ".jpg"
			if e = atomicfile.Write(filepath.Join(dir, name), data, 0644); e != nil {
				return
			}
			img := snapshot.NewsImage{Name: name, SHA256: hash, Credit: item.Publisher, SourceURL: source}
			item.Image = &img
			mu.Lock()
			next[key] = img
			mu.Unlock()
		}(item, key)
	}
	wg.Wait()
	raw, _ := json.Marshal(next)
	_ = atomicfile.Write(filepath.Join(dir, ".news-image-index.json"), raw, 0600)
	// Bounded public media retention, with current references protected.
	entries, _ := os.ReadDir(dir)
	type asset struct {
		name string
		date time.Time
	}
	old := []asset{}
	keep := map[string]bool{}
	for _, v := range next {
		keep[v.Name] = true
	}
	for _, entry := range entries {
		if snapshot.NewsImageName.MatchString(entry.Name()) {
			if info, e := entry.Info(); e == nil {
				old = append(old, asset{entry.Name(), info.ModTime()})
			}
		}
	}
	sort.Slice(old, func(i, j int) bool { return old[i].date.Before(old[j].date) })
	count := len(old)
	for _, f := range old {
		if !keep[f.name] && (count > 256 || time.Since(f.date) > 7*24*time.Hour) {
			if os.Remove(filepath.Join(dir, f.name)) == nil {
				count--
			}
		}
	}
}
func imageGET(ctx context.Context, client *http.Client, raw string, limit int64) ([]byte, error) {
	req, e := http.NewRequestWithContext(ctx, "GET", raw, nil)
	if e != nil {
		return nil, e
	}
	req.Header.Set("User-Agent", "Ward-News/1.0 (+https://ward.shixpeer.com)")
	res, e := client.Do(req)
	if e != nil {
		return nil, e
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return nil, errors.New("image source unavailable")
	}
	data, e := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if e != nil || int64(len(data)) > limit {
		return nil, errors.New("news media exceeds limit")
	}
	return data, nil
}
func previewImage(raw []byte, page string) string {
	doc, e := html.Parse(bytes.NewReader(raw))
	if e != nil {
		return ""
	}
	result := ""
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if result != "" {
			return
		}
		if n.Type == html.ElementNode && n.Data == "meta" {
			attrs := map[string]string{}
			for _, a := range n.Attr {
				attrs[strings.ToLower(a.Key)] = a.Val
			}
			key := strings.ToLower(attrs["property"])
			if key == "" {
				key = strings.ToLower(attrs["name"])
			}
			if key == "og:image" || key == "twitter:image" {
				if base, e := url.Parse(page); e == nil {
					if u, e := url.Parse(attrs["content"]); e == nil && attrs["content"] != "" {
						result = base.ResolveReference(u).String()
					}
				}
			}
		}
		for child := n.FirstChild; child != nil; child = child.NextSibling {
			walk(child)
		}
	}
	walk(doc)
	return result
}
func normalizeImage(raw []byte) ([]byte, error) {
	cfg, _, e := image.DecodeConfig(bytes.NewReader(raw))
	if e != nil || cfg.Width < 200 || cfg.Height < 100 || cfg.Width > 8000 || cfg.Height > 8000 || int64(cfg.Width)*int64(cfg.Height) > 16000000 {
		return nil, errors.New("unsupported news image dimensions")
	}
	src, _, e := image.Decode(bytes.NewReader(raw))
	if e != nil {
		return nil, e
	}
	w, h := cfg.Width, cfg.Height
	if w > 1200 {
		h = h * 1200 / w
		w = 1200
	}
	if h > 800 {
		w = w * 800 / h
		h = 800
	}
	dest := image.NewRGBA(image.Rect(0, 0, w, h))
	draw.ApproxBiLinear.Scale(dest, dest.Bounds(), src, src.Bounds(), draw.Src, nil)
	var buf bytes.Buffer
	if e = jpeg.Encode(&buf, dest, &jpeg.Options{Quality: 78}); e != nil || buf.Len() > 512<<10 {
		return nil, errors.New("news preview too large")
	}
	return buf.Bytes(), nil
}
