package news

import (
	"bytes"
	"context"
	"image"
	"image/jpeg"
	"strings"
	"testing"
)

func TestPublisherDeclaredPreviewOnly(t *testing.T) {
	raw := []byte(`<html><body><img src="https://tracker.test/pixel"></body><head><meta property="og:image" content="/cover.jpg"><meta name="twitter:image" content="/other.jpg"></head></html>`)
	if got := previewImage(raw, "https://example.test/article"); got != "https://example.test/cover.jpg" {
		t.Fatal(got)
	}
	if got := previewImage([]byte(`<html><img src="/pixel"></html>`), "https://example.test/a"); got != "" {
		t.Fatal("arbitrary/tracking image used", got)
	}
}
func TestImageReencodingLimitsAndFailure(t *testing.T) {
	var buf bytes.Buffer
	jpeg.Encode(&buf, image.NewRGBA(image.Rect(0, 0, 1600, 900)), nil)
	data, e := normalizeImage(buf.Bytes())
	if e != nil {
		t.Fatal(e)
	}
	cfg, format, e := image.DecodeConfig(bytes.NewReader(data))
	if e != nil || format != "jpeg" || cfg.Width > 1200 || cfg.Height > 800 {
		t.Fatal(cfg, format, e)
	}
	for _, raw := range [][]byte{[]byte(`<svg onload="bad()"/>`), []byte("not an image")} {
		if _, e = normalizeImage(raw); e == nil {
			t.Fatal("non-raster accepted")
		}
	}
	buf.Reset()
	jpeg.Encode(&buf, image.NewRGBA(image.Rect(0, 0, 1, 1)), nil)
	if _, e = normalizeImage(buf.Bytes()); e == nil {
		t.Fatal("tracking pixel accepted")
	}
	if _, e = imageGET(context.Background(), client(strings.Repeat("x", 1025), 200), "https://example.test/image", 1024); e == nil {
		t.Fatal("unbounded media response accepted")
	}
}
