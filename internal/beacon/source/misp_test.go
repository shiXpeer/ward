package source

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"shixpeer.com/ward/internal/atomicfile"
	"strings"
	"testing"
	"time"
)

func TestMISPCachedPreparationAndValidation(t *testing.T) {
	dir := t.TempDir()
	cache := filepath.Join(dir, "misp-warninglists-v1")
	os.MkdirAll(cache, 0700)
	body := []byte(`{"name":"Synthetic DNS","description":"Fixture","version":1,"type":"cidr","list":["192.0.2.0/24"]}`)
	h := sha1.New()
	fmt.Fprintf(h, "blob %d\x00", len(body))
	h.Write(body)
	sha := hex.EncodeToString(h.Sum(nil))
	tree := fmt.Sprintf(`{"sha":"%s","truncated":false,"tree":[{"path":"lists/fixture/list.json","type":"blob","sha":%q,"size":%d}]}`, strings.Repeat("a", 40), sha, len(body))
	os.WriteFile(filepath.Join(cache, "tree.json"), []byte(tree), 0600)
	atomicfile.JSON(filepath.Join(cache, "checked.json"), map[string]any{"at": time.Now().UTC()})
	os.WriteFile(filepath.Join(cache, sha+".blob"), body, 0600)
	p := &MISPWarningListsProvider{documentSource{Definition{ID: "misp-warninglists", Type: "misp-warninglists", URL: "https://api.github.com/repos/MISP/misp-warninglists/git/trees/main?recursive=1", CAFile: filepath.Join(dir, "never-network-missing-ca.pem"), MaxBytes: 8 << 20}}}
	inputs, e := Prepare(context.Background(), p, dir)
	if e != nil || len(inputs) != 1 {
		t.Fatal(inputs, e)
	}
	count := 0
	if e = Walk(context.Background(), inputs[0], func(a Advisory) error {
		count++
		if a.WarningList == nil || a.KnownExploited || a.Withdrawn || len(a.Affected) > 0 {
			t.Fatal("warning became threat", a)
		}
		return nil
	}); e != nil || count != 1 {
		t.Fatal(e, count)
	}
	// A truncated discovery result cannot silently become full coverage.
	var d map[string]any
	json.Unmarshal([]byte(tree), &d)
	d["truncated"] = true
	atomicfile.JSON(filepath.Join(cache, "tree.json"), d)
	if _, e = Prepare(context.Background(), p, dir); e == nil {
		t.Fatal("accepted truncated collection")
	}
	for _, b := range []string{`{}`, `{"name":"bad","version":0}`, `{"name":"x","version":1,"list":[],"category":"safe"}`} {
		if e = streamMISP(strings.NewReader(b), "lists/fixture/list.json", false, func(Advisory) error { return nil }); e == nil {
			t.Fatal("accepted invalid metadata")
		}
	}
	if gitBlobMatches([]byte("corrupt"), sha) {
		t.Fatal("invalid blob identity accepted")
	}
}
