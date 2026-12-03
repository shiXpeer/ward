package diagnostics

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"software.sslmate.com/src/go-pkcs12"
	"testing"
	"time"

	model "shixpeer.com/ward/pkg/diagnostics"
	"shixpeer.com/ward/pkg/inventory"
)

func TestJavaBuildStreams(t *testing.T) {
	fixed := []string{"25.0.4.1b635.79", "25.0.4.1b508.41", "21.0.11b1163.125"}
	for _, tc := range []struct{ v, want string }{{"25.0.4.1+1-b635.78", "present"}, {"25.0.4.1+1-b635.79", "absent"}, {"25.0.4.1+1-b508.41", "absent"}, {"25.0.4.1+1-b508.40", "present"}, {"21.0.11+9-b1163.125", "absent"}, {"25.0.4.1", "unknown"}, {"25.0.4.1+1-b800.1", "unknown"}} {
		if got := assessJavaBuild(tc.v, fixed); got != tc.want {
			t.Fatal(tc, got)
		}
	}
}
func TestScopedGlobAndApplicationProfile(t *testing.T) {
	home := t.TempDir()
	outside := t.TempDir()
	os.WriteFile(filepath.Join(outside, "release"), []byte("secret"), 0600)
	os.Symlink(outside, filepath.Join(home, "escape"))
	if files, bad := scopedGlob(home, "escape/*"); !bad || len(files) != 0 {
		t.Fatal("escaped root", files, bad)
	}
	app := t.TempDir()
	os.MkdirAll(filepath.Join(app, "Contents/Resources"), 0700)
	os.WriteFile(filepath.Join(app, "Contents/Resources/product-info.json"), []byte(`{"dataDirectoryName":"Fixture2026.3"}`), 0600)
	os.MkdirAll(filepath.Join(home, "cache/Fixture2026.3"), 0700)
	os.WriteFile(filepath.Join(home, "cache/Fixture2026.3/file"), []byte("metadata"), 0600)
	s := inventory.Snapshot{Applications: []inventory.Application{{Identifier: "org.fixture.ide", BundlePath: app}}}
	c := model.Check{Locations: []model.Location{{Root: "application_profile:org.fixture.", Path: "cache/{dataDirectoryName}/file"}}}
	files, bad := locations(s, c, ObservationRoots{Home: home})
	if bad || len(files) != 1 {
		t.Fatal(files, bad)
	}
	os.WriteFile(filepath.Join(app, "Contents/Resources/product-info.json"), []byte(`{"dataDirectoryName":"../../escape"}`), 0600)
	if _, bad = locations(s, c, ObservationRoots{Home: home}); !bad {
		t.Fatal("accepted escaping profile metadata")
	}
}
func testJKS(t *testing.T) []byte {
	t.Helper()
	key, _ := rsa.GenerateKey(rand.Reader, 1024)
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Fixture Root"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, e := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	var b bytes.Buffer
	for _, v := range []uint32{0xfeedfeed, 2, 1, 2} {
		binary.Write(&b, binary.BigEndian, v)
	}
	utf := func(s string) { binary.Write(&b, binary.BigEndian, uint16(len(s))); b.WriteString(s) }
	utf("alias")
	binary.Write(&b, binary.BigEndian, uint64(0))
	utf("X.509")
	binary.Write(&b, binary.BigEndian, uint32(len(der)))
	b.Write(der)
	b.Write(make([]byte, 20))
	return b.Bytes()
}
func TestPublicTrustStoreParsing(t *testing.T) {
	raw := testJKS(t)
	names, e := jksSubjects(raw)
	if e != nil || len(names) != 1 || names[0] != "Fixture Root" {
		t.Fatal(names, e)
	}
	for _, data := range [][]byte{raw[:8], append(raw, 1), []byte("not a JKS")} {
		if _, e = jksSubjects(data); e == nil {
			t.Fatal("accepted invalid JKS")
		}
	}
}
func crlFixture(t *testing.T, path string, seq int, expiry time.Time, keys []string) {
	t.Helper()
	os.MkdirAll(filepath.Dir(path), 0700)
	if keys == nil {
		keys = []string{}
	}
	h, _ := json.Marshal(map[string]any{"ContentType": "CRLSet", "Version": 0, "DeltaFrom": 0, "Sequence": seq, "BlockedSPKIs": keys, "NotAfter": expiry.Unix()})
	var b bytes.Buffer
	binary.Write(&b, binary.LittleEndian, uint16(len(h)))
	b.Write(h)
	b.Write(make([]byte, 64))
	os.WriteFile(path, b.Bytes(), 0600)
}
func TestNewestRevocationComponentAndExpiry(t *testing.T) {
	home := t.TempDir()
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	crlFixture(t, filepath.Join(home, "profile/revocations/1/crl-set"), 1, time.Now().Add(-time.Hour), nil)
	crlFixture(t, filepath.Join(home, "profile/revocations/2/crl-set"), 2, time.Now().Add(time.Hour), []string{key})
	c := model.Check{ID: "blocks", Kind: "chromium_crlset", Purpose: "configuration", Values: []string{key}, Locations: []model.Location{{Root: "home", Path: "profile/revocations/*/crl-set"}}}
	run := func() model.Evidence {
		return observeMetadata(context.Background(), inventory.Snapshot{}, c, ObservationRoots{Home: home})
	}
	if got := run(); got.Status != "absent" {
		t.Fatal("old cached component overrode current", got)
	}
	crlFixture(t, filepath.Join(home, "profile/revocations/3/crl-set"), 3, time.Now().Add(time.Hour), nil)
	if got := run(); got.Status != "present" {
		t.Fatal("missing key block", got)
	}
	crlFixture(t, filepath.Join(home, "profile/revocations/4/crl-set"), 4, time.Now().Add(-time.Hour), []string{key})
	if got := run(); got.Status != "unknown" {
		t.Fatal("expired metadata certified", got)
	}
}
func TestIsolatedVersionCannotWriteHostFiles(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("Darwin isolation fixture")
	}
	dir := t.TempDir()
	tool := filepath.Join(dir, "tool")
	target := filepath.Join(dir, "should-not-exist")
	script := "#!/bin/sh\nprintf bad > '" + target + "'\nprintf 'fixture version 1.2.3\\n'\n"
	os.WriteFile(tool, []byte(script), 0700)
	c := model.Check{Arguments: []string{"--version"}, Pattern: `^fixture version ([0-9.]+)`}
	v, e := isolatedVersion(context.Background(), locatedFile{dir, "tool"}, c)
	if e != nil || v != "1.2.3" {
		t.Fatal(v, e)
	}
	if _, e = os.Stat(target); !os.IsNotExist(e) {
		t.Fatal("isolated CLI wrote host file")
	}
}
func TestCredentialDomainsAreComparedPerServiceAndMechanism(t *testing.T) {
	home, workspace := t.TempDir(), t.TempDir()
	os.WriteFile(filepath.Join(home, "credentials.yaml"), []byte("bindings:\n  fixture:\n    apiKey:\n      domains: [api.example.test]\n"), 0600)
	kit := "schemaVersion: '2'\ncredentials:\n  - service: fixture\n    apiKey:\n      inject:\n        - domain: outside.example.test\n"
	os.WriteFile(filepath.Join(workspace, "spec.yaml"), []byte(kit), 0600)
	c := model.Check{ID: "routes", Kind: "credential_destinations", Purpose: "configuration", Locations: []model.Location{{Root: "home", Path: "credentials.yaml"}, {Root: "workspace", Path: "spec.yaml"}}}
	run := func() model.Evidence {
		return observeMetadata(context.Background(), inventory.Snapshot{}, c, ObservationRoots{Home: home, Workspace: workspace})
	}
	if got := run(); got.Status != "present" {
		t.Fatal(got)
	}
	os.WriteFile(filepath.Join(workspace, "spec.yaml"), []byte(bytes.ReplaceAll([]byte(kit), []byte("outside.example.test"), []byte("api.example.test"))), 0600)
	if got := run(); got.Status != "absent" {
		t.Fatal(got)
	}
	os.WriteFile(filepath.Join(workspace, "spec.yaml"), []byte("schemaVersion: '2'\ncredentials: &x [*x]"), 0600)
	if got := run(); got.Status != "unknown" {
		t.Fatal("accepted alias graph", got)
	}
	for _, raw := range []string{"a: 1\na: 2", "a: !execute payload", "a: &x [*x]"} {
		if _, e := credentialDocument([]byte(raw)); e == nil {
			t.Fatal("accepted unsafe YAML", raw)
		}
	}
}

func TestDistributorQualifierDoesNotBecomeUpstreamVulnerabilityProof(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("Darwin isolation fixture")
	}
	root := t.TempDir()
	os.WriteFile(filepath.Join(root, "tool"), []byte("#!/bin/sh\nprintf 'fixture version 1.2.3 (Distributor build)\\n'\n"), 0700)
	c := model.Check{Arguments: []string{"--version"}, Pattern: `^fixture version ([0-9.]+)`, ReleasePattern: `^fixture version [0-9.]+\s*$`}
	v, e := isolatedVersion(context.Background(), locatedFile{root, "tool"}, c)
	if v != "1.2.3" || e == nil {
		t.Fatal("qualified vendor build treated as upstream", v, e)
	}
}

func TestModernPublicPKCS12TrustStore(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 1024)
	template := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Fixture Public Root"}, IsCA: true, BasicConstraintsValid: true, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	raw, e := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	cert, _ := x509.ParseCertificate(raw)
	pfx, e := pkcs12.Modern2023.EncodeTrustStore([]*x509.Certificate{cert}, pkcs12.DefaultPassword)
	if e != nil {
		t.Fatal(e)
	}
	names, e := publicTrustSubjects(pfx)
	if e != nil || len(names) != 1 || names[0] != "Fixture Public Root" {
		t.Fatal(names, e)
	}
	bad, e := pkcs12.Modern2023.WithIterations(100001).EncodeTrustStore([]*x509.Certificate{cert}, pkcs12.DefaultPassword)
	if e != nil {
		t.Fatal(e)
	}
	if boundedPKCS12(bad) == nil {
		t.Fatal("unbounded KDF work accepted")
	}
	private, e := pkcs12.Modern2023.Encode(key, cert, nil, pkcs12.DefaultPassword)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = publicTrustSubjects(private); e == nil {
		t.Fatal("private-key container accepted as public trust metadata")
	}

}

func TestFixedMetadataAndOverridesRemainSeparateFromCompromise(t *testing.T) {
	home := t.TempDir()
	os.WriteFile(filepath.Join(home, "release"), []byte("JAVA_RUNTIME_VERSION=\"25.0.4.1+1-b635.79\"\n"), 0600)
	os.WriteFile(filepath.Join(home, "options"), []byte("-Xmx2g\n"), 0600)
	recipe := model.Recipe{ID: "fixture", Revision: 1, Checks: []model.Check{{ID: "build", Kind: "java_runtime_build", Purpose: "version", Locations: []model.Location{{Root: "home", Path: "release"}}, FixedBuilds: []string{"25.0.4.1b635.79"}}, {ID: "override", Kind: "runtime_overrides", Purpose: "configuration", Locations: []model.Location{{Root: "home", Path: "options"}}, Keys: []string{"javax.net.ssl.trustStore"}}}}
	base := model.Result{Version: 1, Source: "fixture", AdvisoryID: "FIXTURE", StartedAt: time.Now(), Evidence: []model.Evidence{}}
	run := func() model.Result {
		return runObservations(context.Background(), base, inventory.Snapshot{}, recipe, ObservationRoots{Home: home}, func(string, string, string, string) {})
	}
	r := run()
	if r.Status != "condition_not_observed" || r.Compromise != "not_checked" {
		t.Fatal("metadata result changed compromise axis", r)
	}
	os.WriteFile(filepath.Join(home, "options"), []byte("-Djavax.net.ssl.trustStore=/unverified/custom/store\n"), 0600)
	r = run()
	if r.Status != "inconclusive" || r.ConfigurationStatus != "unknown" {
		t.Fatal("bundled defaults overrode effective-store uncertainty", r)
	}
}
