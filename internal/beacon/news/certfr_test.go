package news

import "testing"

func TestCERTFRCanonicalDomainDeduplication(t *testing.T) {
	a := canonicalArticle("https://www.cert.ssi.gouv.fr/alerte/CERTFR-2026-ALE-0001/?utm_source=rss")
	b := canonicalArticle("https://cert.cyber.gouv.fr/alerte/CERTFR-2026-ALE-0001/")
	if a != b {
		t.Fatal(a, b)
	}
	if a == canonicalArticle("https://cert.cyber.gouv.fr/alerte/CERTFR-2026-ALE-0002/") {
		t.Fatal("different bulletins collapsed")
	}
}
