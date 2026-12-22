package explorer

import (
	"strings"
	"testing"
)

// TestSEO: every page has one title (no doubled "Veinium Explorer"), a description, a canonical URL and share
// tags; robots.txt and sitemap.xml are real text/XML files, not the HTML app shell.
func TestSEO(t *testing.T) {
	st := newSite(t, Config{})
	_, body, _ := st.get(t, "/")
	if strings.Count(body, "Veinium Explorer · Veinium Explorer") > 0 || strings.Count(body, "<title>") != 1 {
		t.Fatal("home title doubled or missing")
	}
	mustContain(t, "home seo", body, `<meta name="description" content="Block explorer for`, `<link rel="canonical" href="http://127.0.0.1:`,
		`property="og:image" content="https://veinium.org/assets/logo/og.jpg?v=og5"`, `name="twitter:card" content="summary_large_image"`,
		`application/ld+json`, `"logo":"https://veinium.org/assets/logo/icon-512.png"`)
	_, body, _ = st.get(t, "/network")
	mustContain(t, "network seo", body, "<title>Network · Veinium Explorer</title>", `/network">`)
	if strings.Contains(body, "application/ld+json") {
		t.Fatal("JSON-LD expected on the home page only")
	}
	if strings.Contains(body, `name="robots"`) {
		t.Fatal("the network page must stay indexable")
	}
	_, body, _ = st.get(t, "/block/0")
	mustContain(t, "testnet block page", body, `<meta name="robots" content="noindex,follow">`)
	code, body, hdr := st.get(t, "/robots.txt")
	if code != 200 || !strings.HasPrefix(hdr.Get("Content-Type"), "text/plain") || !strings.Contains(body, "Disallow: /api/") || !strings.Contains(body, "/sitemap.xml") {
		t.Fatalf("robots.txt %d %q %q", code, hdr.Get("Content-Type"), body)
	}
	code, body, hdr = st.get(t, "/sitemap.xml")
	if code != 200 || !strings.HasPrefix(hdr.Get("Content-Type"), "application/xml") || !strings.Contains(body, "/parents</loc>") {
		t.Fatalf("sitemap.xml %d %q %q", code, hdr.Get("Content-Type"), body)
	}
}
