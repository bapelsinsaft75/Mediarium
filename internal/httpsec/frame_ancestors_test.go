package httpsec

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func frameHeaders(t *testing.T, spec string) (csp, xfo string, bad []string) {
	t.Helper()
	p, err := ParseProxies("none")
	if err != nil {
		t.Fatal(err)
	}
	bad = p.SetFrameAncestors(spec)
	rec := httptest.NewRecorder()
	p.Headers(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	return rec.Header().Get("Content-Security-Policy"), rec.Header().Get("X-Frame-Options"), bad
}

func TestFrameAncestorsDefaultDenies(t *testing.T) {
	csp, xfo, _ := frameHeaders(t, "")
	if !strings.Contains(csp, "frame-ancestors 'none'") || xfo != "DENY" {
		t.Fatalf("default must refuse frames: csp=%q xfo=%q", csp, xfo)
	}
}

func TestFrameAncestorsAllowsListedSites(t *testing.T) {
	csp, xfo, bad := frameHeaders(t, "https://dash.example.com, https://*.example.org:8443/")
	if len(bad) != 0 {
		t.Fatalf("unexpected bad entries %v", bad)
	}
	if !strings.Contains(csp, "frame-ancestors 'self' https://dash.example.com https://*.example.org:8443") {
		t.Fatalf("csp = %q", csp)
	}
	if xfo != "" {
		t.Fatalf("X-Frame-Options must be left out when frames are allowed, got %q", xfo)
	}
}

func TestFrameAncestorsRefusesOddEntries(t *testing.T) {
	csp, xfo, bad := frameHeaders(t, "* 'unsafe-inline' https://ok.example.com/path javascript:alert(1)")
	if len(bad) != 4 {
		t.Fatalf("bad = %v", bad)
	}
	if !strings.Contains(csp, "frame-ancestors 'none'") || xfo != "DENY" {
		t.Fatalf("nothing valid listed, frames must stay refused: csp=%q xfo=%q", csp, xfo)
	}
}
