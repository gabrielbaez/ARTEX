package server

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"
)

// The helpers below recompute, in Go and independently of web/scripts/csp-hashes.mjs,
// what a browser enforces: every inline executable <script> in a served page must
// match a 'sha256-...' source of that page's script-src.

var (
	inlineScriptRE = regexp.MustCompile(`(?is)<script\b([^>]*)>(.*?)</script\s*>`)
	srcAttrRE      = regexp.MustCompile(`(?i)\ssrc\s*=`)
	typeAttrRE     = regexp.MustCompile(`(?i)\stype\s*=\s*["']?([^"'\s>]*)`)
	execTypeRE     = regexp.MustCompile(`(?i)^(|module|(text|application)/(javascript|ecmascript))$`)
)

func inlineScriptSources(html string) []string {
	var out []string
	for _, m := range inlineScriptRE.FindAllStringSubmatch(html, -1) {
		if srcAttrRE.MatchString(m[1]) {
			continue
		}
		if tm := typeAttrRE.FindStringSubmatch(m[1]); tm != nil && !execTypeRE.MatchString(tm[1]) {
			continue
		}
		sum := sha256.Sum256([]byte(m[2]))
		out = append(out, "'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"'")
	}
	return out
}

// uncoveredScripts returns the inline scripts of html that csp's script-src does
// not allow.
func uncoveredScripts(csp, html string) []string {
	var scriptSrc string
	for _, d := range strings.Split(csp, ";") {
		if d = strings.TrimSpace(d); strings.HasPrefix(d, "script-src ") {
			scriptSrc = " " + d + " "
		}
	}
	var missing []string
	for _, src := range inlineScriptSources(html) {
		if !strings.Contains(scriptSrc, " "+src+" ") {
			missing = append(missing, src)
		}
	}
	return missing
}

// dropOneHash removes the first hash source from csp, the mutation the coverage
// check must notice.
func dropOneHash(t *testing.T, csp string) string {
	t.Helper()
	i := strings.Index(csp, "'sha256-")
	if i < 0 {
		t.Fatal("policy has no hash source")
	}
	j := strings.Index(csp[i+1:], "'")
	return csp[:i] + csp[i+1+j+2:]
}

func cspTestHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return "sha256-" + base64.StdEncoding.EncodeToString(sum[:])
}

func TestConsoleCSPShape(t *testing.T) {
	csp := consoleCSP([]string{cspTestHash("a"), cspTestHash("b")})
	directives := map[string]string{}
	for _, d := range strings.Split(csp, ";") {
		d = strings.TrimSpace(d)
		name, val, _ := strings.Cut(d, " ")
		directives[name] = val
	}
	script := directives["script-src"]
	for _, bad := range []string{"unsafe-inline", "unsafe-eval", "strict-dynamic", "*", "http:", "https:", "data:"} {
		if strings.Contains(script, bad) {
			t.Errorf("script-src contains %q: %s", bad, script)
		}
	}
	if want := "'self' '" + cspTestHash("a") + "' '" + cspTestHash("b") + "'"; script != want {
		t.Errorf("script-src = %q, want %q", script, want)
	}
	for name, want := range map[string]string{
		"default-src":     "'self'",
		"object-src":      "'none'",
		"base-uri":        "'self'",
		"frame-ancestors": "'self'",
		"img-src":         "'self' data: blob:",
		"connect-src":     "'self'",
	} {
		if directives[name] != want {
			t.Errorf("%s = %q, want %q", name, directives[name], want)
		}
	}
}

func TestParseCSPManifest(t *testing.T) {
	good := `{"version":1,"scriptHashes":["` + cspTestHash("a") + `"]}`
	if hs, err := parseCSPManifest([]byte(good)); err != nil || len(hs) != 1 {
		t.Fatalf("good manifest: %v %v", hs, err)
	}
	for name, in := range map[string]string{
		"not json":     `x`,
		"empty":        `{"version":1,"scriptHashes":[]}`,
		"wrong ver":    `{"version":2,"scriptHashes":["` + cspTestHash("a") + `"]}`,
		"injected src": `{"version":1,"scriptHashes":["sha256-AAAA'; script-src *; x '"]}`,
		"unsafe":       `{"version":1,"scriptHashes":["'unsafe-inline'"]}`,
		"short":        `{"version":1,"scriptHashes":["sha256-abc="]}`,
	} {
		if _, err := parseCSPManifest([]byte(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestUncoveredScriptsAndMutation(t *testing.T) {
	page := `<script src="/x.js"></script><script>one()</script><script id="_R_">two()</script>` +
		`<script type="application/json">{"a":1}</script>`
	csp := consoleCSP([]string{cspTestHash("one()"), cspTestHash("two()")})
	if m := uncoveredScripts(csp, page); len(m) != 0 {
		t.Fatalf("covered page reported uncovered: %v", m)
	}
	if m := uncoveredScripts(dropOneHash(t, csp), page); len(m) != 1 {
		t.Fatalf("dropping a hash must leave exactly one script uncovered, got %v", m)
	}
}

// checkServedPages asserts, for every exported HTML page, that the policy the
// handler sends with it covers every inline script in the body it sends. The
// hashes are recomputed from the served bytes, not read from the manifest.
func checkServedPages(t *testing.T, h http.Handler, dist fs.FS, mutate func(string) string) (pages int, failures []string) {
	t.Helper()
	err := fs.WalkDir(dist, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".html") {
			return err
		}
		url := "/" + strings.TrimSuffix(p, "index.html")
		if !strings.HasSuffix(p, "index.html") {
			url = "/" + p
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, url, nil))
		res := rec.Result()
		if res.StatusCode != http.StatusOK {
			failures = append(failures, fmt.Sprintf("%s: status %d", url, res.StatusCode))
			return nil
		}
		csp := res.Header.Get("Content-Security-Policy")
		if mutate != nil {
			csp = mutate(csp)
		}
		pages++
		if m := uncoveredScripts(csp, rec.Body.String()); len(m) > 0 {
			failures = append(failures, fmt.Sprintf("%s: %d inline script(s) not covered, first %s", url, len(m), m[0]))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return pages, failures
}

// The check itself, exercised in the default build over a synthetic export so a
// regression in it shows without building the UI.
func TestCheckServedPagesSynthetic(t *testing.T) {
	dist := fstest.MapFS{
		"index.html":       {Data: []byte(`<html><script>boot()</script></html>`)},
		"login/index.html": {Data: []byte(`<html><script>boot()</script><script>flight([1])</script></html>`)},
	}
	csp := consoleCSP([]string{cspTestHash("boot()"), cspTestHash("flight([1])")})
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", csp)
		name := strings.TrimPrefix(r.URL.Path, "/") + "index.html"
		b, err := fs.ReadFile(dist, name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(b)
	})
	if n, f := checkServedPages(t, h, dist, nil); n != 2 || len(f) != 0 {
		t.Fatalf("pages=%d failures=%v", n, f)
	}
	if _, f := checkServedPages(t, h, dist, func(c string) string { return dropOneHash(t, c) }); len(f) == 0 {
		t.Fatal("dropping a hash went unnoticed")
	}
}
