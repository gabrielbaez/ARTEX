//go:build embedui

package server

import (
	"io/fs"
	"strings"
	"testing"
)

// Serves the real embedded UI (build it first: `cd web && npm run build:static`,
// copy web/out to server/webui/dist, then `go test -tags embedui ./server -run CSP`).
func TestEmbeddedUICSPCoversInlineScripts(t *testing.T) {
	dist, err := fs.Sub(webuiDist, "webui/dist")
	if err != nil {
		t.Fatal(err)
	}
	h := (&Server{}).Handler()

	pages, failures := checkServedPages(t, h, dist, nil)
	if pages < 20 {
		t.Fatalf("only %d HTML pages checked: is the UI built?", pages)
	}
	if len(failures) > 0 {
		t.Fatalf("inline scripts a browser would block:\n%s", strings.Join(failures, "\n"))
	}

	// Mutation: with one hash dropped the same check must fail, because every
	// hash in the manifest comes from some served page.
	if _, failures = checkServedPages(t, h, dist, func(c string) string { return dropOneHash(t, c) }); len(failures) == 0 {
		t.Fatal("dropping a hash from the policy went unnoticed")
	}
}
