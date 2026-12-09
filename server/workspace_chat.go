package server

import (
	"log"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// Private chats in the workspace. A chat's files live in directories named conv-<id> (its session
// directory under sessions/, its spilled output under spill/sessions/), so a path that has such a
// segment is the chat's and is held to its access:
//
//   - reading (list, read, download) is the owner's, or an admin's, and an admin's read is audited
//     like reading the chat (chat.viewed);
//   - changing (write, mkdir, delete, upload) is the owner's or an admin's;
//   - anyone else is answered "path does not exist", the same for a chat that is not there, so
//     the ids and the files inside cannot be probed;
//   - the directory of a chat nobody can find (the chat was deleted, its files were not) is an admin's;
//   - a directory listing leaves out the conv-<id> entries the caller has no access to.
//
// The check runs on the path after symlinks are resolved and on the entry itself, so a link into
// a chat's directory from anywhere in the workspace is held to the chat's access too, and
// segments are compared lower-cased and without trailing dots or spaces (the spellings a
// case-insensitive or Windows disk resolves to the same directory). Segments are looked at
// anywhere in the path, not only first.
//
// Browsing the workspace root itself is the admin's. Everyone else reaches their files by path:
// tasks/<id> from a task, sessions/conv-<id> from their chat; the web app links both.

var wsChatDir = regexp.MustCompile(`^conv-([0-9]{1,18})$`)

// wsChatIDs lists the chats that the segments of rel (a slash-separated path under the workspace
// root) name.
func wsChatIDs(rel string) []int64 {
	var ids []int64
	for _, seg := range strings.Split(rel, "/") {
		seg = strings.ToLower(strings.TrimRight(seg, ". "))
		if m := wsChatDir.FindStringSubmatch(seg); m != nil {
			id, _ := strconv.ParseInt(m[1], 10, 64)
			if !slices.Contains(ids, id) {
				ids = append(ids, id)
			}
		}
	}
	return ids
}

// wsGuard holds the request's workspace path to the access rules above. need is what the
// operation needs of a chat (convNeedRead to look, convNeedModerate to change). It reports false
// after writing the refusal.
func (s *Server) wsGuard(w http.ResponseWriter, r *http.Request, cp confinedPath, need convNeed) bool {
	rel, err := filepath.Rel(cp.realRoot, cp.realPath)
	if err != nil {
		writeErr(w, 400, "invalid path")
		return false
	}
	var chatIDs []int64
	for _, p := range []string{rel, entryRel(cp)} {
		if p == "" {
			continue
		}
		for _, id := range wsChatIDs(filepath.ToSlash(p)) {
			if !slices.Contains(chatIDs, id) {
				chatIDs = append(chatIDs, id)
			}
		}
	}
	root := rel == "."
	if !root && len(chatIDs) == 0 {
		return true
	}
	p, err := s.requestPrincipal(r)
	if err != nil {
		logSessionStoreError("reading the caller of a workspace request", err)
		writeErr(w, 503, errDataSourceUnavailable)
		return false
	}
	if p == nil {
		writeErr(w, 401, "Unauthorized")
		return false
	}
	admin := slices.Contains(p.Roles, db.RoleAdmin)
	if root && !admin {
		writeErr(w, 403, "Forbidden")
		return false
	}
	if len(chatIDs) == 0 {
		return true
	}
	if s.m.pg == nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return false
	}
	for _, id := range chatIDs {
		c, err := s.m.pg.GetConversation(id)
		if err != nil {
			log.Printf("[conv %d] reading the chat for a workspace request: %v", id, err)
			writeErr(w, 503, errDataSourceUnavailable)
			return false
		}
		if c == nil {
			if !admin {
				writeErr(w, 404, "path does not exist")
				return false
			}
			continue
		}
		if _, _, denied := s.convAccessCore(r, s.m.pg, id, need); denied != nil {
			if denied.status == 404 || denied.status == 403 {
				writeErr(w, 404, "path does not exist")
			} else {
				writeErr(w, denied.status, denied.msg)
			}
			return false
		}
	}
	return true
}

func entryRel(cp confinedPath) string {
	if cp.entryPath == "" {
		return ""
	}
	rel, err := filepath.Rel(cp.realRoot, cp.entryPath)
	if err != nil {
		return ""
	}
	return rel
}

// wsFilterChatEntries leaves out of a directory listing the conv-<id> entries the caller has no
// access to. A listing that cannot tell who may see what is refused: false after the 503.
func (s *Server) wsFilterChatEntries(w http.ResponseWriter, r *http.Request, entries []wsEntry) ([]wsEntry, bool) {
	var ids []int64
	for _, e := range entries {
		ids = append(ids, wsChatIDs(e.Name)...)
	}
	if len(ids) == 0 {
		return entries, true
	}
	p, err := s.requestPrincipal(r)
	if err != nil {
		logSessionStoreError("reading the caller of a workspace request", err)
		writeErr(w, 503, errDataSourceUnavailable)
		return nil, false
	}
	var chats []*db.Conversation
	if s.m.pg != nil {
		if chats, err = s.m.pg.GetConversationsByIDs(ids); err != nil {
			log.Printf("reading the chats of a workspace listing: %v", err)
			writeErr(w, 503, errDataSourceUnavailable)
			return nil, false
		}
	}
	level := map[int64]convLevel{}
	for _, c := range chats {
		level[c.ID] = convLevelOf(p, c)
	}
	admin := p != nil && slices.Contains(p.Roles, db.RoleAdmin)
	out := entries[:0:0]
	for _, e := range entries {
		keep := true
		for _, id := range wsChatIDs(e.Name) {
			if _, exists := level[id]; exists {
				keep = keep && level[id] != convNone
			} else {
				keep = keep && admin // the chat is gone: its leftover directory is the admin's
			}
		}
		if keep {
			out = append(out, e)
		}
	}
	return out, true
}
