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
	"github.com/Autumn-27/artex/server/perm"
)

// Private chats in the workspace. A chat's files live in directories named conv-<id> (its session
// directory under sessions/, its spilled output under spill/sessions/), and a finding retest's chat
// works in tasks/retest-<id>, where id is the chat's. A path with such a segment is the chat's and is
// held to its access:
//
//   - reading (list, read, download) is the owner's, or an admin's, and an admin's read is audited
//     like reading the chat (chat.viewed);
//   - writing (write, mkdir, upload) is the owner's alone, as sending to the chat is: what an admin
//     puts there is read by the agent on the owner's next turn;
//   - deleting is the owner's or an admin's; an admin's delete is audited (chat.files_deleted);
//   - anyone else is answered "path does not exist", the same for a chat that is not there, so
//     the ids and the files inside cannot be probed;
//   - the directory of a chat that is gone (its files were not deleted) is an admin's;
//   - a directory listing leaves out the chat entries the caller has no access to.
//
// The check runs on the path after symlinks are resolved and on the entry itself, so a link into
// a chat's directory from anywhere in the workspace is held to the chat's access too, and
// segments are compared lower-cased and without trailing dots or spaces (the spellings a
// case-insensitive or Windows disk resolves to the same directory). Segments are looked at
// anywhere in the path, not only first.
//
// Changing a directory that holds chats (sessions, spill, spill/sessions, tasks, or the workspace
// root) is the admin's, whatever the operation: deleting it deletes every chat's files, and no
// chat access is asked for when the target is not a chat's own directory.
//
// Browsing the workspace root itself is the admin's. Everyone else reaches their files by path:
// tasks/<id> from a task, sessions/conv-<id> from their chat; the web app links both.

// wsRetestDir is a retest chat's task directory, retest-<chat id>, in the canonical form.
var wsRetestDir = regexp.MustCompile(`^retest-([1-9][0-9]{0,17})$`)

// wsHoldsChats are the directories that hold chats' directories, as normalized relative paths.
var wsHoldsChats = []string{"", "sessions", "spill", "spill/sessions", "tasks"}

// wsNormalSegments lower-cases the segments of a slash-separated relative path and trims the
// trailing dots and spaces a Windows or case-insensitive disk ignores.
func wsNormalSegments(rel string) []string {
	segs := strings.Split(rel, "/")
	for i, seg := range segs {
		segs[i] = strings.ToLower(strings.TrimRight(seg, ". "))
	}
	return segs
}

// wsChatIDs lists the chats that the segments of rel (a slash-separated path under the workspace
// root) name: a conv-<id> directory, or a retest chat's tasks/retest-<id>.
func wsChatIDs(rel string) []int64 {
	var ids []int64
	for _, seg := range wsNormalSegments(rel) {
		id, ok := parseChatDir(seg)
		if !ok {
			if m := wsRetestDir.FindStringSubmatch(seg); m != nil {
				id, _ = strconv.ParseInt(m[1], 10, 64)
				ok = true
			}
		}
		if ok && !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	return ids
}

// wsHoldsChatDirs says whether rel is a directory that holds chats' directories.
func wsHoldsChatDirs(rel string) bool {
	var segs []string
	for _, seg := range wsNormalSegments(rel) {
		if seg != "" && seg != "." {
			segs = append(segs, seg)
		}
	}
	return slices.Contains(wsHoldsChats, strings.Join(segs, "/"))
}

// wsOp is what a workspace request does, which decides what it asks of a chat.
type wsOp int

const (
	wsOpRead   wsOp = iota // list, read, download: convNeedRead
	wsOpWrite              // write, mkdir, upload: convNeedOwner
	wsOpDelete             // delete: convNeedModerate
)

func (op wsOp) need() convNeed {
	switch op {
	case wsOpWrite:
		return convNeedOwner
	case wsOpDelete:
		return convNeedModerate
	}
	return convNeedRead
}

// wsChatHit is a chat that a request touches and what the caller is to it. conv is nil for the
// directory of a chat that is gone, which only an admin reaches.
type wsChatHit struct {
	id    int64
	conv  *db.Conversation
	level convLevel
}

// wsGuard holds the request's workspace path to the access rules above. It reports false after
// writing the refusal, and otherwise the chats the request touches (for the audit of a delete).
func (s *Server) wsGuard(w http.ResponseWriter, r *http.Request, cp confinedPath, op wsOp) ([]wsChatHit, bool) {
	rel, err := filepath.Rel(cp.realRoot, cp.realPath)
	if err != nil {
		writeErr(w, 400, "invalid path")
		return nil, false
	}
	paths := []string{filepath.ToSlash(rel)}
	if e := entryRel(cp); e != "" {
		paths = append(paths, filepath.ToSlash(e))
	}
	var ids []int64
	holds := false
	for _, p := range paths {
		for _, id := range wsChatIDs(p) {
			if !slices.Contains(ids, id) {
				ids = append(ids, id)
			}
		}
		holds = holds || wsHoldsChatDirs(p)
	}
	adminOnly := rel == "." || (op != wsOpRead && holds)
	if !adminOnly && len(ids) == 0 {
		return nil, true
	}
	p, err := s.requestPrincipal(r)
	if err != nil {
		logSessionStoreError("reading the caller of a workspace request", err)
		writeErr(w, 503, errDataSourceUnavailable)
		return nil, false
	}
	if p == nil {
		writeErr(w, 401, "Unauthorized")
		return nil, false
	}
	if adminOnly && !p.allows(perm.Admin) {
		writeErr(w, 403, "Forbidden")
		return nil, false
	}
	if len(ids) == 0 {
		return nil, true
	}
	if s.m.pg == nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return nil, false
	}
	var hits []wsChatHit
	for _, id := range ids {
		c, level, denied := s.convAccessFor(r, s.m.pg, id, op.need(), true)
		if denied != nil {
			if denied.status == 404 {
				writeErr(w, 404, "path does not exist")
			} else {
				writeErr(w, denied.status, denied.msg)
			}
			return nil, false
		}
		hits = append(hits, wsChatHit{id, c, level})
	}
	return hits, true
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

// Chat files deleted by someone who is not the chat's owner (an admin), in the identity audit log.
// Detail is the chat, its owner and the path: never what was in the files.
const (
	auditEventChatFilesDeleted = "chat.files_deleted"
)

// auditWsDelete records a delete in the workspace that an admin did in chats that were not theirs
// (or in a directory that holds chats, with no chat to name), after it took effect.
func (s *Server) auditWsDelete(r *http.Request, rel string, hits []wsChatHit, holdsChats bool) {
	wrote := false
	for _, h := range hits {
		if h.level == convOwner {
			continue
		}
		detail := map[string]any{"conversation_id": h.id, "owner_user_id": nil, "path": rel}
		var subject *int64
		if h.conv != nil {
			detail["owner_user_id"], subject = h.conv.CreatedByUserID, h.conv.CreatedByUserID
		}
		s.auditAsCaller(r, db.AuditEvent{Event: auditEventChatFilesDeleted, Outcome: db.AuditSuccess, Reason: auditReasonChatAdmin,
			SubjectUserID: subject, Detail: detail})
		wrote = true
	}
	if !wrote && holdsChats {
		s.auditAsCaller(r, db.AuditEvent{Event: auditEventChatFilesDeleted, Outcome: db.AuditSuccess, Reason: auditReasonChatAdmin,
			Detail: map[string]any{"path": rel}})
	}
}

// wsDeletesChatDirs says whether a delete of cp removes a directory that holds chats.
func wsDeletesChatDirs(cp confinedPath) bool {
	e := entryRel(cp)
	return e != "" && wsHoldsChatDirs(filepath.ToSlash(e))
}

// wsFilterChatEntries leaves out of a directory listing the chat entries the caller has no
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
	admin := p != nil && p.allows(perm.Admin)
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
