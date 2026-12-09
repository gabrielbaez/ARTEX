package server

import (
	"log"
	"net/http"
	"regexp"
	"strconv"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/server/perm"
)

// Private chats (epic gabrielbaez/ARTEX#1, phase P6b). A chat (conversations row) belongs to
// the person who created it; tasks stay shared. Who may do what:
//
//	                                         owner   other user   admin
//	see it in the list                       yes     no           only with ?scope=all
//	open it (messages, detail, pins list)    yes     404          read-only, audited (chat.viewed)
//	send, upload, rename, pin, profile, gate yes     404          403
//	revoke a pin, stop a run, delete         yes     404          yes (audited)
//
// A chat nobody owns (made before the owner column, started by a trigger, or whose owner was
// deleted) is the admins': they read it and may stop or delete it, and assign it an owner. An admin
// may assign any chat to themselves; that is audited (chat.owner_assigned) like any assignment.
//
// Every route that names a chat decides here, in convAccess, and no handler compares owners
// itself. Anything that is not a clear yes is a no, and a no for someone who may not know the
// chat exists is the same 404, with the same body, as for an id that does not exist, so ids
// cannot be probed.

// chatDirName is the one spelling of a chat's directory name: conv-<id>, with no sign and no leading
// zero. The session directory, the spill directory and the session id of its model calls use it.
var chatDirName = regexp.MustCompile(`^conv-([1-9][0-9]{0,17})$`)

// parseChatDir is the chat that a directory or session name stands for. Any other name is not a chat
// directory, including another spelling of one (conv-007), so no two names reach one chat.
func parseChatDir(name string) (int64, bool) {
	m := chatDirName.FindStringSubmatch(name)
	if m == nil {
		return 0, false
	}
	id, err := strconv.ParseInt(m[1], 10, 64)
	return id, err == nil
}

type convLevel int

const (
	convNone      convLevel = iota // not the owner and not an admin
	convAdminRead                  // an admin who does not own the chat
	convOwner                      // the chat's owner
)

// convNeed is what a route needs of the caller.
type convNeed int

const (
	convNeedRead     convNeed = iota // the owner, or an admin reading (written to the audit log)
	convNeedOwner                    // the owner only: speak in the chat or change it
	convNeedModerate                 // the owner, or an admin: stop a run, delete the chat, revoke a pin
)

func (n convNeed) allows(l convLevel) bool {
	switch n {
	case convNeedOwner:
		return l == convOwner
	case convNeedRead, convNeedModerate:
		return l >= convAdminRead
	}
	return false
}

// convLevelOf is the level p has on c. The owner is checked before the role, so an admin
// who owns a chat is its owner. A caller without a user, or a chat that is not there, has none.
func convLevelOf(p *Principal, c *db.Conversation) convLevel {
	switch {
	case p == nil || p.UserID <= 0 || c == nil:
		return convNone
	case c.CreatedByUserID != nil && *c.CreatedByUserID == p.UserID:
		return convOwner
	case p.allows(perm.Admin):
		return convAdminRead
	}
	return convNone
}

const errConvNotFound = "conversation not found"

// convDenied is an answer convAccessCore chose instead of a chat.
type convDenied struct {
	status int
	msg    string
}

// convAccessCore resolves chat id for the caller of r, or says how to refuse. It fails
// closed: a principal or a chat that cannot be read refuses (503), never lets through.
// A caller who may not know the chat gets 404 whether or not it exists; an admin who may read
// but not change it gets 403. An admin's read of a chat they do not own is written to the audit
// log before the chat is returned, and a read whose event cannot be written is refused (503).
func (s *Server) convAccessCore(r *http.Request, pg *db.DB, id int64, need convNeed) (*db.Conversation, convLevel, *convDenied) {
	return s.convAccessFor(r, pg, id, need, false)
}

// convAccessFor is convAccessCore that can also let an admin through a chat that is gone (the chat
// is then nil, and the level an admin's): the files a deleted chat left behind are still the
// admin's to read and remove. Anyone else is refused as for any chat they may not know.
func (s *Server) convAccessFor(r *http.Request, pg *db.DB, id int64, need convNeed, adminOnMissing bool) (*db.Conversation, convLevel, *convDenied) {
	p, err := s.requestPrincipal(r)
	if err != nil {
		logSessionStoreError("reading the caller of a chat request", err)
		return nil, convNone, &convDenied{503, errDataSourceUnavailable}
	}
	if p == nil {
		return nil, convNone, &convDenied{401, "Unauthorized"}
	}
	c, err := pg.GetConversation(id)
	if err != nil {
		log.Printf("[conv %d] reading the chat for an access check: %v", id, err)
		return nil, convNone, &convDenied{503, errDataSourceUnavailable}
	}
	if c == nil && adminOnMissing && p.allows(perm.Admin) {
		return nil, convAdminRead, nil
	}
	level := convLevelOf(p, c)
	switch {
	case level == convNone:
		return nil, convNone, &convDenied{404, errConvNotFound}
	case !need.allows(level):
		return nil, level, &convDenied{403, "Forbidden"}
	}
	if need == convNeedRead && level == convAdminRead {
		if err := s.auditChatViewed(r, pg, p, c); err != nil {
			log.Printf("[conv %d] writing the chat.viewed audit event: %v", id, err)
			return nil, level, &convDenied{503, errDataSourceUnavailable}
		}
	}
	return c, level, nil
}

// convAccess is convAccessCore that writes the refusal. ok is false when it did.
func (s *Server) convAccess(w http.ResponseWriter, r *http.Request, pg *db.DB, id int64, need convNeed) (*db.Conversation, convLevel, bool) {
	c, level, denied := s.convAccessCore(r, pg, id, need)
	if denied != nil {
		writeErr(w, denied.status, denied.msg)
		return nil, level, false
	}
	return c, level, true
}

// convByID resolves the {id} path value to a chat the caller may use as need says.
func (s *Server) convByID(w http.ResponseWriter, r *http.Request, need convNeed) (*db.DB, *db.Conversation, bool) {
	pg, c, _, ok := s.convByIDLevel(w, r, need)
	return pg, c, ok
}

// convByIDLevel is convByID that also returns the caller's level.
func (s *Server) convByIDLevel(w http.ResponseWriter, r *http.Request, need convNeed) (*db.DB, *db.Conversation, convLevel, bool) {
	pg := s.pg(w)
	if pg == nil {
		return nil, nil, convNone, false
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad conversation id")
		return nil, nil, convNone, false
	}
	c, level, ok := s.convAccess(w, r, pg, id, need)
	return pg, c, level, ok
}

// requireCaller is the person behind r for a handler that acts for them: 503 when the
// session store cannot be read, 401 without a session user. No session means nobody owns
// what the handler would make.
func (s *Server) requireCaller(w http.ResponseWriter, r *http.Request) (*Principal, bool) {
	p, err := s.requestPrincipal(r)
	switch {
	case err != nil:
		logSessionStoreError("reading the caller of a chat request", err)
		writeErr(w, 503, errDataSourceUnavailable)
	case p == nil || p.UserID <= 0:
		writeErr(w, 401, "Unauthorized")
	default:
		return p, true
	}
	return nil, false
}

// ---------- audit events ----------

// Chat events in the identity audit log. Detail is ids only, as everywhere in this log, and
// never a message; a deleted chat's title is kept because the chat is gone.
const (
	auditEventChatViewed        = "chat.viewed"         // an admin read a chat they do not own, once per session and chat
	auditEventChatStopped       = "chat.stopped"        // a run was stopped, by the owner or an admin
	auditEventChatDeleted       = "chat.deleted"        // a chat was deleted, by the owner or an admin
	auditEventChatOwnerAssigned = "chat.owner_assigned" // an admin gave a chat an owner
)

// Reasons of chat.stopped and chat.deleted: who acted.
const (
	auditReasonChatOwner = "chat_owner"
	auditReasonChatAdmin = "chat_admin"
)

func chatDetail(c *db.Conversation) map[string]any {
	return map[string]any{"conversation_id": c.ID, "owner_user_id": c.CreatedByUserID}
}

// auditChatViewed writes chat.viewed for p reading c, once for each session. A session
// without an id (a token from before session rows) cannot be told apart, so each of its
// reads is written. The error is returned: the read is what the event records, and it does
// not happen without it.
func (s *Server) auditChatViewed(r *http.Request, pg *db.DB, p *Principal, c *db.Conversation) error {
	e := p.actor(db.AuditEvent{Event: auditEventChatViewed, Outcome: db.AuditSuccess,
		SubjectUserID: c.CreatedByUserID, ClientIP: clientIP(r, s.trustedProxies), Detail: chatDetail(c)})
	if p.SessionID == "" {
		return pg.AppendAudit(e)
	}
	_, err := pg.AppendChatViewOnce(p.SessionID, c.ID, e)
	return err
}

// auditChat records a stop or a delete the caller did on c, after it took effect.
func (s *Server) auditChat(r *http.Request, event string, level convLevel, c *db.Conversation, extra map[string]any) {
	reason := auditReasonChatAdmin
	if level == convOwner {
		reason = auditReasonChatOwner
	}
	detail := chatDetail(c)
	for k, v := range extra {
		detail[k] = v
	}
	s.auditAsCaller(r, db.AuditEvent{Event: event, Outcome: db.AuditSuccess, Reason: reason, SubjectUserID: c.CreatedByUserID, Detail: detail})
}

// auditAsCaller writes e with the person behind r as its actor, when there is one.
func (s *Server) auditAsCaller(r *http.Request, e db.AuditEvent) {
	if p := s.decisionPrincipal(r); p != nil && p.UserID > 0 {
		e = p.actor(e)
	}
	s.audit(r, e)
}

// ---------- owner assignment ----------

// convAssignOwner (PUT /api/conversations/{id}/owner, admin) gives a chat an owner: the way
// an unowned chat becomes someone's. The new owner must exist and be enabled.
func (s *Server) convAssignOwner(w http.ResponseWriter, r *http.Request) {
	pg, c, ok := s.convByID(w, r, convNeedModerate)
	if !ok {
		return
	}
	var req struct {
		UserID int64 `json:"user_id"`
	}
	if !decodeConversationRequest(w, r, &req) {
		return
	}
	if req.UserID <= 0 {
		writeErr(w, 400, "user_id is required")
		return
	}
	u, err := pg.GetUserByID(req.UserID)
	switch {
	case err != nil:
		log.Printf("[conv %d] reading the new owner: %v", c.ID, err)
		writeErr(w, 503, errDataSourceUnavailable)
		return
	case u == nil:
		writeErr(w, 404, "user not found")
		return
	case u.DisabledAt != nil:
		writeErr(w, 400, "the user is disabled")
		return
	}
	from, found, err := pg.AssignConversationOwner(c.ID, u.ID)
	switch {
	case err != nil:
		log.Printf("[conv %d] assigning the owner: %v", c.ID, err)
		writeErr(w, 500, "could not assign the owner")
		return
	case !found:
		writeErr(w, 404, errConvNotFound)
		return
	}
	if from == nil || *from != u.ID {
		s.auditAsCaller(r, db.AuditEvent{Event: auditEventChatOwnerAssigned, Outcome: db.AuditSuccess, SubjectUserID: &u.ID,
			Detail: map[string]any{"conversation_id": c.ID, "from_user_id": from, "to_user_id": u.ID}})
	}
	c.CreatedByUserID = &u.ID
	writeJSON(w, 200, s.convItem(c))
}

// ---------- list items ----------

// conversationListItem is a chat as the list and the chat endpoints report it: the row, whether
// a turn is running and the owner's names (null for an unowned chat or a deleted owner).
type conversationListItem struct {
	*db.Conversation
	Running bool        `json:"running"`
	Owner   *UserRefDTO `json:"owner"`
}

// convItems turns chats into list items, resolving every owner with one query.
func (s *Server) convItems(cs []*db.Conversation) []conversationListItem {
	var ids []int64
	for _, c := range cs {
		if c.CreatedByUserID != nil {
			ids = append(ids, *c.CreatedByUserID)
		}
	}
	refs := s.userRefs(positiveIDs(ids))
	items := make([]conversationListItem, 0, len(cs))
	s.chatMu.Lock()
	defer s.chatMu.Unlock()
	for _, c := range cs {
		item := conversationListItem{Conversation: c, Running: s.chatBusy[s.convBusyKey(c.ID)]}
		if c.CreatedByUserID != nil {
			item.Owner = refs[*c.CreatedByUserID]
		}
		items = append(items, item)
	}
	return items
}

func (s *Server) convItem(c *db.Conversation) conversationListItem {
	return s.convItems([]*db.Conversation{c})[0]
}

// convListScope reads ?scope=: "" and "mine" list the caller's own chats, "all" lists everyone's
// and is for admins. Any other value is an error.
func convListScope(r *http.Request, p *Principal) (all bool, denied *convDenied) {
	switch r.URL.Query().Get("scope") {
	case "", "mine":
		return false, nil
	case "all":
		if !p.allows(perm.Admin) {
			return false, &convDenied{403, "Forbidden"}
		}
		return true, nil
	}
	return false, &convDenied{400, "scope must be all"}
}
