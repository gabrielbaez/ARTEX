package server

import (
	"log"
	"net/http"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/server/perm"
)

// An approval request made in a chat carries things the chat owns: the chat's title, the message
// the person had sent, the recorded steps before the call, what the judge was shown, and what the
// tool printed. Approvers decide these requests whoever's chat they come from, so a request keeps
// what a decision needs (the tool, its input, the host, the rule, the reason, the targets) and
// loses the rest for everyone but the chat's owner. An admin who is not the owner keeps the title,
// as in the "all chats" list, and reads the rest by opening the chat, which is audited. A request
// whose chat has been deleted (conversation_id is then empty, from_chat still says where it came
// from) keeps its transcript fields for admins alone, as nobody can be shown to own the chat.

// convLevelsOf is what the caller of r is, for each chat of ids; a chat that cannot be read counts
// as none. The error is a failure to know who the caller is or to read the chats: the answer
// is then refused, not guessed.
func (s *Server) convLevelsOf(r *http.Request, pg *db.DB, ids []int64) (map[int64]convLevel, error) {
	p, err := s.requestPrincipal(r)
	if err != nil {
		return nil, err
	}
	levels := make(map[int64]convLevel, len(ids))
	if len(ids) == 0 {
		return levels, nil
	}
	chats, err := pg.GetConversationsByIDs(ids)
	if err != nil {
		return nil, err
	}
	for _, c := range chats {
		levels[c.ID] = convLevelOf(p, c)
	}
	return levels, nil
}

// scrubApprovalRows removes a chat's title from the rows the caller has no access to. It reports
// false after answering 503 when it cannot tell who may see what.
func (s *Server) scrubApprovalRows(w http.ResponseWriter, r *http.Request, pg *db.DB, rows []db.InterceptApprovalRow) bool {
	var ids []int64
	for i := range rows {
		if rows[i].ConversationID != nil {
			ids = append(ids, *rows[i].ConversationID)
		}
	}
	levels, err := s.convLevelsOf(r, pg, ids)
	if err != nil {
		log.Printf("checking who may see the chats of approval requests: %v", err)
		writeErr(w, 503, errDataSourceUnavailable)
		return false
	}
	for i := range rows {
		if rows[i].ConversationID != nil && levels[*rows[i].ConversationID] == convNone {
			rows[i].ConvTitle = ""
		}
	}
	return true
}

// scrubApprovalDetail removes the chat's data from one request's detail unless the caller owns
// the chat (see above for who sees what).
func (s *Server) scrubApprovalDetail(w http.ResponseWriter, r *http.Request, pg *db.DB, d *db.InterceptDetail) bool {
	if d.Audit == nil && d.ConversationID == nil {
		return true
	}
	var level convLevel
	if d.ConversationID != nil {
		levels, err := s.convLevelsOf(r, pg, []int64{*d.ConversationID})
		if err != nil {
			log.Printf("checking who may see the chat of an approval request: %v", err)
			writeErr(w, 503, errDataSourceUnavailable)
			return false
		}
		level = levels[*d.ConversationID]
		if level == convNone {
			d.ConvTitle = ""
		}
	} else {
		fromChat, err := pg.InterceptFromChat(d.ID)
		p, perr := s.requestPrincipal(r)
		if err != nil || perr != nil {
			log.Printf("checking where an approval request came from: %v %v", err, perr)
			writeErr(w, 503, errDataSourceUnavailable)
			return false
		}
		if !fromChat || (p != nil && p.allows(perm.Admin)) {
			return true // a task's request has nothing of a chat in it; an admin keeps a deleted chat's
		}
	}
	if level != convOwner && d.Audit != nil {
		a := *d.Audit
		a.UserMessage, a.UserTruncated = "", false
		a.Context, a.ContextTruncated = []db.InterceptContextEntry{}, false
		a.ModelInput, a.ModelInputDigest = nil, ""
		a.Output, a.OutputTruncated = "", false
		d.Audit = &a
	}
	return true
}
