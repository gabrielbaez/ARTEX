package server

import (
	"log"
	"net/http"
	"slices"

	"github.com/Autumn-27/artex/db"
)

// Private chats (epic gabrielbaez/ARTEX#1, phase P6b). A chat (conversations row) belongs to
// the person who created it; tasks stay shared. A chat nobody owns (made before the owner
// column, started by an agent trigger, or whose owner was deleted) is the admins': they see
// it under ?scope=all, labelled unowned.
//
// This file holds what knows who owns a chat: the owner on every list item, and the list
// scope. The per-chat access check is added on top of it (convAccess).

// convDenied is an answer chosen instead of a chat or a list.
type convDenied struct {
	status int
	msg    string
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
		if !slices.Contains(p.Roles, db.RoleAdmin) {
			return false, &convDenied{403, "Forbidden"}
		}
		return true, nil
	}
	return false, &convDenied{400, "scope must be all"}
}

// listConversationsFor is the chats a list request names: the caller's own, or with ?scope=all
// (admins) everyone's. denied is set when the request is refused.
func (s *Server) listConversationsFor(pg *db.DB, r *http.Request, p *Principal) (cs []*db.Conversation, denied *convDenied) {
	all, denied := convListScope(r, p)
	if denied != nil {
		return nil, denied
	}
	var err error
	if all {
		cs, err = pg.ListConversations()
	} else {
		cs, err = pg.ListConversationsOwnedBy(p.UserID)
	}
	if err != nil {
		log.Printf("listing chats: %v", err)
		return nil, &convDenied{500, err.Error()}
	}
	return cs, nil
}
