package server

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Task attribution (migration 9005): who created a task and who last started it.
//
// The actor is always taken from the session principal of the request, never
// from its body. Automated work (queue admission, reconcile, triggers, agent
// tools, the scheduler) passes no principal and is attributed as automated, and a
// row from before the migration reads as legacy; neither is guessed to be a person.

// requireHumanActor is the person behind r, for a handler that records what a person
// did. A caller with no session principal gives (nil, true): automated, never guessed to
// be someone. When the session store cannot be read the request is answered 503 and ok is
// false: the handler returns and does nothing, so an action a person took is never
// recorded as automated work and no starter is lost. It is called first in the handler,
// before anything is written.
func (s *Server) requireHumanActor(w http.ResponseWriter, r *http.Request) (*Principal, bool) {
	p, err := s.requestPrincipal(r)
	if err != nil {
		logSessionStoreError("reading the caller of a task action", err)
		writeErr(w, 503, errDataSourceUnavailable)
		return nil, false
	}
	return p, true
}

// userIDPtr is the principal's user id for a database column; nil for no
// principal (an automated caller).
func (p *Principal) userIDPtr() *int64 {
	if p == nil || p.UserID <= 0 {
		return nil
	}
	return &p.UserID
}

// triggerRunKey marks a context as one of a trigger's agent runs.
type triggerRunKey struct{}

func withTriggerRun(ctx context.Context) context.Context {
	return context.WithValue(ctx, triggerRunKey{}, true)
}

func isTriggerRun(ctx context.Context) bool {
	v, _ := ctx.Value(triggerRunKey{}).(bool)
	return v
}

// UserRefDTO names a user in an attribution field (created_by, last_started_by,
// an activity's actor). Names come from the users table at read time, so a
// rename shows; a user who no longer exists is null.
type UserRefDTO struct {
	ID          int64  `json:"id"`
	Username    string `json:"username"`
	DisplayName string `json:"display_name"`
}

// userRefs resolves the distinct ids with one query. A lookup failure is logged
// and yields no names: the list still renders, with the people unknown.
func (s *Server) userRefs(ids []int64) map[int64]*UserRefDTO {
	out := map[int64]*UserRefDTO{}
	if s.m == nil || s.m.pg == nil || len(ids) == 0 {
		return out
	}
	briefs, err := s.m.pg.UserBriefs(ids)
	if err != nil {
		log.Printf("[tasks] resolving user names failed: %v", err)
		return out
	}
	for id, b := range briefs {
		out[id] = &UserRefDTO{ID: b.ID, Username: b.Username, DisplayName: b.DisplayName}
	}
	return out
}

// applyTaskAttribution fills the attribution fields of the DTOs from tasks (same
// order), resolving every user in one query.
func (s *Server) applyTaskAttribution(dtos []TaskDTO, tasks []*Task) {
	var ids []int64
	for _, t := range tasks {
		lc := t.lifecycleSnapshot()
		ids = append(ids, t.CreatedByUserID, lc.LastStartedByUserID)
	}
	refs := s.userRefs(positiveIDs(ids))
	for i, t := range tasks {
		lc := t.lifecycleSnapshot()
		dtos[i].CreatedVia = t.CreatedVia
		dtos[i].CreatedBy = refs[t.CreatedByUserID]
		dtos[i].LastStartedBy = refs[lc.LastStartedByUserID]
		if lc.LastStartedAt > 0 {
			ts := time.Unix(lc.LastStartedAt, 0).UTC().Format(time.RFC3339)
			dtos[i].LastStartedAt = &ts
		}
	}
}

func positiveIDs(ids []int64) []int64 {
	seen := map[int64]bool{}
	var out []int64
	for _, id := range ids {
		if id > 0 && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

// taskOfPrincipal reports whether p created t or last started it (?mine=1).
func taskOfPrincipal(t *Task, p *Principal) bool {
	if p == nil || p.UserID <= 0 {
		return false
	}
	return t.CreatedByUserID == p.UserID || t.lifecycleSnapshot().LastStartedByUserID == p.UserID
}

// createdAttribution is the creator and creation channel of a task a person
// creates over HTTP (also what a template's "start" is: the caller creates).
func createdAttribution(p *Principal) (*int64, string) {
	return p.userIDPtr(), db.TaskCreatedViaUser
}

// agentCreatedAttribution attributes a task an agent spawned. A run a trigger
// started is "trigger" with no person. Any other agent run is "agent", and the
// task belongs to the creator of the calling task, which may be nobody. The caller
// is the one the server put in the run's context: parent_ref is written by the
// model, so it never decides who owns the child.
func (s *Server) agentCreatedAttribution(ctx context.Context, callerTaskID int64) (*int64, string) {
	if isTriggerRun(ctx) {
		return nil, db.TaskCreatedViaTrigger
	}
	if parent, ok := s.m.Task(strconv.FormatInt(callerTaskID, 10)); ok && parent.CreatedByUserID > 0 {
		creator := parent.CreatedByUserID
		return &creator, db.TaskCreatedViaAgent
	}
	return nil, db.TaskCreatedViaAgent
}

// actorCtxKey carries the person behind a request into code that has no request
// (RetargetTask), so the activity row it writes can name them.
type actorCtxKey struct{}

func withActorContext(ctx context.Context, p *Principal) context.Context {
	return context.WithValue(ctx, actorCtxKey{}, p)
}

func actorFromContext(ctx context.Context) *Principal {
	p, _ := ctx.Value(actorCtxKey{}).(*Principal)
	return p
}

// actorName is the name an activity row snapshots for a person.
func actorName(p *Principal) string {
	if p.DisplayName != "" {
		return p.DisplayName
	}
	return p.Username
}

// actedBy marks an activity row as done by p, with a snapshot of their name. With no
// person it is returned as it is: an automated row.
func actedBy(a db.Activity, p *Principal) db.Activity {
	if id := p.userIDPtr(); id != nil {
		a.ActorUserID, a.ActorName, a.ActorKind = id, actorName(p), db.ActorKindHuman
	}
	return a
}

// recordAction writes a human action on t (a pause, a start, a scope edit, ...) to
// the task's activity history, naming who did it. It records nothing without a
// person: automated work writes its own rows, with no actor.
func (s *Server) recordAction(t *Task, by *Principal, action, summary string, extra map[string]any) {
	if by.userIDPtr() == nil || t == nil || s.engine == nil || t.Store == nil {
		return
	}
	meta := map[string]any{"action": action, "task_id": t.ID}
	for k, v := range extra {
		meta[k] = v
	}
	raw, _ := json.Marshal(meta)
	s.engine.emitActivity(t, actedBy(db.Activity{Worker: "system", Kind: "task_action", Summary: summary, Metadata: raw}, by))
}

// fullTaskDTO is the task as the list reports it: the DTO plus its attribution.
// A response that replaces a task on the client must carry it, or the client
// would lose who created it.
func (s *Server) fullTaskDTO(t *Task) TaskDTO {
	one := []TaskDTO{taskDTO(t, s.resolvedTaskStatus(t))}
	s.applyTaskAttribution(one, []*Task{t})
	return one[0]
}

// activityDTOsWithActors is activityDTOs with the live names of the people behind
// human rows, from one users query. A user who no longer exists leaves the
// snapshot: actor stays null and actor_name keeps their name.
func (s *Server) activityDTOsWithActors(in []db.Activity) []ActivityDTO {
	out := activityDTOs(in)
	var ids []int64
	for _, a := range in {
		if a.ActorUserID != nil {
			ids = append(ids, *a.ActorUserID)
		}
	}
	refs := s.userRefs(positiveIDs(ids))
	for i, a := range in {
		if a.ActorUserID != nil {
			out[i].Actor = refs[*a.ActorUserID]
		}
	}
	return out
}
