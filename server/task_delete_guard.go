package server

import (
	"database/sql"
	"errors"
	"log"
	"net/http"
	"slices"

	"github.com/Autumn-27/artex/db"
)

// Deleting a task is the one task action not open to every operator: its
// creator or an admin may do it. Pause, resume and the rest stay shared. A task
// with no recorded creator (created before attribution, by a trigger, by an agent
// of an automated run, or whose creator's account was deleted) is the admin's
// to delete: nobody is guessed to own it. Whoever last started a task does not
// own it either.

// errDeleteForbiddenItem is what a bulk delete reports for a task it skipped.
const errDeleteForbiddenItem = "forbidden: only the task's creator or an admin can delete it"

// canDeleteTask reports whether p may delete a task created by creatorID (0 = no
// creator recorded).
func canDeleteTask(p *Principal, creatorID int64) bool {
	if p == nil {
		return false
	}
	if slices.Contains(p.Roles, db.RoleAdmin) {
		return true
	}
	return creatorID > 0 && p.UserID == creatorID
}

// requireTaskDeleter answers like requireRole (401 without a session, 503 when the
// session store cannot be read, a fixed 403 body for a refusal) and reports
// whether the caller may delete a task created by creatorID.
func (s *Server) requireTaskDeleter(w http.ResponseWriter, r *http.Request, creatorID int64) bool {
	p, err := s.requestPrincipal(r)
	switch {
	case err != nil:
		writeErr(w, 503, errDataSourceUnavailable)
	case p == nil:
		writeErr(w, 401, "Unauthorized")
	case !canDeleteTask(p, creatorID):
		writeErr(w, 403, "Forbidden")
	default:
		return true
	}
	return false
}

// archivedTaskCreator is the creator of the task an archive belongs to, read
// from the task row (kept as a stub while the task is archived). found is false
// when there is no such archive, so the caller's own not-found answer applies; a
// task row that cannot be read counts as no creator, which only an admin passes.
func (s *Server) archivedTaskCreator(archiveID int64) (creator int64, found bool) {
	archive, err := s.m.pg.GetTaskArchive(archiveID)
	if err != nil || archive == nil {
		return 0, false
	}
	var id sql.NullInt64
	switch err := s.m.pg.QueryRow(`SELECT created_by_user_id FROM tasks WHERE id=$1`, archive.TaskID).Scan(&id); {
	case err == nil:
	case errors.Is(err, sql.ErrNoRows):
	default:
		log.Printf("[tasks] reading the creator of archived task %d: %v", archive.TaskID, err)
	}
	return id.Int64, true
}
