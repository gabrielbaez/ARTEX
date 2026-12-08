package server

import (
	"database/sql"
	"errors"
	"log"
	"net/http"
	"slices"
	"strconv"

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

// errNoSuchTask: no task row (in memory or stored) has the id.
var errNoSuchTask = errors.New("task not found")

// taskCreatorForDelete is the creator of task id (0 = none recorded): from the
// loaded task, else from its tasks row, so a task that is not in memory (archived,
// not loaded yet, a restart race) is judged by what is stored and not waved through.
// It fails closed: errNoSuchTask when no row exists, another error when the row
// cannot be read. The caller answers 404 and 503 and never deletes on either.
func (s *Server) taskCreatorForDelete(id string) (int64, error) {
	if t, ok := s.m.Task(id); ok {
		return t.CreatedByUserID, nil
	}
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil || n <= 0 {
		return 0, errNoSuchTask
	}
	return s.storedCreator(n)
}

// storedCreator reads tasks.created_by_user_id (stub rows of archived tasks
// included); errNoSuchTask when there is no row.
func (s *Server) storedCreator(taskID int64) (int64, error) {
	var creator sql.NullInt64
	switch err := s.m.pg.QueryRow(`SELECT created_by_user_id FROM tasks WHERE id=$1`, taskID).Scan(&creator); {
	case err == nil:
		return creator.Int64, nil
	case errors.Is(err, sql.ErrNoRows):
		return 0, errNoSuchTask
	default:
		log.Printf("[tasks] reading the creator of task %d: %v", taskID, err)
		return 0, err
	}
}

// writeDeleteLookupError answers a taskCreatorForDelete / archivedTaskCreator
// failure: 404 for a missing task or archive, 503 for an unreadable store.
func writeDeleteLookupError(w http.ResponseWriter, err error) {
	if errors.Is(err, errNoSuchTask) || errors.Is(err, db.ErrTaskArchiveNotFound) {
		writeErr(w, 404, err.Error())
		return
	}
	writeErr(w, 503, errDataSourceUnavailable)
}

// archivedTaskCreator is the creator of the task an archive belongs to, read from
// the task row (kept as a stub while the task is archived). A missing archive is
// db.ErrTaskArchiveNotFound and an unreadable store another error; a task row that
// is gone leaves no creator, which only an admin passes.
func (s *Server) archivedTaskCreator(archiveID int64) (int64, error) {
	archive, err := s.m.pg.GetTaskArchive(archiveID)
	if err != nil {
		log.Printf("[tasks] reading archive %d: %v", archiveID, err)
		return 0, err
	}
	if archive == nil {
		return 0, db.ErrTaskArchiveNotFound
	}
	creator, err := s.storedCreator(archive.TaskID)
	if errors.Is(err, errNoSuchTask) {
		return 0, nil
	}
	return creator, err
}
