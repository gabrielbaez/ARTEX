package server

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

const (
	maxTaskNameRunes           = 200
	maxTaskMetadataRequestSize = 16 << 10
)

// updateTaskMetadata changes list-only task metadata. It intentionally does not
// touch lifecycle state, scheduling, or the task's immutable description/goal.
func (s *Server) updateTaskMetadata(w http.ResponseWriter, r *http.Request) {
	by, humanOK := s.requireHumanActor(w, r)
	if !humanOK {
		return
	}
	taskID := r.PathValue("id")
	if _, ok := s.m.Task(taskID); !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxTaskMetadataRequestSize)
	var request struct {
		Name          *string `json:"name"`
		Pinned        *bool   `json:"pinned"`
		PlanQuietMode *bool   `json:"plan_quiet_mode"`
		TargetGate    *bool   `json:"target_gate"`
	}
	if err := decode(w, r, &request); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, "request body too large")
		} else {
			writeErr(w, http.StatusBadRequest, err.Error())
		}
		return
	}
	if request.Name == nil && request.Pinned == nil && request.PlanQuietMode == nil && request.TargetGate == nil {
		writeErr(w, http.StatusBadRequest, "at least one of name, pinned, plan_quiet_mode or target_gate must be provided")
		return
	}
	if request.Name != nil {
		name := strings.TrimSpace(*request.Name)
		if name == "" {
			writeErr(w, http.StatusBadRequest, "task name cannot be empty")
			return
		}
		if utf8.RuneCountInString(name) > maxTaskNameRunes {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("task name must be at most %d characters", maxTaskNameRunes))
			return
		}
		request.Name = &name
	}
	// Switching the target gate off lets the task reach what the gate would hold
	// for approval: an approver's decision. Any false needs it, not only a true
	// to false change, so a racing switch-on cannot be undone by an operator.
	// Switching it on stays open.
	if request.TargetGate != nil && !*request.TargetGate && !s.requireRole(w, r, db.RoleApprover) {
		return
	}
	gateBefore := false
	if t, ok := s.m.Task(taskID); ok && request.TargetGate != nil {
		gateBefore = t.targetGate.Load()
	}
	patch := db.TaskPatch{Name: request.Name, Pinned: request.Pinned, PlanQuietMode: request.PlanQuietMode, TargetGate: request.TargetGate}
	if patch.TargetGate != nil {
		patch.ChangedBy = s.approver(r)
		if by.userIDPtr() != nil {
			patch.ActorUserID, patch.ActorName = by.userIDPtr(), actorName(by)
		}
		patch.ClientIP = clientIP(r, s.trustedProxies)
	}
	task, err := s.m.UpdateTaskMetadata(taskID, patch)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if task == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	if request.TargetGate != nil && *request.TargetGate != gateBefore {
		numericID, _ := strconv.ParseInt(taskID, 10, 64)
		s.auditTargetGate(r, *request.TargetGate, map[string]any{"task_id": numericID})
	}
	writeJSON(w, http.StatusOK, s.fullTaskDTO(task))
}
