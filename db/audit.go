package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// The identity audit log (migration 9003_identity_audit.sql): an append-only
// record of sign-ins, sign-outs, session revocations, user status changes and
// provider changes. The table refuses every UPDATE and DELETE but the one that
// nulls a deleted user's id, so a row is written once and never edited.
//
// ponytail: nothing prunes the table. Add retention (a scheduled DELETE would
// need the trigger to allow it, so a partitioned table dropped by month) when
// its size matters.

// Audit outcomes: the only values identity_audit_log.outcome allows.
const (
	AuditSuccess = "success"
	AuditFailure = "failure"
)

const (
	// auditTextMax is the length, in characters, of the event name, the
	// client address, the reason and each username snapshot.
	auditTextMax = 64
	// auditDetailTextMax is the length of a text value in the detail.
	auditDetailTextMax = 256
	// AuditDetailMax is the largest serialized detail kept, in bytes.
	AuditDetailMax = 4096
	// AuditListMax is the most events ListAudit returns for one call.
	AuditListMax = 200
)

// AuditEvent is one row of identity_audit_log.
//
// To write one, set Event, Outcome and what is known of the rest. An actor or
// subject user id without a username gets the user's current name as its
// snapshot; an id that names no user (a user deleted meanwhile) is stored as
// NULL. Every text field is cleaned and cut (see AppendAudit); Detail must
// hold only non-secret values.
type AuditEvent struct {
	ID              int64          `json:"id"`
	At              time.Time      `json:"at"`
	Event           string         `json:"event"`
	Outcome         string         `json:"outcome"`
	ActorUserID     *int64         `json:"actor_user_id"`
	ActorUsername   string         `json:"actor_username"`
	SubjectUserID   *int64         `json:"subject_user_id"`
	SubjectUsername string         `json:"subject_username"`
	ClientIP        string         `json:"client_ip"`
	Reason          string         `json:"reason"`
	Detail          map[string]any `json:"detail"`
}

// auditExec is what AppendAudit needs of a *sql.DB or a *sql.Tx.
type auditExec interface {
	Exec(query string, args ...any) (sql.Result, error)
}

// AppendAudit writes the event. The time is the database's, never the
// caller's. Usernames, the client address and the reason are cleaned as one
// plain line (cleanLine) and cut to 64 characters, since the typed name of a
// failed sign-in comes from the client; so are the text values of the detail
// (256 characters). Detail is stored as given otherwise, when it
// serializes to at most AuditDetailMax bytes; a larger one is replaced by
// {"truncated": true}, so an event is never lost to its detail.
func (d *DB) AppendAudit(e AuditEvent) error {
	return appendAudit(d.DB, e)
}

// AppendAuditTx is AppendAudit inside tx, for an event that must commit or
// roll back with the change it records.
func (d *DB) AppendAuditTx(tx *sql.Tx, e AuditEvent) error {
	return appendAudit(tx, e)
}

func appendAudit(x auditExec, e AuditEvent) error {
	event := cleanLine(e.Event, auditTextMax)
	if event == "" {
		return errors.New("audit event needs a name")
	}
	if e.Outcome != AuditSuccess && e.Outcome != AuditFailure {
		return fmt.Errorf("audit outcome %q is not %s or %s", e.Outcome, AuditSuccess, AuditFailure)
	}
	clean := make(map[string]any, len(e.Detail))
	for k, v := range e.Detail {
		if text, ok := v.(string); ok { // text that came from outside is one plain line
			v = cleanLine(text, auditDetailTextMax)
		}
		clean[cleanLine(k, auditTextMax)] = v
	}
	detail, err := json.Marshal(clean)
	if err != nil {
		detail = []byte("{}")
	}
	if len(detail) > AuditDetailMax {
		detail = []byte(`{"truncated":true}`)
	}
	// The snapshot is the name given, else the user's current one; a user id
	// that no longer exists is not stored (it would break the foreign key).
	_, err = x.Exec(`INSERT INTO identity_audit_log
(event, outcome, actor_user_id, actor_username, subject_user_id, subject_username, client_ip, reason, detail)
VALUES ($1, $2,
  (SELECT id FROM users WHERE id=$3), COALESCE(NULLIF($4, ''), (SELECT username FROM users WHERE id=$3), ''),
  (SELECT id FROM users WHERE id=$5), COALESCE(NULLIF($6, ''), (SELECT username FROM users WHERE id=$5), ''),
  $7, $8, $9::jsonb)`,
		event, e.Outcome,
		e.ActorUserID, cleanLine(e.ActorUsername, auditTextMax),
		e.SubjectUserID, cleanLine(e.SubjectUsername, auditTextMax),
		cleanLine(e.ClientIP, auditTextMax), cleanLine(e.Reason, auditTextMax), string(detail))
	return err
}

// ListAudit returns events newest first, at most limit of them (clamped to
// 1..AuditListMax). before is a keyset cursor: only events with an id below it
// are returned, 0 meaning from the newest. event, when not empty, keeps only
// events with exactly that name. The next page starts at the last id returned.
func (d *DB) ListAudit(before int64, limit int, event string) ([]AuditEvent, error) {
	limit = min(max(limit, 1), AuditListMax)
	rows, err := d.Query(`SELECT id, at, event, outcome, actor_user_id, actor_username, subject_user_id, subject_username,
client_ip, reason, detail FROM identity_audit_log
WHERE ($1 <= 0 OR id < $1) AND ($2 = '' OR event = $2)
ORDER BY id DESC LIMIT $3`, before, strings.TrimSpace(event), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuditEvent{}
	for rows.Next() {
		var e AuditEvent
		var detail []byte
		if err := rows.Scan(&e.ID, &e.At, &e.Event, &e.Outcome, &e.ActorUserID, &e.ActorUsername, &e.SubjectUserID,
			&e.SubjectUsername, &e.ClientIP, &e.Reason, &detail); err != nil {
			return nil, err
		}
		e.At = e.At.UTC()
		if err := json.Unmarshal(detail, &e.Detail); err != nil || e.Detail == nil {
			e.Detail = map[string]any{}
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
