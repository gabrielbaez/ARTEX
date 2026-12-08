// Package perm lists the permissions an API route can require.
//
// Every route is registered with one of them (Server.handle). Public routes
// answer without a session. Session needs a valid session and nothing else, so
// a user whose provider grants no role can still see who they are and sign
// out. Authenticated needs a valid session whose user holds at least one role,
// Admin the admin role and Approver the approver role. The roles are
// independent: admin does not imply approver.
package perm

// Perm is the permission a route needs. The zero value means "not set", and
// a route without a permission is denied.
type Perm uint8

const (
	// Public routes are served without a session (sign-in, health, ready).
	Public Perm = iota + 1
	// Session routes need a valid session, whatever roles the user holds.
	Session
	// Authenticated routes need a valid session of a user with any role.
	Authenticated
	// Admin routes change global configuration or shared secrets, or read
	// them.
	Admin
	// Approver routes record a human decision on a request an agent is
	// waiting for, or grant egress.
	Approver
)

func (p Perm) String() string {
	switch p {
	case Public:
		return "public"
	case Session:
		return "session"
	case Authenticated:
		return "authenticated"
	case Admin:
		return "admin"
	case Approver:
		return "approver"
	}
	return "none"
}
