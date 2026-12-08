package server

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"math/big"

	"golang.org/x/crypto/bcrypt"

	"github.com/Autumn-27/artex/db"
)

// recoveryPasswordLen is the length of the password `artex -identity-recover`
// sets: 24 characters of a 57 character alphabet, about 140 bits.
const recoveryPasswordLen = 24

// recoveryAlphabet leaves out the characters that read alike (0 O 1 l I).
const recoveryAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"

// randomPassword returns recoveryPasswordLen characters of recoveryAlphabet
// drawn uniformly from crypto/rand.
func randomPassword() (string, error) {
	size := big.NewInt(int64(len(recoveryAlphabet)))
	out := make([]byte, recoveryPasswordLen)
	for i := range out {
		n, err := rand.Int(rand.Reader, size)
		if err != nil {
			return "", err
		}
		out[i] = recoveryAlphabet[n.Int64()]
	}
	return string(out), nil
}

// RecoverIdentity is `artex -identity-recover`, run on the host: the way back
// from a single sign-on setup nobody can sign in through (db.RecoverIdentity
// does the work in one transaction). It sets a new random password on the
// ARTEX account and prints it once to out, with what to do next; the password
// is written nowhere else, and not to the log. Nothing is printed when the
// transaction failed, so the old state stays.
//
// A running server needs no restart: it reads the provider from the database
// at every request, and its cached session checks of a revoked session end
// within sessionRecheck. The password version is bumped as by
// reset-password.sh, and a running server reads it again within sessionRecheck
// (refreshPasswordVersion), so the tokens without a session row end too.
func RecoverIdentity(pg *db.DB, out io.Writer) error {
	if pg == nil {
		return errors.New("identity recovery needs the PostgreSQL database")
	}
	password, err := randomPassword()
	if err != nil {
		return fmt.Errorf("generate the password: %w", err)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return fmt.Errorf("hash the password: %w", err)
	}
	res, err := pg.RecoverIdentity(string(hash), authPwdVersionKey, authPassKey)
	if err != nil {
		return err
	}
	state := "Single sign-on was not active; nothing about it was changed."
	if res.WasActive {
		state = "Single sign-on is off: its provider is now the draft, untested. Fix it in System > Identity, test it and activate it again."
	}
	_, err = fmt.Fprintf(out, `%s
Every session was signed out.
The ARTEX account is enabled, with the admin, operator and approver roles, and has this new password. It is shown once and kept nowhere:

%s

Sign in as ARTEX and change the password at once.
`, state, password)
	if err != nil {
		return fmt.Errorf("the recovery was committed but its password could not be written (run it again for a new one): %w", err)
	}
	return nil
}
