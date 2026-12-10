package vault

import (
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/byteness/keyring"
)

// LoginTokenKeyring stores AWS Sign-In sessions (the ones `aws login` creates)
// in the keyring, by the profile's login_session.
type LoginTokenKeyring struct {
	Keyring keyring.Keyring
}

// LoginTokenData is what aws-vault keeps of a sign-in: what it takes to get new
// session credentials without the browser. The session credentials themselves
// are cached like any other session.
type LoginTokenData struct {
	RefreshToken string

	// DPoPKey is the PEM encoded P-256 private key the refresh token is bound
	// to. Sign-In accepts the refresh token only with a proof signed by it.
	DPoPKey string

	ClientID string

	// SignInRegion is the region the session was created in, which is the only
	// region that will refresh it.
	SignInRegion string

	SignedInAt time.Time
}

const loginTokenKeyPrefix = "login:"

func (o *LoginTokenKeyring) fmtKey(session string) string {
	return loginTokenKeyPrefix + session
}

// IsLoginTokenKey reports whether keyring key k holds a login session.
func IsLoginTokenKey(k string) bool {
	return strings.HasPrefix(k, loginTokenKeyPrefix)
}

// Get returns the stored sign-in for session, or keyring.ErrKeyNotFound.
func (o *LoginTokenKeyring) Get(session string) (*LoginTokenData, error) {
	item, err := o.Keyring.Get(o.fmtKey(session))
	if err != nil {
		return nil, err
	}

	var val LoginTokenData
	if err := json.Unmarshal(item.Data, &val); err != nil {
		log.Printf("Invalid login session data in keyring: %s", err)
		return nil, keyring.ErrKeyNotFound
	}
	return &val, nil
}

// Set stores the sign-in for session.
func (o *LoginTokenKeyring) Set(session string, data *LoginTokenData) error {
	valJSON, err := json.Marshal(data)
	if err != nil {
		return err
	}

	// Like sessions, the refresh token trusts aws-vault to read it back without
	// a keychain authorization prompt. See SessionKeyring.Set.
	return o.Keyring.Set(keyring.Item{
		Key:         o.fmtKey(session),
		Data:        valJSON,
		Label:       fmt.Sprintf("aws-vault login session for %s (signed in %s)", session, data.SignedInAt.Format(time.RFC3339)),
		Description: "aws-vault login session",
	})
}

// Remove deletes the stored sign-in for session.
func (o *LoginTokenKeyring) Remove(session string) error {
	return o.Keyring.Remove(o.fmtKey(session))
}

// RemoveAll deletes every stored sign-in and returns how many it deleted.
func (o *LoginTokenKeyring) RemoveAll() (n int, err error) {
	sessions, err := o.Keys()
	if err != nil {
		return 0, err
	}
	for _, session := range sessions {
		if err = o.Remove(session); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// Keys returns the login sessions that have a stored sign-in.
func (o *LoginTokenKeyring) Keys() (sessions []string, err error) {
	allKeys, err := o.Keyring.Keys()
	if err != nil {
		return nil, err
	}
	for _, k := range allKeys {
		if IsLoginTokenKey(k) {
			sessions = append(sessions, strings.TrimPrefix(k, loginTokenKeyPrefix))
		}
	}
	return sessions, nil
}
