package vault

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	crand "crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/signin"
	"github.com/byteness/keyring"
)

const (
	testLoginSession = "arn:aws:iam::111122223333:user/alice"
	testLoginRegion  = "eu-west-1"
)

// fakeSignin is a minimal AWS Sign-In service: the /v1/authorize redirect and
// the /v1/token endpoint, which checks PKCE and the DPoP proof of possession
// on every call, and rotates the refresh token on each refresh.
type fakeSignin struct {
	t   *testing.T
	url string

	mu            sync.Mutex
	challenge     string
	redirectURI   string
	codeUsed      bool
	boundKey      string // JWK thumbprint input of the DPoP key bound at the code exchange
	refreshToken  string // the only refresh token currently valid
	issued        int
	refreshes     int
	authorizes    int
	rejectRefresh string // error code to answer refreshes with, e.g. TOKEN_EXPIRED
	expireCode    bool   // answer the code exchange with AUTHCODE_EXPIRED
	clientID      string // the client the last authorize request was for
	boundClient   string // the client the session was signed in with
}

func (f *fakeSignin) fail(w http.ResponseWriter, format string, args ...any) {
	f.t.Errorf(format, args...)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	_, _ = io.WriteString(w, `{"__type":"ValidationException","message":"bad request"}`)
}

func (f *fakeSignin) denied(w http.ResponseWriter, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	_, _ = fmt.Fprintf(w, `{"__type":"AccessDeniedException","error":%q,"message":"denied"}`, code)
}

func (f *fakeSignin) issue(w http.ResponseWriter) {
	f.issued++
	f.refreshToken = fmt.Sprintf("refresh-token-%d", f.issued)
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(map[string]any{
		"accessToken": map[string]any{
			"accessKeyId":     fmt.Sprintf("ASIA%d", f.issued),
			"secretAccessKey": "secret",
			"sessionToken":    "session-token",
		},
		"expiresIn":    900,
		"refreshToken": f.refreshToken,
		"tokenType":    "aws_sigv4",
	}); err != nil {
		f.t.Errorf("encoding reply: %v", err)
	}
}

func (f *fakeSignin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()

	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/v1/authorize":
		f.authorizes++
		q := r.URL.Query()
		if q.Get("response_type") != "code" || q.Get("code_challenge_method") != "SHA-256" ||
			q.Get("code_challenge") == "" || q.Get("scope") != "openid" || q.Get("state") == "" {
			f.fail(w, "authorize: unexpected query %v", q)
			return
		}
		back := url.Values{"state": {q.Get("state")}, "code": {"auth-code"}}
		switch q.Get("client_id") {
		case "arn:aws:signin:::devtools/same-device":
			redirect, err := url.Parse(q.Get("redirect_uri"))
			if err != nil || redirect.Scheme != "http" || redirect.Hostname() != "127.0.0.1" || redirect.Path != "/oauth/callback" {
				f.fail(w, "authorize: redirect_uri %q is not the loopback callback", q.Get("redirect_uri"))
				return
			}
			f.challenge, f.redirectURI, f.codeUsed, f.clientID = q.Get("code_challenge"), q.Get("redirect_uri"), false, q.Get("client_id")
			http.Redirect(w, r, f.redirectURI+"?"+back.Encode(), http.StatusFound)
		case "arn:aws:signin:::devtools/cross-device":
			// Sign-In honours only its own confirmation page for this client,
			// which shows the result for the user to carry back.
			if q.Get("redirect_uri") != f.url+"/v1/sessions/confirmation" {
				f.fail(w, "authorize: redirect_uri %q is not the confirmation page", q.Get("redirect_uri"))
				return
			}
			f.challenge, f.redirectURI, f.codeUsed, f.clientID = q.Get("code_challenge"), q.Get("redirect_uri"), false, q.Get("client_id")
			_, _ = io.WriteString(w, base64.StdEncoding.EncodeToString([]byte(back.Encode())))
		default:
			f.fail(w, "authorize: client_id %q", q.Get("client_id"))
		}

	case r.Method == http.MethodPost && r.URL.Path == "/v1/token":
		key, err := verifyDPoP(r.Header.Get("DPoP"), f.url+"/v1/token")
		if err != nil {
			f.fail(w, "token: DPoP proof: %v", err)
			return
		}
		var in struct {
			ClientID, GrantType, Code, CodeVerifier, RedirectURI, RefreshToken string
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			f.fail(w, "token: %v", err)
			return
		}
		switch in.GrantType {
		case "authorization_code":
			if !regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`).MatchString(in.CodeVerifier) {
				f.fail(w, "token: code_verifier %q is not a valid RFC 7636 verifier", in.CodeVerifier)
				return
			}
			sum := sha256.Sum256([]byte(in.CodeVerifier))
			switch {
			case in.ClientID != f.clientID:
				f.fail(w, "token: code exchange for client %q, but the code was issued to %q", in.ClientID, f.clientID)
			case f.expireCode:
				f.denied(w, "AUTHCODE_EXPIRED")
			case in.Code != "auth-code" || f.codeUsed:
				f.fail(w, "token: code %q unknown or already used", in.Code)
			case base64.RawURLEncoding.EncodeToString(sum[:]) != f.challenge:
				f.fail(w, "token: code_verifier does not match the code_challenge")
			case in.RedirectURI != f.redirectURI:
				f.fail(w, "token: redirect_uri %q differs from the authorize request's %q", in.RedirectURI, f.redirectURI)
			default:
				f.codeUsed = true
				f.boundKey, f.boundClient = key, in.ClientID
				f.issue(w)
			}
		case "refresh_token":
			f.refreshes++
			switch {
			case f.rejectRefresh != "":
				f.denied(w, f.rejectRefresh)
			case key != f.boundKey:
				f.fail(w, "token: refresh proved a different DPoP key than the sign-in bound")
			case in.ClientID != f.boundClient:
				f.fail(w, "token: refresh for client %q, but the session was signed in with %q", in.ClientID, f.boundClient)
			case in.RefreshToken != f.refreshToken:
				f.denied(w, "TOKEN_EXPIRED")
			default:
				f.issue(w)
			}
		default:
			f.fail(w, "token: grant type %q", in.GrantType)
		}

	default:
		f.fail(w, "unexpected request %s %s", r.Method, r.URL.Path)
	}
}

// verifyDPoP checks an RFC 9449 proof for a POST to htu and returns the
// public key it proves, as a string to compare keys by.
func verifyDPoP(proof, htu string) (string, error) {
	parts := strings.Split(proof, ".")
	if len(parts) != 3 {
		return "", fmt.Errorf("not a JWS: %q", proof)
	}
	var header struct {
		Typ, Alg string
		Jwk      struct{ Kty, Crv, X, Y string }
	}
	var claims struct {
		Jti, Htm, Htu string
		Iat           int64
	}
	for i, v := range []any{&header, &claims} {
		b, err := base64.RawURLEncoding.DecodeString(parts[i])
		if err != nil {
			return "", err
		}
		if err := json.Unmarshal(b, v); err != nil {
			return "", err
		}
	}
	if header.Typ != "dpop+jwt" || header.Alg != "ES256" || header.Jwk.Kty != "EC" || header.Jwk.Crv != "P-256" {
		return "", fmt.Errorf("unexpected header %+v", header)
	}
	if claims.Htm != http.MethodPost || claims.Htu != htu || claims.Jti == "" {
		return "", fmt.Errorf("unexpected claims %+v, want htu %q", claims, htu)
	}
	if d := time.Since(time.Unix(claims.Iat, 0)); d > time.Minute || d < -time.Minute {
		return "", fmt.Errorf("iat %d is not now", claims.Iat)
	}
	x, errX := base64.RawURLEncoding.DecodeString(header.Jwk.X)
	y, errY := base64.RawURLEncoding.DecodeString(header.Jwk.Y)
	sig, errS := base64.RawURLEncoding.DecodeString(parts[2])
	if err := errors.Join(errX, errY, errS); err != nil {
		return "", err
	}
	if len(sig) != 64 {
		return "", fmt.Errorf("signature is %d bytes, want raw r||s of 64", len(sig))
	}
	if len(x) != 32 || len(y) != 32 {
		return "", fmt.Errorf("JWK coordinates are %d and %d bytes, want 32", len(x), len(y))
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
	if err != nil {
		return "", fmt.Errorf("JWK: %w", err)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(pub, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		return "", errors.New("signature does not verify")
	}
	return header.Jwk.X + "." + header.Jwk.Y, nil
}

type loginTestEnv struct {
	signin  *fakeSignin
	keyring keyring.Keyring
	// browserOpens counts sign-ins; each one follows the redirect to the
	// callback server, as a browser would
	browserOpens int
	identity     string // the ARN STS reports for the signed-in credentials
	mu           sync.Mutex
}

func newLoginTestEnv(t *testing.T) *loginTestEnv {
	t.Helper()
	env := &loginTestEnv{
		signin:   &fakeSignin{t: t},
		keyring:  keyring.NewArrayKeyring(nil),
		identity: testLoginSession,
	}
	srv := httptest.NewServer(env.signin)
	t.Cleanup(srv.Close)
	env.signin.url = srv.URL

	orig := openBrowser
	t.Cleanup(func() { openBrowser = orig })
	openBrowser = func(u, _ string) error {
		env.mu.Lock()
		env.browserOpens++
		env.mu.Unlock()
		if !strings.HasPrefix(u, srv.URL+"/v1/authorize?") {
			t.Errorf("browser opened %q, want the Sign-In authorize endpoint on %s", u, srv.URL)
		}
		go func() {
			req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, u, nil)
			if err != nil {
				t.Errorf("browser: %v", err)
				return
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Errorf("browser: %v", err)
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}()
		return nil
	}
	return env
}

func (env *loginTestEnv) opens() int {
	env.mu.Lock()
	defer env.mu.Unlock()
	return env.browserOpens
}

func (env *loginTestEnv) provider(maxAge time.Duration) *LoginSessionProvider {
	return &LoginSessionProvider{
		SessionName: testLoginSession,
		Region:      testLoginRegion,
		Client:      signin.New(signin.Options{Region: testLoginRegion, BaseEndpoint: aws.String(env.signin.url)}),
		TokenCache:  &LoginTokenKeyring{Keyring: env.keyring},
		MaxAge:      maxAge,
		CallerIdentity: func(context.Context, aws.Credentials) (string, error) {
			return env.identity, nil
		},
		stderr: io.Discard,
	}
}

func retrieve(t *testing.T, p *LoginSessionProvider) aws.Credentials {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	creds, err := p.Retrieve(ctx)
	if err != nil {
		t.Fatalf("Retrieve: %v", err)
	}
	return creds
}

// With nothing stored, the browser sign-in runs, and the session it buys is
// kept in the keyring, not on disk.
func TestLoginSession_SignsInWhenNothingIsStored(t *testing.T) {
	env := newLoginTestEnv(t)

	creds := retrieve(t, env.provider(0))

	if creds.AccessKeyID != "ASIA1" || creds.SessionToken != "session-token" || !creds.CanExpire {
		t.Errorf("credentials = %+v, want the session from the sign-in", creds)
	}
	if d := time.Until(creds.Expires); d < 14*time.Minute || d > 15*time.Minute {
		t.Errorf("credentials expire in %s, want the 15 minutes Sign-In granted", d)
	}
	if creds.AccountID != "111122223333" {
		t.Errorf("account ID = %q, want the account of the login session", creds.AccountID)
	}
	if env.opens() != 1 {
		t.Errorf("browser opened %d times, want 1", env.opens())
	}

	stored, err := (&LoginTokenKeyring{Keyring: env.keyring}).Get(testLoginSession)
	if err != nil {
		t.Fatalf("token not stored: %v", err)
	}
	if stored.RefreshToken != "refresh-token-1" || stored.DPoPKey == "" || stored.SignInRegion != testLoginRegion {
		t.Errorf("stored token = %+v, want the refresh token, DPoP key and sign-in region", stored)
	}
	if time.Since(stored.SignedInAt) > time.Minute {
		t.Errorf("signed in at %s, want now", stored.SignedInAt)
	}
}

// A stored session is refreshed with its own DPoP key, without the browser,
// and the rotated refresh token replaces the spent one.
func TestLoginSession_RefreshesStoredSession(t *testing.T) {
	env := newLoginTestEnv(t)
	retrieve(t, env.provider(0))

	creds := retrieve(t, env.provider(0))

	if creds.AccessKeyID != "ASIA2" {
		t.Errorf("credentials = %+v, want a refreshed session", creds)
	}
	if env.opens() != 1 || env.signin.refreshes != 1 {
		t.Errorf("browser opened %d times and %d refreshes, want the second call to refresh only", env.opens(), env.signin.refreshes)
	}
	stored, err := (&LoginTokenKeyring{Keyring: env.keyring}).Get(testLoginSession)
	if err != nil {
		t.Fatal(err)
	}
	if stored.RefreshToken != "refresh-token-2" {
		t.Errorf("stored refresh token = %q, want the rotated refresh-token-2", stored.RefreshToken)
	}

	// and the rotated token works for the next refresh
	if creds := retrieve(t, env.provider(0)); creds.AccessKeyID != "ASIA3" {
		t.Errorf("credentials = %+v, want a second refresh", creds)
	}
}

// When Sign-In says the session is over, the user signs in again there and then.
func TestLoginSession_SignsInAgainWhenAllowed(t *testing.T) {
	for _, code := range []string{"TOKEN_EXPIRED", "USER_CREDENTIALS_CHANGED"} {
		t.Run(code, func(t *testing.T) {
			env := newLoginTestEnv(t)
			retrieve(t, env.provider(0))
			env.signin.rejectRefresh = code
			p := env.provider(0)
			p.ReauthWithBrowser = true

			creds := retrieve(t, p)

			if env.opens() != 2 {
				t.Errorf("browser opened %d times, want a second sign-in", env.opens())
			}
			if creds.AccessKeyID != "ASIA2" {
				t.Errorf("credentials = %+v, want the session from the second sign-in", creds)
			}
		})
	}
}

// Other refresh failures, such as missing permissions, are reported rather
// than hidden behind a browser window.
// With login_session_reauth = error, a session that has ended needs the user to
// sign in again on purpose: a command that only wanted credentials doesn't
// open the browser.
func TestLoginSession_StopsWhenTheSessionHasEnded(t *testing.T) {
	for name, end := range map[string]func(*loginTestEnv, *LoginSessionProvider){
		"TOKEN_EXPIRED": func(env *loginTestEnv, _ *LoginSessionProvider) { env.signin.rejectRefresh = "TOKEN_EXPIRED" },
		"USER_CREDENTIALS_CHANGED": func(env *loginTestEnv, _ *LoginSessionProvider) {
			env.signin.rejectRefresh = "USER_CREDENTIALS_CHANGED"
		},
		"login_session_max_age": func(_ *loginTestEnv, p *LoginSessionProvider) {
			p.MaxAge = 4 * time.Hour
			p.now = func() time.Time { return time.Now().Add(4*time.Hour + time.Second) }
		},
	} {
		t.Run(name, func(t *testing.T) {
			env := newLoginTestEnv(t)
			retrieve(t, env.provider(0))
			p := env.provider(0)
			p.ProfileName = "work"
			end(env, p)

			_, err := p.Retrieve(context.Background())

			if err == nil {
				t.Fatal("Retrieve succeeded, want an error saying the session has ended")
			}
			for _, want := range []string{"work", "has ended", "aws-vault clear work", "--login-session-reauth=browser"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("err = %q, want it to mention %q", err, want)
				}
			}
			if env.opens() != 1 {
				t.Errorf("browser opened %d times, want no second sign-in", env.opens())
			}
			if _, err := (&LoginTokenKeyring{Keyring: env.keyring}).Get(testLoginSession); err != nil {
				t.Errorf("stored session: %v, want it kept until the user clears it", err)
			}
		})
	}
}

func TestLoginSession_ReportsOtherRefreshErrors(t *testing.T) {
	env := newLoginTestEnv(t)
	retrieve(t, env.provider(0))
	env.signin.rejectRefresh = "INSUFFICIENT_PERMISSIONS"

	_, err := env.provider(0).Retrieve(context.Background())

	if err == nil || !strings.Contains(err.Error(), "CreateOAuth2Token") {
		t.Errorf("err = %v, want the missing permission named", err)
	}
	if env.opens() != 1 {
		t.Errorf("browser opened %d times, want no second sign-in", env.opens())
	}
	if _, err := (&LoginTokenKeyring{Keyring: env.keyring}).Get(testLoginSession); err != nil {
		t.Errorf("stored token removed after a non-expiry error: %v", err)
	}
}

// login_session_max_age limits how long aws-vault keeps using one sign-in,
// whatever Sign-In would allow.
func TestLoginSession_MaxAge(t *testing.T) {
	t.Run("an older sign-in is replaced", func(t *testing.T) {
		env := newLoginTestEnv(t)
		retrieve(t, env.provider(0))
		p := env.provider(4 * time.Hour)
		p.ReauthWithBrowser = true
		p.now = func() time.Time { return time.Now().Add(4*time.Hour + time.Second) }

		retrieve(t, p)

		if env.opens() != 2 || env.signin.refreshes != 0 {
			t.Errorf("browser opened %d times and %d refreshes, want a new sign-in instead of a refresh", env.opens(), env.signin.refreshes)
		}
	})

	t.Run("credentials never outlive it", func(t *testing.T) {
		env := newLoginTestEnv(t)
		retrieve(t, env.provider(0))
		p := env.provider(4 * time.Hour)
		p.now = func() time.Time { return time.Now().Add(3*time.Hour + 55*time.Minute) }

		creds := retrieve(t, p)

		stored, err := (&LoginTokenKeyring{Keyring: env.keyring}).Get(testLoginSession)
		if err != nil {
			t.Fatal(err)
		}
		if env.opens() != 1 {
			t.Errorf("browser opened %d times, want a refresh within the max age", env.opens())
		}
		if limit := stored.SignedInAt.Add(4 * time.Hour); creds.Expires.After(limit) {
			t.Errorf("credentials expire at %s, after the max age ends at %s", creds.Expires, limit)
		}
	})
}

// Signing in as someone other than login_session names fails, and stores nothing.
func TestLoginSession_RejectsADifferentIdentity(t *testing.T) {
	env := newLoginTestEnv(t)
	env.identity = "arn:aws:iam::111122223333:user/mallory"

	_, err := env.provider(0).Retrieve(context.Background())

	if err == nil || !strings.Contains(err.Error(), "user/mallory") || !strings.Contains(err.Error(), testLoginSession) {
		t.Errorf("err = %v, want both identities named", err)
	}
	if keys, _ := (&LoginTokenKeyring{Keyring: env.keyring}).Keys(); len(keys) != 0 {
		t.Errorf("stored %v after an identity mismatch, want nothing", keys)
	}
}

func TestSameLoginPrincipal(t *testing.T) {
	cases := []struct {
		configured, signedIn string
		want                 bool
	}{
		{"arn:aws:iam::111122223333:user/alice", "arn:aws:iam::111122223333:user/alice", true},
		{"arn:aws:iam::111122223333:user/alice", "arn:aws:iam::111122223333:user/path/alice", false},
		{"arn:aws:iam::111122223333:user/alice", "arn:aws:iam::444455556666:user/alice", false},
		{"arn:aws:iam::111122223333:root", "arn:aws:iam::111122223333:root", true},
		// a role session name changes on every console sign-in
		{"arn:aws:sts::111122223333:assumed-role/Admin/alice@example.com", "arn:aws:sts::111122223333:assumed-role/Admin/other", true},
		{"arn:aws:iam::111122223333:role/Admin", "arn:aws:sts::111122223333:assumed-role/Admin/alice", true},
		{"arn:aws:iam::111122223333:role/Admin", "arn:aws:sts::111122223333:assumed-role/ReadOnly/alice", false},
		{"arn:aws:iam::111122223333:user/Admin", "arn:aws:sts::111122223333:assumed-role/Admin/alice", false},
		{"not an arn", "not an arn", false},
	}
	for _, tc := range cases {
		if got := sameLoginPrincipal(tc.configured, tc.signedIn); got != tc.want {
			t.Errorf("sameLoginPrincipal(%q, %q) = %t, want %t", tc.configured, tc.signedIn, got, tc.want)
		}
	}
}

func testDPoPKeyPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), crand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
}

func TestLoginTokenKeyring(t *testing.T) {
	kr := keyring.NewArrayKeyring(nil)
	tokens := &LoginTokenKeyring{Keyring: kr}
	data := &LoginTokenData{
		RefreshToken: "refresh",
		DPoPKey:      testDPoPKeyPEM(t),
		ClientID:     "arn:aws:signin:::devtools/same-device",
		SignInRegion: "eu-west-1",
		SignedInAt:   time.Now().UTC().Truncate(time.Second),
	}
	if err := tokens.Set(testLoginSession, data); err != nil {
		t.Fatal(err)
	}

	got, err := tokens.Get(testLoginSession)
	if err != nil {
		t.Fatal(err)
	}
	if *got != *data {
		t.Errorf("Get = %+v, want %+v", got, data)
	}

	keys, err := kr.Keys()
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 || !IsLoginTokenKey(keys[0]) {
		t.Errorf("keyring keys = %v, want one login token key", keys)
	}
	if names, _ := (&CredentialKeyring{Keyring: kr}).Keys(); len(names) != 0 {
		t.Errorf("credential names = %v, want login tokens kept out of stored credentials", names)
	}

	if n, err := tokens.RemoveAll(); err != nil || n != 1 {
		t.Fatalf("RemoveAll = %d, %v", n, err)
	}
	if _, err := tokens.Get(testLoginSession); !errors.Is(err, keyring.ErrKeyNotFound) {
		t.Errorf("Get after RemoveAll: err = %v, want ErrKeyNotFound", err)
	}
}

// crossDeviceProvider signs in with a browser "on another device": the test
// plays the user, reading the printed URL, visiting it and pasting back what
// the confirmation page shows, passed through edit.
func (env *loginTestEnv) crossDeviceProvider(t *testing.T, edit func(string) string) *LoginSessionProvider {
	t.Helper()
	p := env.provider(0)
	p.CrossDevice = true
	var printed strings.Builder
	p.stderr = &printed
	p.readSignInCode = func(string) (string, error) {
		u := regexp.MustCompile(regexp.QuoteMeta(env.signin.url) + `/v1/authorize\?\S+`).FindString(printed.String())
		if u == "" {
			return "", fmt.Errorf("no sign-in URL printed in %q", printed.String())
		}
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, u, nil)
		if err != nil {
			return "", err
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return "", err
		}
		defer func() { _ = resp.Body.Close() }()
		shown, err := io.ReadAll(resp.Body)
		if err != nil {
			return "", err
		}
		return edit(string(shown)), nil
	}
	return p
}

func TestLoginSession_SignsInFromAnotherDevice(t *testing.T) {
	env := newLoginTestEnv(t)
	// A terminal may wrap a long paste.
	wrapped := func(shown string) string { return "  " + shown[:20] + "\n" + shown[20:] + "\n" }

	creds := retrieve(t, env.crossDeviceProvider(t, wrapped))

	if env.opens() != 0 {
		t.Errorf("browser opened %d times, want none: the browser is on another device", env.opens())
	}
	if creds.AccessKeyID != "ASIA1" {
		t.Errorf("credentials = %+v, want the signed-in session", creds)
	}
	stored, err := (&LoginTokenKeyring{Keyring: env.keyring}).Get(testLoginSession)
	if err != nil {
		t.Fatal(err)
	}
	if stored.ClientID != "arn:aws:signin:::devtools/cross-device" {
		t.Errorf("stored client = %q, want the cross-device client", stored.ClientID)
	}

	// Refreshing needs no browser on either device.
	if creds := retrieve(t, env.provider(0)); creds.AccessKeyID != "ASIA2" || env.signin.refreshes != 1 {
		t.Errorf("credentials = %+v after %d refreshes, want a refresh of the cross-device session", creds, env.signin.refreshes)
	}
}

func TestLoginSession_RejectsACodeFromAnotherSignIn(t *testing.T) {
	env := newLoginTestEnv(t)
	otherSignIn := func(string) string {
		return base64.StdEncoding.EncodeToString([]byte("code=auth-code&state=someone-elses"))
	}

	_, err := env.crossDeviceProvider(t, otherSignIn).Retrieve(context.Background())

	if err == nil || !strings.Contains(err.Error(), "different sign-in") {
		t.Errorf("err = %v, want the code refused as belonging to a different sign-in", err)
	}
	if env.signin.issued != 0 {
		t.Errorf("%d sessions issued, want the code never exchanged", env.signin.issued)
	}
	if _, err := (&LoginTokenKeyring{Keyring: env.keyring}).Get(testLoginSession); err == nil {
		t.Error("a session was stored, want nothing")
	}
}

func TestLoginSession_ReportsAnExpiredCode(t *testing.T) {
	env := newLoginTestEnv(t)
	env.signin.expireCode = true

	_, err := env.crossDeviceProvider(t, func(shown string) string { return shown }).Retrieve(context.Background())

	if err == nil || !strings.Contains(err.Error(), "expired before it was used") {
		t.Errorf("err = %v, want the expired code explained", err)
	}
}

func TestCodeFromPaste(t *testing.T) {
	const state = "the-state"
	query := "code=auth-code&state=" + state
	for name, tc := range map[string]struct {
		paste, wantCode, wantErr string
	}{
		"standard base64":       {paste: base64.StdEncoding.EncodeToString([]byte(query)), wantCode: "auth-code"},
		"unpadded":              {paste: base64.RawStdEncoding.EncodeToString([]byte(query)), wantCode: "auth-code"},
		"URL-safe":              {paste: base64.URLEncoding.EncodeToString([]byte(query + "&x=??>>")), wantCode: "auth-code"},
		"URL-safe, unpadded":    {paste: base64.RawURLEncoding.EncodeToString([]byte(query)), wantCode: "auth-code"},
		"not base64":            {paste: "auth-code", wantErr: "not the code the sign-in page showed"},
		"another sign-in":       {paste: base64.StdEncoding.EncodeToString([]byte("code=auth-code&state=other")), wantErr: "different sign-in"},
		"no state":              {paste: base64.StdEncoding.EncodeToString([]byte("code=auth-code")), wantErr: "different sign-in"},
		"sign-in refused":       {paste: base64.StdEncoding.EncodeToString([]byte("error=access_denied&error_description=no&state=" + state)), wantErr: "access_denied: no"},
		"no authorization code": {paste: base64.StdEncoding.EncodeToString([]byte("state=" + state)), wantErr: "no authorization code"},
	} {
		t.Run(name, func(t *testing.T) {
			code, err := codeFromPaste(tc.paste, state)
			switch {
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Errorf("err = %v, want %q", err, tc.wantErr)
			case tc.wantErr == "" && (err != nil || code != tc.wantCode):
				t.Errorf("code, err = %q, %v, want %q", code, err, tc.wantCode)
			}
		})
	}
}
