package vault

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	crand "crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/signin"
	signintypes "github.com/aws/aws-sdk-go-v2/service/signin/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	ststypes "github.com/aws/aws-sdk-go-v2/service/sts/types"
	"github.com/aws/smithy-go/middleware"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	"github.com/byteness/aws-vault/v7/prompt"
	"github.com/byteness/keyring"
)

// The AWS Sign-In clients the AWS CLI's `aws login` uses. Sign-In has no
// client registration. It honours a loopback redirect only for the same-device
// client, and its own confirmation page only for the cross-device client.
const (
	loginClientID            = "arn:aws:signin:::devtools/same-device"
	loginCrossDeviceClientID = "arn:aws:signin:::devtools/cross-device"
)

// LoginSessionProvider gets credentials from an AWS Sign-In session, the
// browser sign-in `aws login` uses, keeping the session in the keyring instead
// of ~/.aws/login/cache. Session credentials last at most 15 minutes; the
// refresh token gets new ones without the browser until Sign-In ends the
// session or MaxAge passes. Then, if ReauthWithBrowser is set, the browser
// sign-in runs again.
type LoginSessionProvider struct {
	// SessionName is the profile's login_session: the identity to sign in as.
	SessionName string

	// ProfileName names the profile in errors.
	ProfileName string

	// ReauthWithBrowser signs in again in the browser when the session has
	// ended, as SSO does. Without it, only a first sign-in opens the browser,
	// and an ended session is an error until the user clears it.
	ReauthWithBrowser bool

	// Region is where a new session is created.
	Region string

	Client     *signin.Client
	TokenCache *LoginTokenKeyring

	// MaxAge, when set, is how long one sign-in is used for.
	MaxAge time.Duration

	// Browser to open the sign-in page in instead of the default browser.
	Browser string
	// UseStdout prints the sign-in URL instead of opening a browser.
	UseStdout bool

	// CrossDevice signs in with a browser on any device: the user opens the
	// printed URL there and pastes back the code the sign-in page shows.
	CrossDevice bool

	// readSignInCode asks the user for that code.
	readSignInCode func(message string) (string, error)

	// CallerIdentity returns the ARN the credentials belong to.
	CallerIdentity func(context.Context, aws.Credentials) (string, error)

	lock   ProcessLock
	stderr io.Writer
	now    func() time.Time
}

// NewLoginSessionProvider creates a provider for a login_session profile,
// keeping sign-ins in loginKeyring and caching session credentials in
// sessionKeyring.
func NewLoginSessionProvider(loginKeyring, sessionKeyring keyring.Keyring, config *ProfileConfig, useSessionCache bool, parallelSafe bool) (aws.CredentialsProvider, error) {
	if config.Region == "" {
		return nil, fmt.Errorf("profile %s: login_session needs a region: set region in the profile, or AWS_REGION", config.ProfileName)
	}

	p := &LoginSessionProvider{
		SessionName:       config.LoginSession,
		ProfileName:       config.ProfileName,
		ReauthWithBrowser: config.LoginSessionReauth != LoginSessionReauthError,
		Region:            config.Region,
		Client:            signin.NewFromConfig(aws.Config{Region: config.Region}),
		TokenCache:        &LoginTokenKeyring{Keyring: loginKeyring},
		MaxAge:            config.LoginSessionMaxAge,
		Browser:           config.SSOBrowser,
		UseStdout:         config.SSOUseStdout,
		CrossDevice:       config.SSOUseStdout || inSSHSession(),
		CallerIdentity: func(ctx context.Context, creds aws.Credentials) (string, error) {
			cfg := NewAwsConfigWithCredsProvider(credentials.StaticCredentialsProvider{Value: creds}, config.Region, config.STSRegionalEndpoints, config.EndpointURL)
			out, err := sts.NewFromConfig(cfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
			if err != nil {
				return "", err
			}
			return aws.ToString(out.Arn), nil
		},
	}
	if parallelSafe {
		p.lock = NewDefaultLock("aws-vault.login", config.LoginSession)
	}

	if !useSessionCache {
		return p, nil
	}
	return NewCachedSessionProvider(
		SessionMetadata{
			Type:        "signin.CreateOAuth2Token",
			ProfileName: config.ProfileName,
			MfaSerial:   config.LoginSession,
		},
		p,
		&SessionKeyring{Keyring: sessionKeyring},
		defaultExpirationWindow,
		parallelSafe,
	), nil
}

// Retrieve returns session credentials, refreshing the stored session or
// signing in with the browser.
func (p *LoginSessionProvider) Retrieve(ctx context.Context) (aws.Credentials, error) {
	if p.lock == nil {
		return p.retrieve(ctx)
	}
	// One process at a time: a refresh token is single use, and only one
	// process should open the browser.
	return withProcessLock(ctx, p.lock, lockWaiterOpts{
		LockPath:  p.lock.Path(),
		WarnMsg:   "Waiting for login session lock at %s\n",
		LogMsg:    "Waiting for login session lock at %s",
		WaitDelay: 100 * time.Millisecond,
		LogEvery:  15 * time.Second,
		WarnAfter: 5 * time.Second,
		Logf:      log.Printf,
		Warnf: func(format string, args ...any) {
			_, _ = fmt.Fprintf(p.errOut(), format, args...)
		},
	}, "login session", func() (aws.Credentials, error) {
		return p.retrieve(ctx)
	})
}

// RetrieveStsCredentials is Retrieve in the form CachedSessionProvider caches.
func (p *LoginSessionProvider) RetrieveStsCredentials(ctx context.Context) (*ststypes.Credentials, error) {
	creds, err := p.Retrieve(ctx)
	if err != nil {
		return nil, err
	}
	return &ststypes.Credentials{
		AccessKeyId:     aws.String(creds.AccessKeyID),
		SecretAccessKey: aws.String(creds.SecretAccessKey),
		SessionToken:    aws.String(creds.SessionToken),
		Expiration:      aws.Time(creds.Expires),
	}, nil
}

func (p *LoginSessionProvider) retrieve(ctx context.Context) (aws.Credentials, error) {
	data, err := p.TokenCache.Get(p.SessionName)
	switch {
	case errors.Is(err, keyring.ErrKeyNotFound):
		log.Printf("login session %s: not signed in", p.SessionName)
	case err != nil:
		return aws.Credentials{}, err
	case p.MaxAge > 0 && !p.timeNow().Before(data.SignedInAt.Add(p.MaxAge)):
		return p.ended(ctx, fmt.Sprintf("signed in at %s, longer ago than login_session_max_age %s", data.SignedInAt.Format(time.RFC3339), p.MaxAge))
	default:
		creds, err := p.refresh(ctx, data)
		if !errors.Is(err, errLoginSessionEnded) {
			return creds, err
		}
		return p.ended(ctx, strings.TrimPrefix(err.Error(), errLoginSessionEnded.Error()+": "))
	}

	return p.signIn(ctx)
}

// ended handles a stored session that only a new sign-in can replace: by
// signing in again, as SSO does, unless the user has asked aws-vault never to
// open the browser for a command that only wanted credentials.
func (p *LoginSessionProvider) ended(ctx context.Context, reason string) (aws.Credentials, error) {
	if p.ReauthWithBrowser {
		log.Printf("login session %s has ended (%s): signing in again", p.SessionName, reason)
		return p.signIn(ctx)
	}
	return aws.Credentials{}, fmt.Errorf("profile %s: login session %s has ended (%s). "+
		"To sign in again, run `aws-vault clear %s` and use the profile again, or use --login-session-reauth=browser",
		p.ProfileName, p.SessionName, reason, p.ProfileName)
}

// errLoginSessionEnded means only a new sign-in will get credentials.
var errLoginSessionEnded = errors.New("the session has ended")

// loginSessionEndedReasons are the refresh errors that end a session.
var loginSessionEndedReasons = map[signintypes.OAuth2ErrorCode]string{
	signintypes.OAuth2ErrorCodeTokenExpired:           "it has expired",
	signintypes.OAuth2ErrorCodeUserCredentialsChanged: "the password has changed",
}

func (p *LoginSessionProvider) refresh(ctx context.Context, data *LoginTokenData) (aws.Credentials, error) {
	key, err := parseDPoPKey(data.DPoPKey)
	if err != nil {
		return aws.Credentials{}, fmt.Errorf("%w: the stored DPoP key is unusable: %s", errLoginSessionEnded, err)
	}

	optFns := []func(*signin.Options){withDPoP(key)}
	if data.SignInRegion != "" {
		region := data.SignInRegion
		optFns = append(optFns, func(o *signin.Options) { o.Region = region })
	}
	out, err := p.Client.CreateOAuth2Token(ctx, &signin.CreateOAuth2TokenInput{
		TokenInput: &signintypes.CreateOAuth2TokenRequestBody{
			ClientId:     aws.String(data.ClientID),
			GrantType:    aws.String("refresh_token"),
			RefreshToken: aws.String(data.RefreshToken),
		},
	}, optFns...)
	if err != nil {
		var denied *signintypes.AccessDeniedException
		if errors.As(err, &denied) {
			if reason, ok := loginSessionEndedReasons[denied.Error_]; ok {
				return aws.Credentials{}, fmt.Errorf("%w: %s", errLoginSessionEnded, reason)
			}
			if denied.Error_ == signintypes.OAuth2ErrorCodeInsufficientPermissions {
				return aws.Credentials{}, fmt.Errorf("refreshing login session %s: you may be missing permission for the CreateOAuth2Token action: %w", p.SessionName, err)
			}
		}
		return aws.Credentials{}, fmt.Errorf("refreshing login session %s: %w", p.SessionName, err)
	}
	if out.TokenOutput == nil || aws.ToString(out.TokenOutput.RefreshToken) == "" {
		return aws.Credentials{}, fmt.Errorf("refreshing login session %s: the response has no refresh token", p.SessionName)
	}

	// Sign-In has already retired the refresh token that was just spent, so a
	// failure to store the new one is logged rather than returned: these
	// credentials are still good, and the next refresh fails as an ended session.
	data.RefreshToken = aws.ToString(out.TokenOutput.RefreshToken)
	if err := p.TokenCache.Set(p.SessionName, data); err != nil {
		log.Printf("login session %s: storing the refreshed session failed: %s", p.SessionName, err)
	}
	log.Printf("login session %s: refreshed", p.SessionName)
	return p.credentials(out.TokenOutput, data)
}

// loginSignInTimeout is a variable so tests can shorten it.
var loginSignInTimeout = defaultPKCESignInTimeout

// signIn runs the AWS Sign-In authorization code flow with PKCE, in a browser
// on this machine or, with CrossDevice, on any device, binding the session to
// a new DPoP key.
func (p *LoginSessionProvider) signIn(ctx context.Context) (aws.Credentials, error) {
	verifierBytes := make([]byte, 32)
	if _, err := crand.Read(verifierBytes); err != nil {
		return aws.Credentials{}, fmt.Errorf("generating PKCE verifier: %w", err)
	}
	verifier := base64.RawURLEncoding.EncodeToString(verifierBytes)
	challenge := sha256.Sum256([]byte(verifier))

	key, err := ecdsa.GenerateKey(elliptic.P256(), crand.Reader)
	if err != nil {
		return aws.Credentials{}, fmt.Errorf("generating DPoP key: %w", err)
	}

	authorize := p.authorizeOnThisDevice
	clientID := loginClientID
	if p.CrossDevice {
		authorize = p.authorizeOnAnotherDevice
		clientID = loginCrossDeviceClientID
	}
	code, redirectURI, err := authorize(ctx, base64.RawURLEncoding.EncodeToString(challenge[:]))
	if err != nil {
		return aws.Credentials{}, err
	}

	out, err := p.Client.CreateOAuth2Token(ctx, &signin.CreateOAuth2TokenInput{
		TokenInput: &signintypes.CreateOAuth2TokenRequestBody{
			ClientId:     aws.String(clientID),
			GrantType:    aws.String("authorization_code"),
			Code:         aws.String(code),
			CodeVerifier: aws.String(verifier),
			RedirectUri:  aws.String(redirectURI),
		},
	}, withDPoP(key))
	if err != nil {
		var denied *signintypes.AccessDeniedException
		if errors.As(err, &denied) && denied.Error_ == signintypes.OAuth2ErrorCodeAuthcodeExpired {
			return aws.Credentials{}, fmt.Errorf("signing in to login session %s: the sign-in code expired before it was used, sign in again: %w", p.SessionName, err)
		}
		return aws.Credentials{}, fmt.Errorf("signing in to login session %s: %w", p.SessionName, err)
	}
	if out.TokenOutput == nil || aws.ToString(out.TokenOutput.RefreshToken) == "" {
		return aws.Credentials{}, fmt.Errorf("signing in to login session %s: the response has no refresh token", p.SessionName)
	}

	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return aws.Credentials{}, fmt.Errorf("encoding DPoP key: %w", err)
	}
	data := &LoginTokenData{
		RefreshToken: aws.ToString(out.TokenOutput.RefreshToken),
		DPoPKey:      string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})),
		ClientID:     clientID,
		SignInRegion: p.Region,
		SignedInAt:   p.timeNow(),
	}
	creds, err := p.credentials(out.TokenOutput, data)
	if err != nil {
		return aws.Credentials{}, err
	}

	// The browser may have been signed in as someone else: refuse to keep
	// their session under this login_session.
	signedInAs, err := p.CallerIdentity(ctx, creds)
	if err != nil {
		return aws.Credentials{}, fmt.Errorf("checking who signed in: %w", err)
	}
	if !sameLoginPrincipal(p.SessionName, signedInAs) {
		return aws.Credentials{}, fmt.Errorf("signed in as %s, but the profile's login_session is %s: sign in as that identity, or change login_session", signedInAs, p.SessionName)
	}

	if err := p.TokenCache.Set(p.SessionName, data); err != nil {
		log.Printf("login session %s: storing the session failed, the next run signs in again: %s", p.SessionName, err)
	}
	log.Printf("login session %s: signed in", p.SessionName)
	return creds, nil
}

// authorizeOnThisDevice gets an authorization code through a browser on this
// machine, which Sign-In redirects back to a loopback listener.
func (p *LoginSessionProvider) authorizeOnThisDevice(ctx context.Context, challenge string) (code, redirectURI string, err error) {
	cbServer, err := newOauthCallbackServer(ctx)
	if err != nil {
		return "", "", fmt.Errorf("failed to create oauthCallbackServer: %w", err)
	}
	defer cbServer.shutdown() //nolint:contextcheck // must run even after ctx is cancelled
	go func() {
		if err := cbServer.Serve(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("Failed to run oauthCallbackServer: %s", err)
		}
	}()
	redirectURI = cbServer.redirectURI()

	authorizeURL, err := p.authorizeURL(ctx, loginClientID, cbServer.state, redirectURI, challenge)
	if err != nil {
		return "", "", err
	}
	p.openOrPrintURL(authorizeURL)

	var r oauthCallbackResult
	select {
	case r = <-cbServer.resultChan:
	case <-ctx.Done():
		return "", "", fmt.Errorf("aborted waiting for the sign-in callback: %w", ctx.Err())
	case <-time.After(loginSignInTimeout):
		return "", "", fmt.Errorf("sign-in did not complete in the browser within %s", loginSignInTimeout)
	}
	if r.err != nil {
		return "", "", r.err
	}
	return r.code, redirectURI, nil
}

// authorizeOnAnotherDevice gets an authorization code through a browser on
// any device. Nothing there can reach a listener here, so Sign-In shows the
// result on its confirmation page and the user pastes it back.
func (p *LoginSessionProvider) authorizeOnAnotherDevice(ctx context.Context, challenge string) (code, redirectURI string, err error) {
	stateBytes := make([]byte, 32)
	if _, err := crand.Read(stateBytes); err != nil {
		return "", "", fmt.Errorf("generating state: %w", err)
	}
	state := base64.RawURLEncoding.EncodeToString(stateBytes)

	endpoint, err := p.endpoint(ctx)
	if err != nil {
		return "", "", err
	}
	redirectURI = endpoint.JoinPath("v1", "sessions", "confirmation").String()
	authorizeURL, err := p.authorizeURL(ctx, loginCrossDeviceClientID, state, redirectURI, challenge)
	if err != nil {
		return "", "", err
	}
	_, _ = fmt.Fprintf(p.errOut(), "Sign in as %s at this AWS sign-in page in a browser on any device (Ctrl-C to abort)\n%s\n", p.SessionName, authorizeURL)

	read := p.readSignInCode
	if read == nil {
		read = prompt.TerminalPrompt
	}
	paste, err := read("Then paste the code the sign-in page shows: ")
	if err != nil {
		return "", "", fmt.Errorf("reading the sign-in code (signing in from another device needs a terminal): %w", err)
	}
	code, err = codeFromPaste(paste, state)
	return code, redirectURI, err
}

// codeFromPaste reads the authorization code out of what Sign-In's
// confirmation page shows: base64 of the query string a loopback redirect
// would have carried. Any base64 alphabet and padding is accepted, and
// whitespace is ignored, since a terminal may wrap the pasted value. The state
// must match before anything else in it is believed: it is what shows the code
// answers this sign-in, not one someone else started.
func codeFromPaste(paste, state string) (string, error) {
	compact := strings.Join(strings.Fields(paste), "")
	var decoded []byte
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(compact); err == nil {
			decoded = b
			break
		}
	}
	if decoded == nil {
		return "", errors.New("that is not the code the sign-in page showed: copy all of it")
	}
	q, err := url.ParseQuery(string(decoded))
	if err != nil {
		return "", errors.New("that is not the code the sign-in page showed: copy all of it")
	}
	if subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(state)) != 1 {
		return "", errors.New("that code is from a different sign-in: sign in again with the URL printed here")
	}
	if e := q.Get("error"); e != "" {
		return "", fmt.Errorf("the sign-in was refused: %s: %s", e, q.Get("error_description"))
	}
	if q.Get("code") == "" {
		return "", errors.New("the code the sign-in page showed has no authorization code in it")
	}
	return q.Get("code"), nil
}

// credentials turns a token response into credentials, ending them no later
// than MaxAge after the sign-in.
func (p *LoginSessionProvider) credentials(out *signintypes.CreateOAuth2TokenResponseBody, data *LoginTokenData) (aws.Credentials, error) {
	if out.AccessToken == nil || out.ExpiresIn == nil {
		return aws.Credentials{}, errors.New("the Sign-In response has no credentials")
	}
	expires := p.timeNow().Add(time.Duration(*out.ExpiresIn) * time.Second)
	if p.MaxAge > 0 {
		if limit := data.SignedInAt.Add(p.MaxAge); expires.After(limit) {
			expires = limit
		}
	}
	return aws.Credentials{
		AccessKeyID:     aws.ToString(out.AccessToken.AccessKeyId),
		SecretAccessKey: aws.ToString(out.AccessToken.SecretAccessKey),
		SessionToken:    aws.ToString(out.AccessToken.SessionToken),
		Source:          "LoginSessionProvider",
		CanExpire:       true,
		Expires:         expires,
		AccountID:       accountIDFromARN(p.SessionName),
	}, nil
}

// endpoint resolves the Sign-In endpoint from the client's options, so the
// pages that aren't modeled operations work in every partition.
func (p *LoginSessionProvider) endpoint(ctx context.Context) (*url.URL, error) {
	o := p.Client.Options()
	e, err := o.EndpointResolverV2.ResolveEndpoint(ctx, signin.EndpointParameters{
		Region:         aws.String(o.Region),
		Endpoint:       o.BaseEndpoint,
		IsControlPlane: aws.Bool(false),
	})
	if err != nil {
		return nil, fmt.Errorf("failed to resolve the Sign-In endpoint: %w", err)
	}
	if e.URI.Scheme == "" || e.URI.Host == "" {
		return nil, fmt.Errorf("sign-In endpoint %q is not an absolute URL", e.URI.String())
	}
	return &e.URI, nil
}

// authorizeURL is the /v1/authorize page that starts a sign-in.
func (p *LoginSessionProvider) authorizeURL(ctx context.Context, clientID, state, redirectURI, challenge string) (string, error) {
	endpoint, err := p.endpoint(ctx)
	if err != nil {
		return "", err
	}
	u := endpoint.JoinPath("v1", "authorize")
	u.RawQuery = url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"state":                 {state},
		"code_challenge_method": {"SHA-256"},
		"scope":                 {"openid"},
		"redirect_uri":          {redirectURI},
		"code_challenge":        {challenge},
	}.Encode()
	return u.String(), nil
}

func (p *LoginSessionProvider) openOrPrintURL(url string) {
	if p.UseStdout {
		_, _ = fmt.Fprintf(p.errOut(), "Open the AWS sign-in page in a browser (use Ctrl-C to abort)\n%s\n", url)
		return
	}
	browser := p.Browser
	if browser == "" {
		browser = "your default browser"
	}
	_, _ = fmt.Fprintf(p.errOut(), "Opening the AWS sign-in page for %s in %s (use Ctrl-C to abort)\n%s\n", p.SessionName, browser, url)
	if err := openBrowser(url, p.Browser); err != nil {
		log.Printf("Failed to open browser: %s", err)
	}
}

func (p *LoginSessionProvider) errOut() io.Writer {
	if p.stderr != nil {
		return p.stderr
	}
	return os.Stderr
}

func (p *LoginSessionProvider) timeNow() time.Time {
	if p.now != nil {
		return p.now()
	}
	return time.Now()
}

// sameLoginPrincipal reports whether signedIn, the ARN STS reports for a new
// session, is the identity login_session names. A role session name changes
// on every sign-in, so only the role is compared.
func sameLoginPrincipal(configured, signedIn string) bool {
	want, ok1 := loginPrincipal(configured)
	got, ok2 := loginPrincipal(signedIn)
	return ok1 && ok2 && want == got
}

// loginPrincipal reduces an IAM user, root, role or assumed role ARN to the
// identity behind it.
func loginPrincipal(s string) (string, bool) {
	a, err := arn.Parse(s)
	if err != nil || a.AccountID == "" {
		return "", false
	}
	prefix := a.Partition + ":" + a.AccountID + ":"
	switch {
	case a.Service == "iam" && a.Resource == "root":
		return prefix + "root", true
	case a.Service == "iam" && strings.HasPrefix(a.Resource, "user/"):
		return prefix + a.Resource, true
	case a.Service == "iam" && strings.HasPrefix(a.Resource, "role/"):
		// a role ARN may carry a path; an assumed role ARN never does
		name := a.Resource[strings.LastIndex(a.Resource, "/")+1:]
		return prefix + "role/" + name, true
	case a.Service == "sts" && strings.HasPrefix(a.Resource, "assumed-role/"):
		role, _, ok := strings.Cut(strings.TrimPrefix(a.Resource, "assumed-role/"), "/")
		return prefix + "role/" + role, ok && role != ""
	}
	return "", false
}

// withDPoP adds an RFC 9449 proof of possession of key to each request, which
// Sign-In requires to bind a session to the key and to refresh it.
func withDPoP(key *ecdsa.PrivateKey) func(*signin.Options) {
	return signin.WithAPIOptions(func(stack *middleware.Stack) error {
		return stack.Finalize.Add(&dpopSigner{key: key}, middleware.After)
	})
}

type dpopSigner struct {
	key *ecdsa.PrivateKey
}

func (*dpopSigner) ID() string { return "aws-vault.DPoP" }

func (s *dpopSigner) HandleFinalize(ctx context.Context, in middleware.FinalizeInput, next middleware.FinalizeHandler) (
	middleware.FinalizeOutput, middleware.Metadata, error,
) {
	req, ok := in.Request.(*smithyhttp.Request)
	if !ok {
		return middleware.FinalizeOutput{}, middleware.Metadata{}, fmt.Errorf("unexpected transport type %T", in.Request)
	}
	proof, err := dpopProof(s.key, req.Method, req.URL)
	if err != nil {
		return middleware.FinalizeOutput{}, middleware.Metadata{}, fmt.Errorf("DPoP proof: %w", err)
	}
	req.Header.Set("DPoP", proof)
	return next.HandleFinalize(ctx, in)
}

// dpopProof signs a DPoP proof JWT for a request: ES256, with the public key
// in the header, and the target URI without query or fragment (RFC 9449 §4.2).
func dpopProof(key *ecdsa.PrivateKey, method string, target *url.URL) (string, error) {
	pub, err := key.PublicKey.ECDH()
	if err != nil {
		return "", err
	}
	point := pub.Bytes() // 0x04 || X || Y
	const size = 32
	header, err := json.Marshal(map[string]any{
		"typ": "dpop+jwt",
		"alg": "ES256",
		"jwk": map[string]string{
			"kty": "EC",
			"crv": "P-256",
			"x":   base64.RawURLEncoding.EncodeToString(point[1 : 1+size]),
			"y":   base64.RawURLEncoding.EncodeToString(point[1+size:]),
		},
	})
	if err != nil {
		return "", err
	}

	jti := make([]byte, 16)
	if _, err := crand.Read(jti); err != nil {
		return "", err
	}
	htu := *target
	htu.RawQuery, htu.Fragment = "", ""
	claims, err := json.Marshal(map[string]any{
		"jti": base64.RawURLEncoding.EncodeToString(jti),
		"htm": method,
		"htu": htu.String(),
		"iat": time.Now().Unix(),
	})
	if err != nil {
		return "", err
	}

	signingInput := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(claims)
	digest := sha256.Sum256([]byte(signingInput))
	r, sv, err := ecdsa.Sign(crand.Reader, key, digest[:])
	if err != nil {
		return "", err
	}
	// JOSE ES256 signatures are r || s, each padded to the curve size
	sig := make([]byte, 2*size)
	r.FillBytes(sig[:size])
	sv.FillBytes(sig[size:])
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func parseDPoPKey(pemKey string) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(pemKey))
	if block == nil {
		return nil, errors.New("not PEM encoded")
	}
	key, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	if key.Curve != elliptic.P256() {
		return nil, errors.New("not a P-256 key")
	}
	return key, nil
}
