package vault_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/byteness/aws-vault/v7/vault"
)

var loginSessionConfig = []byte(`
[profile login]
login_session = arn:aws:iam::111122223333:user/alice
region = eu-west-1

[profile login-capped]
login_session = arn:aws:iam::111122223333:user/alice
login_session_max_age = 4h
region = eu-west-1

[profile login-bad-max-age]
login_session = arn:aws:iam::111122223333:user/alice
login_session_max_age = four hours
region = eu-west-1

[profile login-reauth]
login_session = arn:aws:iam::111122223333:user/alice
login_session_reauth = browser
region = eu-west-1

[profile login-no-reauth]
login_session = arn:aws:iam::111122223333:user/alice
login_session_reauth = error
region = eu-west-1

[profile login-bad-reauth]
login_session = arn:aws:iam::111122223333:user/alice
login_session_reauth = sometimes
region = eu-west-1

[profile login-no-region]
login_session = arn:aws:iam::111122223333:user/alice

[profile role-from-login]
source_profile = login
role_arn = arn:aws:iam::444455556666:role/Deploy
duration_seconds = 7200
region = eu-west-1
`)

func loadLoginProfile(t *testing.T, name string) (*vault.ProfileConfig, error) {
	t.Helper()
	configFile, err := vault.LoadConfig(newConfigFile(t, loginSessionConfig))
	if err != nil {
		t.Fatal(err)
	}
	return vault.NewConfigLoader(vault.ProfileConfig{MfaPromptMethod: "terminal"}, configFile, name).GetProfileConfig(name)
}

func TestConfigParsesLoginSession(t *testing.T) {
	config, err := loadLoginProfile(t, "login-capped")
	if err != nil {
		t.Fatal(err)
	}
	if !config.HasLoginSession() || config.LoginSession != "arn:aws:iam::111122223333:user/alice" {
		t.Errorf("login session = %q, want the configured ARN", config.LoginSession)
	}
	if config.LoginSessionMaxAge != 4*time.Hour {
		t.Errorf("max age = %s, want 4h", config.LoginSessionMaxAge)
	}

	if _, err := loadLoginProfile(t, "login-bad-max-age"); err == nil || !strings.Contains(err.Error(), "login_session_max_age") {
		t.Errorf("err = %v, want the bad login_session_max_age reported", err)
	}
}

func TestLoginSessionProfileUsesLoginProvider(t *testing.T) {
	config, err := loadLoginProfile(t, "login")
	if err != nil {
		t.Fatal(err)
	}
	ckr := newSeededKeyring(t, "")

	p, err := vault.NewTempCredentialsProvider(config, ckr, ckr.Keyring, false, false)
	if err != nil {
		t.Fatal(err)
	}

	cached, ok := p.(*vault.CachedSessionProvider)
	if !ok {
		t.Fatalf("expected CachedSessionProvider, got %T", p)
	}
	login, ok := cached.SessionProvider.(*vault.LoginSessionProvider)
	if !ok {
		t.Fatalf("expected LoginSessionProvider, got %T", cached.SessionProvider)
	}
	if login.SessionName != config.LoginSession || login.Region != "eu-west-1" {
		t.Errorf("provider = %+v, want the profile's login session and region", login)
	}
}

func TestLoginSessionNeedsARegion(t *testing.T) {
	config, err := loadLoginProfile(t, "login-no-region")
	if err != nil {
		t.Fatal(err)
	}
	ckr := newSeededKeyring(t, "")

	_, err = vault.NewTempCredentialsProvider(config, ckr, ckr.Keyring, false, false)
	if err == nil || !strings.Contains(err.Error(), "login_session needs a region") {
		t.Errorf("err = %v, want a missing region reported", err)
	}
}

// Sign-In issues session credentials, so a role assumed from them is role
// chaining, which AWS limits to one hour.
func TestRoleFromLoginSessionIsCappedToAnHour(t *testing.T) {
	config, err := loadLoginProfile(t, "role-from-login")
	if err != nil {
		t.Fatal(err)
	}
	ckr := newSeededKeyring(t, "")

	p, err := vault.NewTempCredentialsProvider(config, ckr, ckr.Keyring, false, false)
	if err != nil {
		t.Fatal(err)
	}

	// without MFA, assumed roles aren't cached
	if _, ok := p.(*vault.AssumeRoleProvider); !ok {
		t.Fatalf("expected an AssumeRoleProvider, got %T", p)
	}
	if config.AssumeRoleDuration != vault.RoleChainingMaximumDuration {
		t.Errorf("AssumeRole duration = %s, want the role chaining maximum %s", config.AssumeRoleDuration, vault.RoleChainingMaximumDuration)
	}
}

func TestAccountIDForLoginSessionProfile(t *testing.T) {
	for profile, want := range map[string]string{"login": "111122223333", "role-from-login": "444455556666"} {
		config, err := loadLoginProfile(t, profile)
		if err != nil {
			t.Fatal(err)
		}
		got, err := vault.AccountIDForProfile(config, newSeededKeyring(t, ""))
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("%s: account ID = %q, want %q", profile, got, want)
		}
	}
}

// `aws login` without --profile writes login_session to [default]. Like
// aws_account_id, it names one identity, so other profiles must not inherit it
// from [default], though include_profile still brings it in explicitly.
func TestLoginSessionIsNotInheritedFromDefault(t *testing.T) {
	configFile, err := vault.LoadConfig(newConfigFile(t, []byte(`
[default]
login_session = arn:aws:iam::111122223333:user/alice
login_session_max_age = 4h
region = eu-west-1

[profile webidentity]
role_arn = arn:aws:iam::555555555555:role/Web
web_identity_token_file = /tmp/token

[profile includes-default]
include_profile = default
`)))
	if err != nil {
		t.Fatal(err)
	}
	load := func(name string) *vault.ProfileConfig {
		t.Helper()
		config, err := vault.NewConfigLoader(vault.ProfileConfig{}, configFile, name).GetProfileConfig(name)
		if err != nil {
			t.Fatal(err)
		}
		return config
	}

	if c := load("default"); c.LoginSession != "arn:aws:iam::111122223333:user/alice" {
		t.Errorf("default: login session = %q, want its own", c.LoginSession)
	}
	if c := load("includes-default"); c.LoginSession != "arn:aws:iam::111122223333:user/alice" {
		t.Errorf("includes-default: login session = %q, want the included one", c.LoginSession)
	}
	c := load("webidentity")
	if c.LoginSession != "" {
		t.Errorf("webidentity: login session = %q, want none inherited from [default]", c.LoginSession)
	}
	if c.LoginSessionMaxAge != 4*time.Hour {
		t.Errorf("webidentity: max age = %s, want the [default] policy of 4h", c.LoginSessionMaxAge)
	}
	ckr := newSeededKeyring(t, "")
	p, err := vault.NewTempCredentialsProvider(c, ckr, ckr.Keyring, false, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := p.(*vault.CachedSessionProvider).SessionProvider.(*vault.AssumeRoleWithWebIdentityProvider); !ok {
		t.Errorf("webidentity: provider = %T, want web identity", p.(*vault.CachedSessionProvider).SessionProvider)
	}
}

// Profiles that already got credentials another way keep doing so: a
// login_session that `aws login` also wrote into one doesn't change it.
func TestLoginSessionDoesNotOverrideExistingSources(t *testing.T) {
	configFile, err := vault.LoadConfig(newConfigFile(t, []byte(`
[profile credproc]
credential_process = /bin/true
login_session = arn:aws:iam::111122223333:user/alice
region = eu-west-1

[profile webidentity]
role_arn = arn:aws:iam::555555555555:role/Web
web_identity_token_file = /tmp/token
login_session = arn:aws:iam::111122223333:user/alice
region = eu-west-1
`)))
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"credproc":    "*vault.CredentialProcessProvider",
		"webidentity": "*vault.AssumeRoleWithWebIdentityProvider",
	} {
		config, err := vault.NewConfigLoader(vault.ProfileConfig{}, configFile, name).GetProfileConfig(name)
		if err != nil {
			t.Fatal(err)
		}
		ckr := newSeededKeyring(t, "")
		p, err := vault.NewTempCredentialsProvider(config, ckr, ckr.Keyring, false, false)
		if err != nil {
			t.Fatal(err)
		}
		if got := fmt.Sprintf("%T", p.(*vault.CachedSessionProvider).SessionProvider); got != want {
			t.Errorf("%s: provider = %s, want %s", name, got, want)
		}
	}
}

func TestConfigParsesLoginSessionReauth(t *testing.T) {
	config, err := loadLoginProfile(t, "login-reauth")
	if err != nil {
		t.Fatal(err)
	}
	if config.LoginSessionReauth != "browser" {
		t.Errorf("reauth = %q, want browser", config.LoginSessionReauth)
	}
	if _, err := loadLoginProfile(t, "login-bad-reauth"); err == nil || !strings.Contains(err.Error(), "login_session_reauth") {
		t.Errorf("err = %v, want the bad login_session_reauth reported", err)
	}
}

func TestLoginSessionReauthReachesTheProvider(t *testing.T) {
	configFile, err := vault.LoadConfig(newConfigFile(t, loginSessionConfig))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		profile, flag string
		want          bool
	}{
		// Like SSO, an ended session signs in again unless the user has said not to.
		{"login", "", true},
		{"login-reauth", "", true},
		{"login-no-reauth", "", false},
		// --login-session-reauth and AWS_VAULT_LOGIN_SESSION_REAUTH override the profile, like other flags.
		{"login", "error", false},
		{"login-no-reauth", "browser", true},
	} {
		config, err := vault.NewConfigLoader(vault.ProfileConfig{LoginSessionReauth: tc.flag}, configFile, tc.profile).GetProfileConfig(tc.profile)
		if err != nil {
			t.Fatal(err)
		}
		ckr := newSeededKeyring(t, "")
		p, err := vault.NewTempCredentialsProvider(config, ckr, ckr.Keyring, false, false)
		if err != nil {
			t.Fatal(err)
		}
		lp := p.(*vault.CachedSessionProvider).SessionProvider.(*vault.LoginSessionProvider)
		if lp.ReauthWithBrowser != tc.want || lp.ProfileName != tc.profile {
			t.Errorf("profile %s, flag %q: reauth = %v, profile = %q, want %v, %q", tc.profile, tc.flag, lp.ReauthWithBrowser, lp.ProfileName, tc.want, tc.profile)
		}
	}
}

// As SSO switches to the device code flow, a login session signs in with a
// browser on another device when --stdout is set or in an SSH session.
func TestLoginSessionSignsInFromAnotherDeviceWhen(t *testing.T) {
	for _, tc := range []struct {
		name       string
		useStdout  bool
		sshSession bool
		want       bool
	}{
		{"on this machine", false, false, false},
		{"--stdout", true, false, true},
		{"in an SSH session", false, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, v := range []string{"SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"} {
				t.Setenv(v, "")
			}
			if tc.sshSession {
				t.Setenv("SSH_CONNECTION", "192.0.2.1 50000 192.0.2.2 22")
			}
			configFile, err := vault.LoadConfig(newConfigFile(t, loginSessionConfig))
			if err != nil {
				t.Fatal(err)
			}
			config, err := vault.NewConfigLoader(vault.ProfileConfig{SSOUseStdout: tc.useStdout}, configFile, "login").GetProfileConfig("login")
			if err != nil {
				t.Fatal(err)
			}
			ckr := newSeededKeyring(t, "")
			p, err := vault.NewTempCredentialsProvider(config, ckr, ckr.Keyring, false, false)
			if err != nil {
				t.Fatal(err)
			}
			if got := p.(*vault.CachedSessionProvider).SessionProvider.(*vault.LoginSessionProvider).CrossDevice; got != tc.want {
				t.Errorf("cross-device = %v, want %v", got, tc.want)
			}
		})
	}
}
