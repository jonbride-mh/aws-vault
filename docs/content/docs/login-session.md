---
title: Signing in with your console credentials (aws login)
linkTitle: aws login
weight: 8
---

[`aws login`](https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-sign-in.html) signs in to the AWS CLI with
the credentials you use for the AWS Management Console, in the browser, without access keys. It is for accounts where
IAM Identity Center (SSO) is not set up: an IAM user, the root user, or a role you sign in to the console with.

The AWS CLI keeps the resulting session in `~/.aws/login/cache` as plain text: the session credentials, the refresh
token and the private key the refresh token is bound to. AWS Vault runs the same sign-in itself and keeps the session in
your keyring instead.

## Configuration

A profile signs in with AWS Sign-In when it has `login_session`:

* `login_session` The identity to sign in as: the ARN of the IAM user, root user or role, for example
  `arn:aws:iam::111122223333:user/alice`. This is the setting `aws login` writes, so a profile you already use with
  `aws login` works as it is. AWS Vault checks that the identity you sign in as in the browser is this one, and refuses
  to keep the session otherwise. For a role, any session of that role matches. In `[default]`, where `aws login`
  without `--profile` writes it, it applies to the default profile and to profiles that `include_profile = default`,
  not to every profile. A profile that already gets credentials another way (stored credentials, `source_profile`,
  SSO, a web identity or `credential_process`) keeps doing so, and ignores `login_session`.
* `region` The region to sign in to. Required.
* `login_session_max_age` Optional. How long AWS Vault keeps using one sign-in, for example `4h`. After that the
  session has ended, as if AWS Sign-In had ended it. Without it, the session lasts until AWS Sign-In ends it.
* `login_session_reauth` Optional. What happens when the session has ended: `browser`, the default, opens the sign-in
  page again; `error` stops and tells you how to sign in again. The `--login-session-reauth` flag and
  `AWS_VAULT_LOGIN_SESSION_REAUTH` override it.

```ini
[profile login]
login_session = arn:aws:iam::111122223333:user/alice
login_session_max_age = 8h
region = eu-west-1

[profile deploy]
source_profile = login
role_arn = arn:aws:iam::444455556666:role/Deploy
region = eu-west-1
```

```shell
$ aws-vault exec deploy -- aws sts get-caller-identity
Opening the AWS sign-in page for arn:aws:iam::111122223333:user/alice in your default browser (use Ctrl-C to abort)
https://eu-west-1.signin.aws.amazon.com/v1/authorize?...
```

The first time, AWS Vault opens the sign-in page in your browser, like `aws login`. AWS asks you to approve the
sign-in there, even when you are already signed in to the console. After that AWS Vault gets new credentials with the
refresh token, without the browser, until the session ends or `login_session_max_age` passes. `--browser` works as
it does for [SSO](../sso/#signing-in).

When the session has ended, AWS Vault opens the sign-in page again and waits for you, as it does for SSO. That
includes commands that only wanted credentials, such as a tool calling `credential_process` in the background. To
never have the browser open for those, set `login_session_reauth = error` in the profile, or
`AWS_VAULT_LOGIN_SESSION_REAUTH=error`: an ended session then stops with an error, and you sign in again by running
`aws-vault clear <profile>` and using the profile, which signs in as it did the first time.

### Signing in from another device

With `--stdout` (or `AWS_VAULT_STDOUT`), or in an SSH session, AWS Vault doesn't open a browser. It prints the sign-in
URL instead, for you to open in a browser on any device, and asks you to paste back the code that the sign-in page
shows once you have approved. This is the `aws login --remote` flow, and it is when [SSO](../sso/#signing-in) uses the
device code flow. It needs a terminal to paste the code into.

```shell
$ aws-vault exec --stdout deploy -- aws sts get-caller-identity
Sign in as arn:aws:iam::111122223333:user/alice at this AWS sign-in page in a browser on any device (Ctrl-C to abort)
https://eu-west-1.signin.aws.amazon.com/v1/authorize?...
Then paste the code the sign-in page shows:
```

AWS Vault checks that the code belongs to the sign-in it started before using it. The code expires after a short time,
so paste it soon after you approve.

With the [`keychain` backend](../backends/#keychain), an SSH session can't show the macOS Keychain's password prompt.
If the aws-vault keychain is locked, AWS Vault stops with `User interaction is not allowed`, so unlock it in the SSH
session first:

```shell
security unlock-keychain ~/Library/Keychains/aws-vault.keychain-db
```

## Credential lifetimes

AWS Sign-In issues session credentials that last at most 15 minutes. `aws-vault exec` puts credentials in the
environment, so a command that runs for longer than that loses access. For long-running commands, use
`aws-vault exec --server`, which serves fresh credentials as the command needs them, or use the profile through
[`credential_process`](../credential-process/).

Assuming a role from a sign-in session is role chaining, which AWS limits to one hour, so AWS Vault caps
`duration_seconds` to one hour for roles sourced from a `login_session` profile.

## Managing sign-ins

`aws-vault list` shows a stored sign-in in the Sessions column of the profiles that use it, as
`login:<account>:<identity>`. `aws-vault clear <profile>` removes the profile's sign-in, so the next use signs in
again; `aws-vault clear` removes every stored sign-in.

With `--parallel-safe`, only one AWS Vault process at a time refreshes a session or opens the browser for it. Each
refresh token can be used only once, so without it, processes refreshing the same session at the same moment can end it
and make you sign in again.
