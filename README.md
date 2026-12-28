# Redmine OIDC

OpenID Connect single sign-on plugin for Redmine. Works with any OIDC-compliant identity provider including Google, Microsoft Entra ID, Okta, Keycloak, and others.

This is a fork of [enricohuang/redmine_oidc](https://github.com/enricohuang/redmine_oidc) hardened for production use and updated for Redmine 7. See [CHANGELOG.md](CHANGELOG.md).

## Features

- **SSO login** -- adds a configurable "Sign in with ..." button to the Redmine login page
- **Automatic OIDC sign-in** -- optionally redirect users into the OIDC flow as soon as they open the Redmine login page
- **Primary OIDC login mode** -- optionally promote the OIDC button and keep local username/password login as a fallback
- **Self-service account linking** -- users can link their own OIDC identity from My Account, even if their OIDC email differs from their Redmine email
- **Conflict detection** -- if an OIDC identity is already linked to another Redmine user, linking is rejected
- **Auto-registration** -- optionally create Redmine accounts on first OIDC login, active immediately or waiting for administrator approval
- **Email matching** -- optionally match existing Redmine users by (verified) email when no OIDC link exists
- **Admin OIDC management** -- admins can view and remove OIDC links from the user edit page
- **Multiple link support** -- correctly handles users with multiple OIDC links (e.g. after a provider change)
- **Two-factor authentication** -- Redmine's own two-factor authentication is still required for users who enabled it, or can be delegated to the provider
- **Single logout** -- optionally sign the user out of the provider too (RP-Initiated Logout)
- **Secrets outside the database** -- the provider settings can come from environment variables or a YAML file

## Security

The plugin implements the OpenID Connect Authorization Code flow with:

- **ID token validation** (OIDC Core 3.1.3.7): signature checked against the provider's JWKS (asymmetric algorithms only; `none` and HMAC are refused), `iss`, `aud`, `azp`, `exp`, `iat` and `nonce`
- **PKCE** (S256), **state** and **nonce**, bound to the browser session, single use, valid for 10 minutes
- **Discovery issuer check**: the issuer published by the provider must be the configured one (mix-up protection); all provider endpoints must use HTTPS
- **Userinfo binding**: userinfo claims are only used when their `sub` is the one of the verified ID token
- **Verified email only** for email matching and auto-registration (`email_verified` claim), configurable
- An account that is already linked to an identity of the provider is never linked to a second identity by email matching
- Optional **required authentication level** (`acr`), requested as an essential claim and checked in the ID token
- Linking and unlinking are POST requests protected by CSRF tokens and Redmine's sudo mode (when enabled)
- The session is renewed on login, the client secret is never sent back to the browser by the settings page, and provider error descriptions are not displayed

## Requirements

- Redmine 6.0 or later (tested with Redmine 7.0.4 on Ruby 4.0 / Rails 8.1)
- The [jwt](https://rubygems.org/gems/jwt) gem (installed by `bundle install`, see below)
- An OIDC provider that supports Discovery (`/.well-known/openid-configuration`) and signs ID tokens with RS*/PS*/ES* keys

## Installation

1. Put the plugin into your Redmine plugins directory (the directory must be named `redmine_oidc`):

   ```bash
   cd /path/to/redmine/plugins
   git clone https://github.com/nesuke-se/redmine_oidc.git
   ```

2. Install the gem dependency and run the plugin migration:

   ```bash
   cd /path/to/redmine
   bundle install
   bundle exec rake redmine:plugins:migrate NAME=redmine_oidc RAILS_ENV=production
   ```

3. Restart Redmine.

## Configuration

Go to **Administration > Plugins > Redmine OIDC > Configure**.

### Provider

| Setting | Description |
|---------|-------------|
| **Issuer URL** | Your provider's issuer URL (e.g. `https://accounts.google.com`). Endpoints are found with OIDC Discovery. It must match the `issuer` published by the provider (a trailing slash is ignored). |
| **Client ID** / **Client Secret** | The OAuth client registered at the provider. The secret field is always shown empty: leave it blank to keep the stored secret. |
| **Scopes** | Space-separated scopes (default: `openid email profile`). `openid` is always added. |
| **Extra authorization parameters** | Provider-specific parameters, one `key=value` per line (e.g. `prompt=select_account`, `domain_hint=example.com`). `state`, `nonce`, PKCE and the other security parameters cannot be overridden. |

The client authenticates at the token endpoint with `client_secret_post` when the provider supports it, otherwise with `client_secret_basic`.

### Login page

| Setting | Description |
|---------|-------------|
| **Login Button Label** | Text shown on the SSO button. |
| **Auto-login with OIDC** | Redirects users from `/login` into the OIDC flow. |
| **Prefer OIDC login** | Shows the OIDC button first and moves local username/password login into a fallback panel. |

### Accounts

| Setting | Default | Description |
|---------|---------|-------------|
| **Email Matching** | on | Match existing users by email address when no OIDC link exists. |
| **Require verified email** | on | Use the email address for matching and auto-registration only when the provider sets `email_verified` to true. Microsoft Entra ID does not send this claim: unchecking this option is then required, and is only safe when the provider controls the email addresses (single tenant). |
| **Auto-registration** | off | Create an account on first OIDC login. |
| **Activate auto-registered accounts** | on | When off, new accounts are created as "registered" and administrators receive Redmine's usual activation request email. |
| **First name claim** / **Last name claim** | `given_name` / `family_name` | Claims used for new accounts (falls back to `name`). |

### Security

| Setting | Default | Description |
|---------|---------|-------------|
| **Two-factor authentication** | Require Redmine 2FA | Users who enabled Redmine's two-factor authentication must enter their code after signing in with OIDC. "Trust the provider" skips it, and also skips forced 2FA enrolment for OIDC sessions: use it only if the provider enforces MFA, ideally together with a required authentication level. |
| **Required authentication level (acr)** | (empty) | Space-separated `acr` values. Sent as `acr_values` and as an essential `claims` request; sign-in is refused unless the ID token contains one of them. |
| **Sign out from the provider** | off | On logout, redirect to the provider's `end_session_endpoint` with `id_token_hint` (when the token is small enough to be kept in the session), `client_id` and `post_logout_redirect_uri`. |
| **Post-logout redirect URI** | Redmine home | Must be registered at the provider. |

### Keeping secrets out of the database

The issuer URL, client ID and client secret can be supplied outside the database. Priority: environment variable > `config/redmine_oidc.yml` > settings page. Values set this way are shown as read-only on the settings page.

```bash
REDMINE_OIDC_ISSUER_URL=https://keycloak.example.com/realms/main
REDMINE_OIDC_CLIENT_ID=redmine
REDMINE_OIDC_CLIENT_SECRET=...
```

```yaml
# config/redmine_oidc.yml (flat, or with one section per Rails environment)
production:
  issuer_url: https://keycloak.example.com/realms/main
  client_identifier: redmine
  client_secret: "..."
```

### Callback URL

The settings page displays the Callback URL. Register it as a redirect URI at the provider:

```
https://your-redmine.example.com/oidc/callback
```

The URL is built from **Administration > Settings > General > Host name and path** and **Protocol**, so it is correct behind a reverse proxy as long as these settings are.

### Emergency login URL

If you enable automatic OIDC sign-in, keep the emergency login URL available so administrators can still reach the local Redmine login form when the provider is unavailable:

```
https://your-redmine.example.com/login?local_login=1
```

### Provider-specific examples

<details>
<summary>Google</summary>

1. Go to [Google Cloud Console](https://console.cloud.google.com/) > APIs & Services > Credentials
2. Create an OAuth 2.0 Client ID (Web application)
3. Add your callback URL as an Authorized redirect URI
4. In plugin settings, set Issuer URL to `https://accounts.google.com`

Google sends `email_verified`, so **Require verified email** can stay on. Google has no `end_session_endpoint`.

</details>

<details>
<summary>Microsoft Entra ID (Azure AD)</summary>

1. Go to Azure Portal > App registrations > New registration (single tenant)
2. Add your callback URL as a Redirect URI (Web platform)
3. In plugin settings, set Issuer URL to `https://login.microsoftonline.com/{tenant-id}/v2.0`

The multi-tenant `common` / `organizations` endpoints are not supported (their discovery document does not publish a fixed issuer). Entra ID does not send `email_verified`: either link accounts by `sub` only (self-service linking), or uncheck **Require verified email** if your tenant controls the email addresses.

</details>

<details>
<summary>Keycloak</summary>

1. Create a client in your Keycloak realm with Client authentication: on (confidential)
2. Add your callback URL as a Valid Redirect URI (and the post-logout redirect URI if you use single logout)
3. In plugin settings, set Issuer URL to `https://keycloak.example.com/realms/{realm}`

</details>

## How It Works

### Login flow

1. User clicks the SSO button on the login page (or is redirected by auto-login)
2. Redmine stores a random `state`, `nonce` and PKCE verifier in the session and redirects to the provider's authorization endpoint
3. User authenticates with the provider
4. Provider redirects back to `/oidc/callback` with an authorization code and the `state`
5. The plugin checks the `state`, exchanges the code (with the PKCE verifier) for tokens, validates the ID token, optionally reads userinfo, finds the Redmine user and logs them in (going through Redmine's two-factor authentication when required)

### User matching (in order)

1. **OIDC link lookup** -- match by issuer + subject ID (`sub` claim)
2. **Email matching** -- if enabled, match by verified email address and create a link (skipped when the account is already linked to another identity of the same provider)
3. **Auto-registration** -- if enabled, create a new Redmine user from the OIDC profile

Locked and not-yet-activated accounts cannot sign in.

### Self-service account linking

Users can link their OIDC identity from **My Account > OpenID Connect > Link OIDC Account**. Linking is based solely on the subject identifier (`sub`), so the OIDC email does not need to match the Redmine email. If the identity is already linked to a different Redmine user, linking fails. Users can unlink their identity at any time; administrators can remove links from **Administration > Users > Edit**.

### Provider change -- orphaned links

Links store the configured issuer URL. When the Issuer URL changes, existing links become orphaned: users see the "Link OIDC Account" button again and can remove the old links, and administrators can see and remove all links from the user edit page.

## Upgrading from 1.x

- Run `bundle install` (new dependency: `jwt`) and restart Redmine. There is no new migration.
- The provider must now return a valid, signed ID token; tokens are no longer accepted from userinfo alone.
- **Require verified email** is on by default. With Microsoft Entra ID, email matching and auto-registration stop working for users who are not linked yet until you uncheck it (see above). Existing links are not affected.
- Users with Redmine two-factor authentication enabled are now asked for their code after OIDC sign-in, unless **Two-factor authentication** is set to "Trust the provider".
- The "Link OIDC Account" button now sends a POST request to `/oidc/link`; `/oidc/authorize` only starts logins.
- Redmine 5.x is no longer supported.

## Running the tests

```bash
cd /path/to/redmine
bundle exec rake redmine:plugins:test NAME=redmine_oidc RAILS_ENV=test
```

## Uninstallation

1. Run the plugin migration rollback:

   ```bash
   cd /path/to/redmine
   bundle exec rake redmine:plugins:migrate NAME=redmine_oidc VERSION=0 RAILS_ENV=production
   ```

2. Remove the plugin directory and run `bundle install`:

   ```bash
   rm -rf plugins/redmine_oidc
   bundle install
   ```

3. Restart Redmine.

## License

MIT License. See [LICENSE](LICENSE) for details.
