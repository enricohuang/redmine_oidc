# Changelog

## 2.0.0

### Security

- Validate the ID token: signature against the provider JWKS (RS*/PS*/ES* only), `iss`, `aud`, `azp`, `exp`, `iat` and `nonce`. Previously the ID token was ignored and the user was identified from userinfo only.
- Add PKCE (S256) and a `nonce` to the authorization request; the `state`, `nonce` and PKCE verifier are single use and expire after 10 minutes. The state is compared in constant time.
- Check that the issuer published in the discovery document is the configured issuer, and require HTTPS for all provider endpoints.
- Use userinfo claims only when their `sub` matches the ID token.
- Only trust verified email addresses (`email_verified`) for email matching and auto-registration (new setting, on by default).
- Do not link an account by email when it is already linked to another identity of the same provider.
- Create the link only after checking that the account is active.
- Require Redmine's two-factor authentication after OIDC sign-in for users who enabled it (new setting to delegate it to the provider instead).
- Optional required authentication level (`acr`), requested as an essential claim and verified.
- Account linking is a POST request (`/oidc/link`) protected by CSRF tokens; linking and unlinking honour Redmine's sudo mode.
- The settings page no longer sends the client secret to the browser; a blank secret keeps the stored one.
- Do not display provider-supplied error descriptions; check HTTP status codes and JSON responses from the provider.

### Added

- RP-Initiated Logout (sign out from the provider).
- Issuer URL, client ID and client secret can be set with environment variables or `config/redmine_oidc.yml`.
- Auto-registered accounts can wait for administrator approval.
- Configurable claims for first name and last name.
- Extra authorization request parameters.
- Japanese translation.
- Discovery document and JWKS are cached (1 hour) with automatic JWKS reload on key rotation.

### Changed

- Redmine 7 support (tested with 7.0.4, Ruby 4.0, Rails 8.1): files under `lib/` are autoloaded by Zeitwerk instead of being required, and the patches are applied directly from `init.rb`.
- Requires Redmine 6.0 or later and the `jwt` gem.
- Token endpoint authentication uses `client_secret_basic` when the provider does not support `client_secret_post`.
