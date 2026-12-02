# Login with an external identity provider (OIDC / OAuth2)

Community Edition feature of this fork. It adds "Login with SSO (<provider>)" to the login page using the
OpenID Connect authorization-code flow with PKCE (S256). Providers that only speak OAuth2 (GitHub) are supported
through the userinfo endpoint. It is independent from the enterprise SAML login and from anything under `ee/`.

Nothing changes while `OIDC_CLIENT_ID` and `OIDC_ISSUER` (or explicit endpoints) are unset.

## Callback URL

Register this redirect URI at the provider:

```
https://<your-openreplay-host>/api/sso/oidc/callback
```

It is `<SITE_URL>` + the API prefix (`root_path`, default `/api`) + `/sso/oidc/callback`. Override with
`OIDC_REDIRECT_URI` if your ingress exposes the API elsewhere; it must match the registration exactly.
Endpoints: `GET /api/sso/oidc/login` (starts the flow, optional `return_to=/relative/path`) and
`GET /api/sso/oidc/callback`.

## Environment variables (chalice / API)

| Variable | Default | Meaning |
|---|---|---|
| `OIDC_ISSUER` | - | Issuer URL. Discovery is read from `<issuer>/.well-known/openid-configuration` (cached 1 h). |
| `OIDC_CLIENT_ID` | - | Client id. Required. |
| `OIDC_CLIENT_SECRET` | - | Client secret. Optional only with `OIDC_TOKEN_AUTH_METHOD=none`. Put it in a Secret. |
| `OIDC_TOKEN_AUTH_METHOD` | `client_secret_basic` | `client_secret_basic`, `client_secret_post` or `none` (public client, PKCE only). |
| `OIDC_SCOPES` | `openid email profile` | Space separated. GitHub preset: `read:user user:email`. |
| `OIDC_REDIRECT_URI` | `<SITE_URL>/api/sso/oidc/callback` | Redirect URI sent to the provider. |
| `OIDC_AUTHORIZATION_URL`, `OIDC_TOKEN_URL`, `OIDC_USERINFO_URL`, `OIDC_JWKS_URI` | from discovery | Explicit endpoints for providers without discovery; they win over discovery. |
| `OIDC_PROVIDER` | `generic` | `generic` or `github` (preset endpoints, OAuth2 mode, no id_token). |
| `OIDC_MODE` | `auto` | `auto`: use the id_token if returned, else userinfo. `oidc`: id_token required. `oauth2`: userinfo only. |
| `OIDC_PROVIDER_NAME` | `SSO` (`GitHub`) | Name shown on the login button. |
| `OIDC_ENFORCE` | `false` | Hide the password form. Ignored unless OIDC is fully configured. Only the UI is hidden, `POST /login` still works (owner recovery). |
| `OIDC_EMAIL_CLAIM` | `email` | Claim holding the email. |
| `OIDC_ALLOW_UNVERIFIED_EMAIL` | `false` | Accept users whose `email_verified` is not `true` (Hydra does not set it by default). See the security note. |
| `OIDC_ALLOWED_DOMAINS` | - | Comma separated email domains allowed to log in. Empty: any. |
| `OIDC_AUTO_CREATE_USERS` | `true` | Create unknown users (plain members, no password). If `false`, users must already exist. |
| `OIDC_ADMIN_GROUP`, `OIDC_GROUPS_CLAIM` | -, `groups` | If set and the claim is present, members in the group become admins and admins outside it become members. The owner is never changed. |
| `OIDC_ALLOW_INSECURE_HTTP` | `false` | Allow `http://` endpoints (they are refused otherwise, except localhost). |

Helm (chalice): set the non-secret variables under `chalice.env` (see `scripts/helmcharts/vars.yaml`) and map the
secret through the chart's existing mechanism, no template change needed:

```yaml
chalice:
  existingSecret: or-secrets          # or global.orAppSecrets.existingSecret
  secretEnv:
    OIDC_CLIENT_SECRET: oidc-client-secret   # key inside that Secret
  env:
    OIDC_ISSUER: https://hydra.example.com
    OIDC_CLIENT_ID: openreplay
    OIDC_PROVIDER_NAME: Ory
```

## How it behaves

- Users are matched by email (lower-cased). Unknown users are created as non-admin members with no password and no
  invitation token. Deleted users are refused. Existing users keep their role unless `OIDC_ADMIN_GROUP` is used.
- The session is the same as a password login: a redirect to `/login?jwt=...&spotJwt=...` (the same hand-off as the SAML flow; the login page stores the
  tokens), optionally with `returnTo=<path>`, plus the `refreshToken` and `spotRefreshToken` HttpOnly cookies.
- Flow state (state, nonce, PKCE verifier, return path) is kept in a signed, HttpOnly, Secure, SameSite=Lax cookie
  valid for 10 minutes, scoped to `/api/sso/oidc`. The signing key is derived from `JWT_SECRET`.
- id_token checks: signature through the JWKS (key selected by `kid`, one rate-limited refetch on rotation), `iss`,
  `aud`/`azp`, `exp`, `nonce`; only asymmetric algorithms (RS/PS/ES/EdDSA) are accepted, never `none` or HS*.
- Security note: matching by email makes the provider the authority for who owns an address. Keep
  `OIDC_ALLOW_UNVERIFIED_EMAIL=false` for providers where users can self-register, or restrict with
  `OIDC_ALLOWED_DOMAINS`. With Hydra the identity comes from your own login/consent app, so it is fine to enable the
  flag if that app only releases emails it has verified.

## Ory Hydra

```sh
hydra create oauth2-client \
  --endpoint https://hydra-admin.example.com \
  --name OpenReplay \
  --grant-type authorization_code,refresh_token \
  --response-type code \
  --scope openid,email,profile \
  --redirect-uri https://replay.example.com/api/sso/oidc/callback \
  --token-endpoint-auth-method client_secret_basic
```

Take `client_id` / `client_secret` from the output. Environment:

```
OIDC_ISSUER=https://hydra.example.com        # the public URL Hydra puts in "iss"
OIDC_CLIENT_ID=<client_id>
OIDC_CLIENT_SECRET=<client_secret>
OIDC_PROVIDER_NAME=Ory
OIDC_ALLOW_UNVERIFIED_EMAIL=true             # if your consent app does not set email_verified
```

The consent app must put `email` (and `name`) into the id_token for the granted scopes. For a public client use
`--token-endpoint-auth-method none` and `OIDC_TOKEN_AUTH_METHOD=none`.

## Google

Create an OAuth client of type "Web application" in the Google Cloud console with the redirect URI above.

```
OIDC_ISSUER=https://accounts.google.com
OIDC_CLIENT_ID=<id>.apps.googleusercontent.com
OIDC_CLIENT_SECRET=<secret>
OIDC_TOKEN_AUTH_METHOD=client_secret_post
OIDC_PROVIDER_NAME=Google
OIDC_ALLOWED_DOMAINS=example.com
```

## GitHub

Create an OAuth App (Settings, Developer settings) with "Authorization callback URL" set to the redirect URI above.

```
OIDC_PROVIDER=github
OIDC_CLIENT_ID=<client id>
OIDC_CLIENT_SECRET=<client secret>
OIDC_TOKEN_AUTH_METHOD=client_secret_post
```

GitHub returns no id_token: the profile is read from `https://api.github.com/user` and the email from
`https://api.github.com/user/emails` (primary and verified only).

## License

This feature lives outside `ee/` and, like the rest of the community code, is AGPLv3. It was written without using or
copying any file under `ee/` (proprietary, see `ee/LICENSE.md`).
