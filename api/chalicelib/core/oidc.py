"""Single sign-on through an external OpenID Connect / OAuth2 identity provider.

Authorization-code flow with PKCE. Two modes:

* OIDC   - the provider returns an id_token, which is verified (signature through the
           provider JWKS, iss, aud/azp, exp, nonce, algorithm allow-list).
* OAuth2 - no id_token (GitHub-style providers); the identity is read from the userinfo
           endpoint (plus ``/user/emails`` for GitHub).

Everything is configured through environment variables (OIDC_*); when OIDC_CLIENT_ID and
an issuer / endpoints are not set the feature is off and nothing changes.
The flow state (state, nonce, PKCE verifier, return path) lives in a short-lived signed
cookie, there is no server-side store.

Licensed under the same terms as the rest of the non-ee code (AGPLv3).
"""
import base64
import hashlib
import hmac
import json
import logging
import secrets
import threading
import time
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import quote_plus, urlencode, urlsplit

import jwt
import requests
from cachetools import TTLCache
from decouple import config

from chalicelib.core import authorizers, spot, users
from chalicelib.utils import pg_client
from chalicelib.utils.TimeUTC import TimeUTC

logger = logging.getLogger(__name__)

STATE_COOKIE = "oidc_state"
STATE_TTL_S = 600
HTTP_TIMEOUT = (5, 10)  # connect, read
CLOCK_LEEWAY_S = 60
# asymmetric algorithms only: "none" and HS* (key confusion) are never accepted
ALLOWED_ALGS = ("RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA")

GITHUB_PRESET = {
    "authorization_endpoint": "https://github.com/login/oauth/authorize",
    "token_endpoint": "https://github.com/login/oauth/access_token",
    "userinfo_endpoint": "https://api.github.com/user",
    "scopes": "read:user user:email",
}
GITHUB_EMAILS_URL = "https://api.github.com/user/emails"

_DISCOVERY_TTL_S = 3600
_JWKS_TTL_S = 3600
_JWKS_MIN_REFETCH_S = 30
_discovery_cache: TTLCache = TTLCache(maxsize=8, ttl=_DISCOVERY_TTL_S)
_jwks_cache: TTLCache = TTLCache(maxsize=8, ttl=_JWKS_TTL_S)
_jwks_fetched_at: dict = {}
_lock = threading.Lock()


class OIDCError(Exception):
    """Failure of the login flow. ``code`` is safe to show to the user, ``detail`` only goes to the logs."""

    def __init__(self, code: str, detail: str = ""):
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


# ----------------------------------------------------------------------------- settings

def _bool(name: str, default: bool) -> bool:
    v = config(name, default="").strip().lower()
    return default if v == "" else v in ("1", "true", "yes", "on")


def _list(name: str) -> list:
    return [v.strip() for v in config(name, default="").replace(";", ",").split(",") if v.strip()]


@dataclass
class Settings:
    issuer: str = ""
    client_id: str = ""
    client_secret: str = ""
    token_auth_method: str = "client_secret_basic"
    scopes: str = "openid email profile"
    redirect_uri: str = ""
    authorization_url: str = ""
    token_url: str = ""
    userinfo_url: str = ""
    jwks_uri: str = ""
    provider: str = "generic"
    provider_name: str = ""
    mode: str = "auto"  # auto | oidc | oauth2
    enforce: bool = False
    allowed_domains: list = field(default_factory=list)
    auto_create_users: bool = True
    allow_unverified_email: bool = False
    admin_group: str = ""
    groups_claim: str = "groups"
    email_claim: str = "email"
    allow_insecure_http: bool = False

    @property
    def is_github(self) -> bool:
        return self.provider == "github"

    @property
    def oauth2_only(self) -> bool:
        return self.mode == "oauth2" or self.is_github


def api_prefix() -> str:
    return config("root_path", default="/api").rstrip("/")


def get_settings() -> Settings:
    s = Settings(
        issuer=config("OIDC_ISSUER", default="").strip().rstrip("/"),
        client_id=config("OIDC_CLIENT_ID", default="").strip(),
        client_secret=config("OIDC_CLIENT_SECRET", default=""),
        token_auth_method=(config("OIDC_TOKEN_AUTH_METHOD", default="").strip().lower() or "client_secret_basic"),
        scopes=config("OIDC_SCOPES", default="").strip(),
        redirect_uri=config("OIDC_REDIRECT_URI", default="").strip(),
        authorization_url=config("OIDC_AUTHORIZATION_URL", default="").strip(),
        token_url=config("OIDC_TOKEN_URL", default="").strip(),
        userinfo_url=config("OIDC_USERINFO_URL", default="").strip(),
        jwks_uri=config("OIDC_JWKS_URI", default="").strip(),
        provider=config("OIDC_PROVIDER", default="generic").strip().lower() or "generic",
        provider_name=config("OIDC_PROVIDER_NAME", default="").strip(),
        mode=config("OIDC_MODE", default="auto").strip().lower() or "auto",
        enforce=_bool("OIDC_ENFORCE", False),
        allowed_domains=[d.lstrip("@").lower() for d in _list("OIDC_ALLOWED_DOMAINS")],
        auto_create_users=_bool("OIDC_AUTO_CREATE_USERS", True),
        allow_unverified_email=_bool("OIDC_ALLOW_UNVERIFIED_EMAIL", False),
        admin_group=config("OIDC_ADMIN_GROUP", default="").strip(),
        groups_claim=config("OIDC_GROUPS_CLAIM", default="groups").strip() or "groups",
        email_claim=config("OIDC_EMAIL_CLAIM", default="email").strip() or "email",
        allow_insecure_http=_bool("OIDC_ALLOW_INSECURE_HTTP", False),
    )
    if s.is_github:
        s.authorization_url = s.authorization_url or GITHUB_PRESET["authorization_endpoint"]
        s.token_url = s.token_url or GITHUB_PRESET["token_endpoint"]
        s.userinfo_url = s.userinfo_url or GITHUB_PRESET["userinfo_endpoint"]
        s.scopes = s.scopes or GITHUB_PRESET["scopes"]
        s.provider_name = s.provider_name or "GitHub"
    s.scopes = s.scopes or "openid email profile"
    s.provider_name = s.provider_name or "SSO"
    if not s.redirect_uri:
        site = config("SITE_URL", default="").strip().rstrip("/")
        s.redirect_uri = f"{site}{api_prefix()}/sso/oidc/callback" if site else ""
    return s


def is_enabled(s: Optional[Settings] = None) -> bool:
    """Fully configured? When False the feature is invisible and every endpoint answers 404."""
    s = s or get_settings()
    if not s.client_id or not s.redirect_uri:
        return False
    if s.mode not in ("auto", "oidc", "oauth2") or s.provider not in ("generic", "github"):
        return False
    if s.token_auth_method not in ("client_secret_basic", "client_secret_post", "none"):
        return False
    if s.token_auth_method != "none" and not s.client_secret:
        return False
    if s.issuer:
        return True
    return bool(s.authorization_url and s.token_url)


def is_enforced(s: Optional[Settings] = None) -> bool:
    """OIDC_ENFORCE is ignored unless OIDC is usable, so a misconfiguration can never lock everybody out."""
    s = s or get_settings()
    return bool(s.enforce and is_enabled(s))


def login_url() -> str:
    return f"{api_prefix()}/sso/oidc/login"


def auth_details() -> dict:
    """Extra fields for the unauthenticated /signup payload (empty when OIDC is off)."""
    s = get_settings()
    if not is_enabled(s):
        return {}
    return {"sso": "oidc", "ssoProvider": s.provider_name, "ssoUrl": login_url(),
            "enforceSSO": True if is_enforced(s) else None}


# ----------------------------------------------------------------------------- http helpers

def _check_url(url: str, s: Settings) -> str:
    parts = urlsplit(url)
    if parts.scheme == "https" and parts.hostname:
        return url
    if parts.scheme == "http" and parts.hostname and (
            s.allow_insecure_http or parts.hostname in ("localhost", "127.0.0.1", "::1")):
        return url
    raise OIDCError("provider_misconfigured", f"refusing non-https url {url!r}")


def _http_get_json(url: str, headers: Optional[dict] = None):
    r = requests.get(url, headers={"Accept": "application/json", **(headers or {})}, timeout=HTTP_TIMEOUT)
    if r.status_code != 200:
        raise OIDCError("provider_error", f"GET {url} -> {r.status_code}")
    try:
        return r.json()
    except ValueError:
        raise OIDCError("provider_error", f"GET {url} returned non-JSON")


def _http_post_form(url: str, data: dict, headers: Optional[dict] = None) -> dict:
    r = requests.post(url, data=data, headers={"Accept": "application/json", **(headers or {})},
                      timeout=HTTP_TIMEOUT)
    try:
        body = r.json()
    except ValueError:
        body = None
    if r.status_code != 200 or not isinstance(body, dict):
        raise OIDCError("token_exchange_failed", f"POST {url} -> {r.status_code}")
    return body


# ----------------------------------------------------------------------------- discovery / endpoints

def get_discovery(s: Settings) -> dict:
    if not s.issuer:
        return {}
    with _lock:
        cached = _discovery_cache.get(s.issuer)
    if cached is not None:
        return cached
    url = _check_url(s.issuer + "/.well-known/openid-configuration", s)
    doc = _http_get_json(url)
    if not isinstance(doc, dict) or str(doc.get("issuer", "")).rstrip("/") != s.issuer:
        raise OIDCError("provider_misconfigured", "discovery issuer mismatch")
    with _lock:
        _discovery_cache[s.issuer] = doc
    return doc


def expected_issuer(s: Settings) -> str:
    if s.issuer:
        return str(get_discovery(s).get("issuer") or s.issuer)
    return s.issuer


def resolve_endpoints(s: Settings) -> dict:
    """Explicit OIDC_*_URL overrides win, then discovery."""
    d = get_discovery(s) if s.issuer else {}
    ep = {
        "authorization": s.authorization_url or d.get("authorization_endpoint", ""),
        "token": s.token_url or d.get("token_endpoint", ""),
        "userinfo": s.userinfo_url or d.get("userinfo_endpoint", ""),
        "jwks": s.jwks_uri or d.get("jwks_uri", ""),
    }
    for k in ("authorization", "token"):
        if not ep[k]:
            raise OIDCError("provider_misconfigured", f"no {k} endpoint")
        _check_url(ep[k], s)
    return ep


# ----------------------------------------------------------------------------- state cookie / PKCE

def _state_key() -> bytes:
    # domain-separated from the session JWT secret so a state cookie can never be a session token
    return hmac.new(config("JWT_SECRET").encode(), b"openreplay-oidc-state-v1", hashlib.sha256).digest()


def pkce_challenge(verifier: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode()


def sanitize_return_to(value: Optional[str]) -> str:
    """Only same-site relative paths ("/x?y#z") are accepted; anything else becomes ''."""
    if not value or len(value) > 512 or not value.startswith("/") or value.startswith("//"):
        return ""
    if "\\" in value or any(ord(c) < 32 or ord(c) == 127 for c in value):
        return ""
    parts = urlsplit(value)
    if parts.scheme or parts.netloc:
        return ""
    return value


def new_flow(return_to: Optional[str] = None) -> dict:
    return {"state": secrets.token_urlsafe(32), "nonce": secrets.token_urlsafe(32),
            "cv": secrets.token_urlsafe(64), "rt": sanitize_return_to(return_to)}


def sign_state(flow: dict, now: Optional[float] = None) -> str:
    now = time.time() if now is None else now
    return jwt.encode({**flow, "typ": "oidc-state", "iat": int(now), "exp": int(now) + STATE_TTL_S},
                      _state_key(), algorithm="HS256")


def read_state(cookie: Optional[str]) -> dict:
    if not cookie:
        raise OIDCError("state_missing", "no state cookie")
    try:
        payload = jwt.decode(cookie, _state_key(), algorithms=["HS256"], options={"require": ["exp"]})
    except jwt.PyJWTError as e:
        raise OIDCError("state_invalid", f"state cookie: {e}")
    if payload.get("typ") != "oidc-state":
        raise OIDCError("state_invalid", "wrong cookie type")
    return payload


def build_authorization_url(s: Settings, flow: dict) -> str:
    ep = resolve_endpoints(s)
    params = {"response_type": "code", "client_id": s.client_id, "redirect_uri": s.redirect_uri,
              "scope": s.scopes, "state": flow["state"], "code_challenge": pkce_challenge(flow["cv"]),
              "code_challenge_method": "S256"}
    if not s.oauth2_only:
        params["nonce"] = flow["nonce"]
    sep = "&" if "?" in ep["authorization"] else "?"
    return ep["authorization"] + sep + urlencode(params)


# ----------------------------------------------------------------------------- code exchange

def exchange_code(s: Settings, code: str, code_verifier: str) -> dict:
    ep = resolve_endpoints(s)
    data = {"grant_type": "authorization_code", "code": code, "redirect_uri": s.redirect_uri,
            "code_verifier": code_verifier}
    headers = {}
    if s.token_auth_method == "client_secret_basic":
        # RFC 6749 2.3.1: credentials are form-urlencoded before base64
        cred = f"{quote_plus(s.client_id)}:{quote_plus(s.client_secret)}"
        headers["Authorization"] = "Basic " + base64.b64encode(cred.encode()).decode()
    else:
        data["client_id"] = s.client_id
        if s.token_auth_method == "client_secret_post":
            data["client_secret"] = s.client_secret
    body = _http_post_form(ep["token"], data, headers)
    if body.get("error"):  # GitHub answers 200 with an error body
        raise OIDCError("token_exchange_failed", f"provider error {body.get('error')}")
    if not body.get("access_token") and not body.get("id_token"):
        raise OIDCError("token_exchange_failed", "no token in response")
    return body


# ----------------------------------------------------------------------------- id_token validation

def _fetch_jwks(s: Settings, uri: str, force: bool = False) -> list:
    with _lock:
        keys = _jwks_cache.get(uri)
        last = _jwks_fetched_at.get(uri, 0)
        if keys is not None and not (force and time.time() - last >= _JWKS_MIN_REFETCH_S):
            return keys
    doc = _http_get_json(_check_url(uri, s))
    keys = doc.get("keys") if isinstance(doc, dict) else None
    if not isinstance(keys, list):
        raise OIDCError("provider_error", "invalid JWKS document")
    with _lock:
        _jwks_cache[uri] = keys
        _jwks_fetched_at[uri] = time.time()
    return keys


def _select_key(keys: list, kid: Optional[str], alg: str):
    candidates = [k for k in keys if isinstance(k, dict) and k.get("use", "sig") == "sig"
                  and k.get("alg", alg) == alg]
    if kid is not None:
        candidates = [k for k in candidates if k.get("kid") == kid]
    elif len(candidates) != 1:
        return None
    if len(candidates) != 1:
        return None
    try:
        return jwt.PyJWK(candidates[0]).key
    except jwt.PyJWTError:
        return None


def verify_id_token(s: Settings, id_token: str, nonce: str) -> dict:
    try:
        header = jwt.get_unverified_header(id_token)
    except jwt.PyJWTError as e:
        raise OIDCError("id_token_invalid", f"malformed: {e}")
    alg = header.get("alg")
    if alg not in ALLOWED_ALGS:  # also rejects "none" and every HS* algorithm
        raise OIDCError("id_token_invalid", f"algorithm {alg!r} not allowed")
    ep = resolve_endpoints(s)
    if not ep["jwks"]:
        raise OIDCError("provider_misconfigured", "no jwks_uri")
    kid = header.get("kid")
    key = _select_key(_fetch_jwks(s, ep["jwks"]), kid, alg)
    if key is None:  # key rotation: one rate-limited refetch
        key = _select_key(_fetch_jwks(s, ep["jwks"], force=True), kid, alg)
    if key is None:
        raise OIDCError("id_token_invalid", f"no matching signing key (kid={kid!r})")
    iss = expected_issuer(s)
    try:
        claims = jwt.decode(id_token, key, algorithms=[alg], issuer=iss, leeway=CLOCK_LEEWAY_S,
                            options={"verify_aud": False, "require": ["exp", "iss", "sub"]})
    except jwt.PyJWTError as e:
        raise OIDCError("id_token_invalid", f"{type(e).__name__}: {e}")
    aud = claims.get("aud")
    auds = [aud] if isinstance(aud, str) else aud if isinstance(aud, list) else []
    if s.client_id not in auds:
        raise OIDCError("id_token_invalid", "audience mismatch")
    azp = claims.get("azp")
    if (len(auds) > 1 and azp is None) or (azp is not None and azp != s.client_id):
        raise OIDCError("id_token_invalid", "azp mismatch")
    got = claims.get("nonce")
    if not isinstance(got, str) or not hmac.compare_digest(got.encode(), nonce.encode()):
        raise OIDCError("id_token_invalid", "nonce mismatch")
    return claims


# ----------------------------------------------------------------------------- identity

@dataclass
class Identity:
    email: str
    name: str
    subject: str = ""
    groups: Optional[list] = None  # None = the claim is absent


def _truthy(v) -> bool:
    return v is True or (isinstance(v, str) and v.lower() == "true")


def _groups(claims: dict, claim: str) -> Optional[list]:
    v = claims.get(claim)
    if v is None:
        return None
    if isinstance(v, str):
        return [g for g in v.replace(",", " ").split() if g]
    if isinstance(v, list):
        return [str(g) for g in v]
    return None


def identity_from_claims(s: Settings, claims: dict) -> Identity:
    email = claims.get(s.email_claim)
    if not isinstance(email, str) or "@" not in email:
        raise OIDCError("email_missing", f"claim {s.email_claim!r} missing")
    if not s.allow_unverified_email and not _truthy(claims.get("email_verified")):
        raise OIDCError("email_not_verified", "email_verified is not true")
    email = email.strip().lower()
    name = claims.get("name") or claims.get("preferred_username") or claims.get("login") or email.split("@")[0]
    return Identity(email=email, name=str(name).strip() or email.split("@")[0],
                    subject=str(claims.get("sub", "")), groups=_groups(claims, s.groups_claim))


def fetch_userinfo(s: Settings, access_token: str) -> dict:
    ep = resolve_endpoints(s)
    if not ep["userinfo"]:
        raise OIDCError("provider_misconfigured", "no userinfo endpoint")
    claims = _http_get_json(_check_url(ep["userinfo"], s), {"Authorization": f"Bearer {access_token}"})
    if not isinstance(claims, dict):
        raise OIDCError("provider_error", "invalid userinfo")
    if s.is_github:
        # the public profile email may be empty/unverified: use the primary verified one
        emails = _http_get_json(GITHUB_EMAILS_URL, {"Authorization": f"Bearer {access_token}",
                                                    "X-GitHub-Api-Version": "2022-11-28"})
        primary = next((e for e in emails if isinstance(e, dict) and e.get("primary")
                        and e.get("verified") and e.get("email")), None) if isinstance(emails, list) else None
        if primary is None:
            raise OIDCError("email_not_verified", "no primary verified GitHub email")
        claims = {**claims, s.email_claim: primary["email"], "email_verified": True,
                  "sub": str(claims.get("id", claims.get("sub", ""))),
                  "name": claims.get("name") or claims.get("login")}
    return claims


def _userinfo_available(s: Settings) -> bool:
    try:
        return bool(resolve_endpoints(s)["userinfo"])
    except OIDCError:
        return False


def identity_from_callback(s: Settings, token_response: dict, nonce: str) -> Identity:
    id_token = token_response.get("id_token")
    if id_token and not s.oauth2_only:
        claims = verify_id_token(s, id_token, nonce)
        if s.email_claim not in claims and token_response.get("access_token") and _userinfo_available(s):
            # some providers keep the email out of the id_token; userinfo is bound to the same subject
            info = fetch_userinfo(s, token_response["access_token"])
            if str(info.get("sub", claims["sub"])) != str(claims["sub"]):
                raise OIDCError("id_token_invalid", "userinfo subject mismatch")
            claims = {**info, **claims}
        return identity_from_claims(s, claims)
    if s.mode == "oidc":
        raise OIDCError("id_token_missing", "provider returned no id_token")
    if not token_response.get("access_token"):
        raise OIDCError("token_exchange_failed", "no access_token")
    return identity_from_claims(s, fetch_userinfo(s, token_response["access_token"]))


# ----------------------------------------------------------------------------- users

def domain_allowed(s: Settings, email: str) -> bool:
    if not s.allowed_domains:
        return True
    return email.rsplit("@", 1)[-1].lower() in s.allowed_domains


def _create_user(email: str, name: str, admin: bool):
    """Member without any usable credential: password NULL (crypt() never matches) and no invitation token."""
    with pg_client.PostgresClient() as cur:
        cur.execute(cur.mogrify(
            """WITH u AS (INSERT INTO public.users (email, role, name, data)
                          VALUES (%(email)s, %(role)s, %(name)s, %(data)s)
                          ON CONFLICT (email) DO NOTHING
                          RETURNING user_id)
               INSERT INTO public.basic_authentication (user_id) SELECT user_id FROM u;""",
            {"email": email, "role": "admin" if admin else "member", "name": name,
             "data": json.dumps({"lastAnnouncementView": TimeUTC.now()})}))


def _set_role(user_id: int, role: str):
    with pg_client.PostgresClient() as cur:
        cur.execute(cur.mogrify(
            "UPDATE public.users SET role=%(role)s WHERE user_id=%(id)s AND role<>'owner' AND deleted_at IS NULL;",
            {"role": role, "id": user_id}))
    users.cache.clear()


def find_or_create_user(s: Settings, ident: Identity) -> dict:
    if not domain_allowed(s, ident.email):
        raise OIDCError("domain_not_allowed", f"domain of {ident.email}")
    in_admin_group = bool(s.admin_group and ident.groups is not None and s.admin_group in ident.groups)
    user = users.get_by_email_only(ident.email)
    if user is None:
        if users.get_deleted_user_by_email(ident.email) is not None:
            raise OIDCError("account_disabled", "deleted user")
        if not s.auto_create_users:
            raise OIDCError("user_not_found", "auto-creation disabled")
        _create_user(ident.email, ident.name, in_admin_group)
        user = users.get_by_email_only(ident.email)
        if user is None:
            raise OIDCError("account_disabled", "user could not be created")
        return user
    # existing user: roles only follow the group claim when that is configured and present; never the owner
    if s.admin_group and ident.groups is not None and not user.get("superAdmin"):
        if in_admin_group and not user.get("admin"):
            _set_role(user["userId"], "admin")
            user = users.get_by_email_only(ident.email)
        elif not in_admin_group and user.get("admin"):
            _set_role(user["userId"], "member")
            user = users.get_by_email_only(ident.email)
    return user


# ----------------------------------------------------------------------------- session

def issue_session(user: dict) -> dict:
    """Same tokens/cookies material as users.authenticate() after a successful password check."""
    user_id, tenant_id = user["userId"], user.get("tenantId", 1)
    j = users.change_jwt_iat_jti(user_id=user_id)
    return {
        "jwt": authorizers.generate_jwt(user_id=user_id, tenant_id=tenant_id, iat=j.jwt_iat, aud=users.AUDIENCE),
        "refreshToken": authorizers.generate_jwt_refresh(user_id=user_id, tenant_id=tenant_id,
                                                         iat=j.jwt_refresh_iat, aud=users.AUDIENCE,
                                                         jwt_jti=j.jwt_refresh_jti, for_spot=False),
        "refreshTokenMaxAge": config("JWT_REFRESH_EXPIRATION", cast=int),
        "spotJwt": authorizers.generate_jwt(user_id=user_id, tenant_id=tenant_id, iat=j.spot_jwt_iat,
                                            aud=spot.AUDIENCE, for_spot=True),
        "spotRefreshToken": authorizers.generate_jwt_refresh(user_id=user_id, tenant_id=tenant_id,
                                                             iat=j.spot_jwt_refresh_iat, aud=spot.AUDIENCE,
                                                             jwt_jti=j.spot_jwt_refresh_jti, for_spot=True),
        "spotRefreshTokenMaxAge": config("JWT_SPOT_REFRESH_EXPIRATION", cast=int),
    }


def landing_url(session: dict, return_to: str = "") -> str:
    base = (config("SITE_URL_LOCAL") if config("LOCAL_DEV", cast=bool, default=False)
            else config("SITE_URL")).rstrip("/")
    q = {"jwt": session["jwt"], "spotJwt": session["spotJwt"]}
    if sanitize_return_to(return_to):
        q["returnTo"] = return_to
    return f"{base}/login?{urlencode(q)}"


def error_url(code: str) -> str:
    return f"{config('SITE_URL').rstrip('/')}/login?{urlencode({'ssoError': code})}"
