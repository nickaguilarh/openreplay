"""Unit tests for chalicelib/core/oidc.py (no network, no database).

Run from api/:  python -m pytest test/test_oidc.py
"""
import base64
import hashlib
import json
import os
import time

for _k, _v in {"EMAIL_HOST": "", "JWT_SECRET": "test-secret", "SITE_URL": "https://replay.example.com",
               "JWT_REFRESH_EXPIRATION": "604800", "JWT_SPOT_REFRESH_EXPIRATION": "604800",
               # importing chalicelib.core.users pulls pg_client, which reads its config at import time
               "pg_host": "localhost", "pg_port": "5432", "pg_dbname": "x", "pg_user": "x", "pg_password": "x"}.items():
    os.environ.setdefault(_k, _v)

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from chalicelib.core import oidc

ISSUER = "https://hydra.example.com"
CLIENT = "openreplay"
NONCE = "nonce-123"


@pytest.fixture(autouse=True)
def env(monkeypatch):
    for k in list(os.environ):
        if k.startswith("OIDC_"):
            monkeypatch.delenv(k)
    monkeypatch.setenv("OIDC_ISSUER", ISSUER)
    monkeypatch.setenv("OIDC_CLIENT_ID", CLIENT)
    monkeypatch.setenv("OIDC_CLIENT_SECRET", "s3cret")
    oidc._discovery_cache.clear()
    oidc._jwks_cache.clear()
    oidc._jwks_fetched_at.clear()


def _keypair(kid="k1"):
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(priv.public_key()))
    jwk.update({"kid": kid, "use": "sig", "alg": "RS256"})
    return priv, jwk


PRIV, JWK = _keypair()


@pytest.fixture
def http(monkeypatch):
    """Fake provider: discovery + JWKS. `calls` records GET urls."""
    state = {"keys": [JWK], "calls": []}
    disco = {"issuer": ISSUER, "authorization_endpoint": ISSUER + "/oauth2/auth",
             "token_endpoint": ISSUER + "/oauth2/token", "userinfo_endpoint": ISSUER + "/userinfo",
             "jwks_uri": ISSUER + "/.well-known/jwks.json"}

    def get(url, headers=None):
        state["calls"].append(url)
        if url.endswith("openid-configuration"):
            return disco
        if url.endswith("jwks.json"):
            return {"keys": state["keys"]}
        return state.get(url)

    monkeypatch.setattr(oidc, "_http_get_json", get)
    return state


def _claims(**over):
    now = int(time.time())
    c = {"iss": ISSUER, "aud": CLIENT, "sub": "u1", "exp": now + 300, "iat": now, "nonce": NONCE,
         "email": "Jane@Example.com", "email_verified": True, "name": "Jane"}
    c.update(over)
    return {k: v for k, v in c.items() if v is not None}


def _token(claims=None, key=PRIV, alg="RS256", kid="k1"):
    return jwt.encode(claims or _claims(), key, algorithm=alg, headers={"kid": kid} if kid else {})


# ----------------------------------------------------------------------------- enablement / config

def test_disabled_by_default(monkeypatch):
    for k in ("OIDC_ISSUER", "OIDC_CLIENT_ID"):
        monkeypatch.delenv(k)
    assert not oidc.is_enabled()
    assert oidc.auth_details() == {}


def test_enabled_and_auth_details(monkeypatch):
    monkeypatch.setenv("OIDC_PROVIDER_NAME", "Ory")
    d = oidc.auth_details()
    assert d["sso"] == "oidc" and d["ssoProvider"] == "Ory"
    assert d["ssoUrl"] == "/api/sso/oidc/login" and d["enforceSSO"] is None
    assert oidc.get_settings().redirect_uri == "https://replay.example.com/api/sso/oidc/callback"


def test_enforce_ignored_when_not_fully_configured(monkeypatch):
    monkeypatch.setenv("OIDC_ENFORCE", "true")
    assert oidc.is_enforced()
    monkeypatch.delenv("OIDC_CLIENT_SECRET")  # confidential client without a secret: unusable
    assert not oidc.is_enabled() and not oidc.is_enforced()
    assert oidc.auth_details() == {}


def test_public_client_needs_no_secret(monkeypatch):
    monkeypatch.delenv("OIDC_CLIENT_SECRET")
    monkeypatch.setenv("OIDC_TOKEN_AUTH_METHOD", "none")
    assert oidc.is_enabled()


def test_github_preset(monkeypatch):
    for k in ("OIDC_ISSUER",):
        monkeypatch.delenv(k)
    monkeypatch.setenv("OIDC_PROVIDER", "github")
    s = oidc.get_settings()
    assert oidc.is_enabled(s) and s.oauth2_only and s.provider_name == "GitHub"
    assert s.scopes == "read:user user:email" and "github.com/login/oauth/authorize" in s.authorization_url


# ----------------------------------------------------------------------------- state / PKCE / redirect

def test_pkce_s256_rfc7636_vector():
    # RFC 7636 appendix B
    assert oidc.pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk") == \
           "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"


def test_authorization_url(http):
    s = oidc.get_settings()
    flow = oidc.new_flow("/sessions")
    from urllib.parse import urlsplit, parse_qs
    u = urlsplit(oidc.build_authorization_url(s, flow))
    q = {k: v[0] for k, v in parse_qs(u.query).items()}
    assert u.path == "/oauth2/auth"
    assert q["state"] == flow["state"] and q["nonce"] == flow["nonce"]
    assert q["code_challenge_method"] == "S256" and q["code_challenge"] == oidc.pkce_challenge(flow["cv"])
    assert q["response_type"] == "code" and q["scope"] == "openid email profile"
    assert q["redirect_uri"].endswith("/api/sso/oidc/callback")
    assert len(flow["cv"]) >= 43


def test_oauth2_authorization_url_has_no_nonce(monkeypatch):
    monkeypatch.delenv("OIDC_ISSUER")
    monkeypatch.setenv("OIDC_PROVIDER", "github")
    url = oidc.build_authorization_url(oidc.get_settings(), oidc.new_flow())
    assert "nonce=" not in url and "state=" in url


def test_state_cookie_roundtrip_and_tamper():
    flow = oidc.new_flow("/x")
    cookie = oidc.sign_state(flow)
    assert oidc.read_state(cookie)["state"] == flow["state"]
    with pytest.raises(oidc.OIDCError):
        oidc.read_state(cookie[:-3] + "AAA")
    with pytest.raises(oidc.OIDCError):
        oidc.read_state(None)


def test_state_cookie_expires():
    cookie = oidc.sign_state(oidc.new_flow(), now=time.time() - oidc.STATE_TTL_S - 5)
    with pytest.raises(oidc.OIDCError) as e:
        oidc.read_state(cookie)
    assert e.value.code == "state_invalid"


def test_session_jwt_is_not_a_valid_state_cookie():
    sess = jwt.encode({"userId": 1, "exp": int(time.time()) + 60}, "test-secret", algorithm="HS256")
    with pytest.raises(oidc.OIDCError):
        oidc.read_state(sess)


@pytest.mark.parametrize("bad", ["https://evil.com", "//evil.com", "/\\evil.com", "javascript:alert(1)",
                                 "evil.com", "/ok\r\nSet-Cookie: x=1", "http://evil.com/x", "/" + "a" * 600])
def test_open_redirect_rejected(bad):
    assert oidc.sanitize_return_to(bad) == ""


@pytest.mark.parametrize("good", ["/", "/sessions?x=1#y", "/1/session/42"])
def test_return_to_accepted(good):
    assert oidc.sanitize_return_to(good) == good


def test_landing_url_carries_session_and_safe_return():
    sess = {"jwt": "J", "spotJwt": "S"}
    assert oidc.landing_url(sess, "/a?b=1") == "https://replay.example.com/login?jwt=J&spotJwt=S&returnTo=%2Fa%3Fb%3D1"
    assert "returnTo" not in oidc.landing_url(sess, "https://evil.com")


# ----------------------------------------------------------------------------- id_token

def test_valid_id_token(http):
    claims = oidc.verify_id_token(oidc.get_settings(), _token(), NONCE)
    assert claims["sub"] == "u1"


def test_bad_signature(http):
    other, _ = _keypair()
    with pytest.raises(oidc.OIDCError):
        oidc.verify_id_token(oidc.get_settings(), _token(key=other), NONCE)


@pytest.mark.parametrize("over", [{"iss": "https://evil.example"}, {"aud": "someone-else"},
                                  {"exp": int(time.time()) - 600}, {"nonce": "other"}, {"nonce": None},
                                  {"aud": [CLIENT, "x"]},  # multiple audiences need azp
                                  {"aud": [CLIENT, "x"], "azp": "x"}, {"sub": None}])
def test_invalid_claims(http, over):
    with pytest.raises(oidc.OIDCError):
        oidc.verify_id_token(oidc.get_settings(), _token(_claims(**over)), NONCE)


def test_multi_audience_with_matching_azp_ok(http):
    oidc.verify_id_token(oidc.get_settings(), _token(_claims(aud=[CLIENT, "x"], azp=CLIENT)), NONCE)


def test_alg_none_rejected(http):
    h = base64.urlsafe_b64encode(json.dumps({"alg": "none", "kid": "k1"}).encode()).rstrip(b"=").decode()
    b = base64.urlsafe_b64encode(json.dumps(_claims()).encode()).rstrip(b"=").decode()
    with pytest.raises(oidc.OIDCError) as e:
        oidc.verify_id_token(oidc.get_settings(), f"{h}.{b}.", NONCE)
    assert "not allowed" in e.value.detail


def test_hs256_key_confusion_rejected(http):
    # attacker signs with HMAC using the public key material as the secret
    # (built by hand: PyJWT itself refuses to HMAC-sign with a JWK-looking key)
    import hmac as _hmac
    b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
    signing = b64(json.dumps({"alg": "HS256", "kid": "k1"}).encode()) + "." + b64(json.dumps(_claims()).encode())
    forged = signing + "." + b64(_hmac.new(json.dumps(JWK).encode(), signing.encode(), hashlib.sha256).digest())
    with pytest.raises(oidc.OIDCError) as e:
        oidc.verify_id_token(oidc.get_settings(), forged, NONCE)
    assert "not allowed" in e.value.detail


def test_unknown_kid_refetches_once_then_fails(http):
    t = _token(kid="rotated")
    with pytest.raises(oidc.OIDCError):
        oidc.verify_id_token(oidc.get_settings(), t, NONCE)
    # the second fetch is rate limited: still exactly the first JWKS download + at most one refetch
    assert len([c for c in http["calls"] if c.endswith("jwks.json")]) <= 2


def test_key_rotation_picks_up_new_key(http):
    oidc.verify_id_token(oidc.get_settings(), _token(), NONCE)  # warms the cache with k1
    priv2, jwk2 = _keypair("k2")
    http["keys"] = [JWK, jwk2]
    oidc._jwks_fetched_at.clear()  # pretend the min refetch interval elapsed
    oidc.verify_id_token(oidc.get_settings(), _token(key=priv2, kid="k2"), NONCE)


def test_discovery_issuer_mismatch(monkeypatch):
    monkeypatch.setattr(oidc, "_http_get_json", lambda url, headers=None: {"issuer": "https://other"})
    with pytest.raises(oidc.OIDCError):
        oidc.get_discovery(oidc.get_settings())


def test_http_endpoints_refused(monkeypatch):
    monkeypatch.setenv("OIDC_ISSUER", "http://hydra.example.com")
    with pytest.raises(oidc.OIDCError):
        oidc.get_discovery(oidc.get_settings())


# ----------------------------------------------------------------------------- identity

def test_email_verified_required():
    s = oidc.get_settings()
    with pytest.raises(oidc.OIDCError) as e:
        oidc.identity_from_claims(s, {"email": "a@b.co", "email_verified": False})
    assert e.value.code == "email_not_verified"
    with pytest.raises(oidc.OIDCError):
        oidc.identity_from_claims(s, {"email": "a@b.co"})  # claim absent


def test_unverified_allowed_by_flag(monkeypatch):
    monkeypatch.setenv("OIDC_ALLOW_UNVERIFIED_EMAIL", "true")
    ident = oidc.identity_from_claims(oidc.get_settings(), {"email": "A@B.co"})
    assert ident.email == "a@b.co" and ident.name == "a"


def test_custom_email_claim_and_groups(monkeypatch):
    monkeypatch.setenv("OIDC_EMAIL_CLAIM", "upn")
    monkeypatch.setenv("OIDC_GROUPS_CLAIM", "roles")
    ident = oidc.identity_from_claims(oidc.get_settings(), {"upn": "x@y.io", "email_verified": "true",
                                                           "roles": "a, b"})
    assert ident.email == "x@y.io" and ident.groups == ["a", "b"]


def test_email_from_userinfo_when_missing_in_id_token(http, monkeypatch):
    claims = _claims(email=None, email_verified=None)
    http[ISSUER + "/userinfo"] = {"sub": "u1", "email": "n@x.io", "email_verified": True}
    ident = oidc.identity_from_callback(oidc.get_settings(), {"id_token": _token(claims), "access_token": "at"}, NONCE)
    assert ident.email == "n@x.io"
    http[ISSUER + "/userinfo"] = {"sub": "OTHER", "email": "n@x.io", "email_verified": True}
    with pytest.raises(oidc.OIDCError):
        oidc.identity_from_callback(oidc.get_settings(), {"id_token": _token(claims), "access_token": "at"}, NONCE)


def test_oidc_mode_requires_id_token(http, monkeypatch):
    monkeypatch.setenv("OIDC_MODE", "oidc")
    with pytest.raises(oidc.OIDCError) as e:
        oidc.identity_from_callback(oidc.get_settings(), {"access_token": "at"}, NONCE)
    assert e.value.code == "id_token_missing"


def test_oauth2_fallback_without_id_token(http):
    http[ISSUER + "/userinfo"] = {"sub": "u1", "email": "o@x.io", "email_verified": True, "name": "O"}
    ident = oidc.identity_from_callback(oidc.get_settings(), {"access_token": "at"}, NONCE)
    assert (ident.email, ident.name) == ("o@x.io", "O")


GITHUB_USER = "https://api.github.com/user"


def _github(monkeypatch, emails):
    monkeypatch.delenv("OIDC_ISSUER")
    monkeypatch.setenv("OIDC_PROVIDER", "github")
    seen = []

    def get(url, headers=None):
        seen.append((url, headers))
        if url == GITHUB_USER:
            return {"id": 42, "login": "octo", "name": None, "email": "public@x.io"}
        if url == oidc.GITHUB_EMAILS_URL:
            return emails
        raise AssertionError(url)

    monkeypatch.setattr(oidc, "_http_get_json", get)
    return seen


def test_github_uses_primary_verified_email(monkeypatch):
    seen = _github(monkeypatch, [{"email": "x@y.io", "primary": False, "verified": True},
                                 {"email": "Me@Corp.io", "primary": True, "verified": True}])
    ident = oidc.identity_from_callback(oidc.get_settings(), {"access_token": "gh-token"}, NONCE)
    assert ident.email == "me@corp.io" and ident.name == "octo" and ident.subject == "42"
    assert all(h["Authorization"] == "Bearer gh-token" for _, h in seen)


def test_github_rejects_unverified_primary(monkeypatch):
    _github(monkeypatch, [{"email": "me@corp.io", "primary": True, "verified": False}])
    with pytest.raises(oidc.OIDCError) as e:
        oidc.identity_from_callback(oidc.get_settings(), {"access_token": "t"}, NONCE)
    assert e.value.code == "email_not_verified"


def test_github_ignores_id_token(monkeypatch):
    _github(monkeypatch, [{"email": "me@corp.io", "primary": True, "verified": True}])
    ident = oidc.identity_from_callback(oidc.get_settings(), {"access_token": "t", "id_token": "garbage"}, NONCE)
    assert ident.email == "me@corp.io"


# ----------------------------------------------------------------------------- token exchange

def test_exchange_basic_auth_and_pkce(http, monkeypatch):
    sent = {}

    def post(url, data, headers=None):
        sent.update(url=url, data=data, headers=headers)
        return {"access_token": "a", "id_token": "i"}

    monkeypatch.setattr(oidc, "_http_post_form", post)
    oidc.exchange_code(oidc.get_settings(), "CODE", "VERIFIER")
    assert sent["url"] == ISSUER + "/oauth2/token"
    assert sent["data"]["code_verifier"] == "VERIFIER" and sent["data"]["grant_type"] == "authorization_code"
    assert "client_secret" not in sent["data"]
    assert sent["headers"]["Authorization"] == "Basic " + base64.b64encode(b"openreplay:s3cret").decode()


def test_exchange_post_and_none(http, monkeypatch):
    sent = {}
    monkeypatch.setattr(oidc, "_http_post_form",
                        lambda url, data, headers=None: sent.update(data=data, headers=headers) or {"access_token": "a"})
    monkeypatch.setenv("OIDC_TOKEN_AUTH_METHOD", "client_secret_post")
    oidc.exchange_code(oidc.get_settings(), "C", "V")
    assert sent["data"]["client_secret"] == "s3cret" and sent["data"]["client_id"] == CLIENT and not sent["headers"]
    monkeypatch.setenv("OIDC_TOKEN_AUTH_METHOD", "none")
    monkeypatch.delenv("OIDC_CLIENT_SECRET")
    oidc.exchange_code(oidc.get_settings(), "C", "V")
    assert "client_secret" not in sent["data"] and sent["data"]["client_id"] == CLIENT


def test_exchange_github_error_body(http, monkeypatch):
    monkeypatch.setattr(oidc, "_http_post_form", lambda *a, **k: {"error": "bad_verification_code"})
    with pytest.raises(oidc.OIDCError):
        oidc.exchange_code(oidc.get_settings(), "C", "V")


# ----------------------------------------------------------------------------- users

class FakeUsers:
    """Stands in for chalicelib.core.users; keeps the 'database' in a dict."""

    def __init__(self, existing=None, deleted=()):
        self.db = {u["email"]: u for u in (existing or [])}
        self.deleted = set(deleted)
        self.created = []
        self.roles = []

        class C:
            def clear(self):
                pass
        self.cache = C()

    def get_by_email_only(self, email):
        return self.db.get(email)

    def get_deleted_user_by_email(self, email):
        return {"email": email} if email in self.deleted else None


@pytest.fixture
def fake(monkeypatch):
    f = FakeUsers()
    monkeypatch.setattr(oidc, "users", f)

    def create(email, name, admin):
        f.created.append((email, name, admin))
        f.db[email] = {"userId": len(f.db) + 1, "email": email, "name": name, "tenantId": 1,
                       "admin": admin, "superAdmin": False, "member": not admin}

    def set_role(uid, role):
        f.roles.append((uid, role))
        for u in f.db.values():
            if u["userId"] == uid:
                u["admin"] = role == "admin"
    monkeypatch.setattr(oidc, "_create_user", create)
    monkeypatch.setattr(oidc, "_set_role", set_role)
    return f


def test_domain_allow_list(fake, monkeypatch):
    monkeypatch.setenv("OIDC_ALLOWED_DOMAINS", "corp.io, @Other.com")
    s = oidc.get_settings()
    oidc.find_or_create_user(s, oidc.Identity("a@corp.io", "A"))
    oidc.find_or_create_user(s, oidc.Identity("a@other.com", "A"))
    with pytest.raises(oidc.OIDCError) as e:
        oidc.find_or_create_user(s, oidc.Identity("a@evil.io", "A"))
    assert e.value.code == "domain_not_allowed"
    with pytest.raises(oidc.OIDCError):  # suffix tricks do not match
        oidc.find_or_create_user(s, oidc.Identity("a@notcorp.io", "A"))


def test_creates_plain_member(fake):
    u = oidc.find_or_create_user(oidc.get_settings(), oidc.Identity("new@corp.io", "New", groups=["admins"]))
    assert fake.created == [("new@corp.io", "New", False)] and u["member"]


def test_existing_user_not_recreated_nor_promoted(fake):
    fake.db["a@corp.io"] = {"userId": 1, "email": "a@corp.io", "admin": False, "superAdmin": False}
    u = oidc.find_or_create_user(oidc.get_settings(), oidc.Identity("a@corp.io", "A", groups=["admins"]))
    assert u["userId"] == 1 and not fake.created and not fake.roles


def test_auto_create_disabled(fake, monkeypatch):
    monkeypatch.setenv("OIDC_AUTO_CREATE_USERS", "false")
    with pytest.raises(oidc.OIDCError) as e:
        oidc.find_or_create_user(oidc.get_settings(), oidc.Identity("n@corp.io", "N"))
    assert e.value.code == "user_not_found" and not fake.created


def test_deleted_user_refused(fake):
    fake.deleted.add("gone@corp.io")
    with pytest.raises(oidc.OIDCError) as e:
        oidc.find_or_create_user(oidc.get_settings(), oidc.Identity("gone@corp.io", "G"))
    assert e.value.code == "account_disabled" and not fake.created


def test_admin_group_promotes_and_demotes_but_never_owner(fake, monkeypatch):
    monkeypatch.setenv("OIDC_ADMIN_GROUP", "ops")
    s = oidc.get_settings()
    fake.db["m@corp.io"] = {"userId": 1, "email": "m@corp.io", "admin": False, "superAdmin": False}
    fake.db["a@corp.io"] = {"userId": 2, "email": "a@corp.io", "admin": True, "superAdmin": False}
    fake.db["o@corp.io"] = {"userId": 3, "email": "o@corp.io", "admin": False, "superAdmin": True}
    oidc.find_or_create_user(s, oidc.Identity("m@corp.io", "M", groups=["ops"]))
    oidc.find_or_create_user(s, oidc.Identity("a@corp.io", "A", groups=["dev"]))
    oidc.find_or_create_user(s, oidc.Identity("o@corp.io", "O", groups=[]))
    oidc.find_or_create_user(s, oidc.Identity("a@corp.io", "A", groups=None))  # claim absent: untouched
    assert fake.roles == [(1, "admin"), (2, "member")]


def test_new_user_admin_via_group(fake, monkeypatch):
    monkeypatch.setenv("OIDC_ADMIN_GROUP", "ops")
    oidc.find_or_create_user(oidc.get_settings(), oidc.Identity("n@corp.io", "N", groups=["ops"]))
    assert fake.created == [("n@corp.io", "N", True)]


# ----------------------------------------------------------------------------- router

def _client():
    pytest.importorskip("httpx")
    # core_dynamic / subs.spot pull the whole API (S3, ClickHouse, ... clients at import time); only the
    # cookie paths are needed here
    import sys
    import types
    sys.modules.setdefault("routers.core_dynamic", types.SimpleNamespace(COOKIE_PATH="/api/refresh"))
    sys.modules.setdefault("routers.subs.spot", types.SimpleNamespace(COOKIE_PATH="/api/spot/refresh"))
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    import routers
    import routers.subs
    routers.core_dynamic = sys.modules["routers.core_dynamic"]
    routers.subs.spot = sys.modules["routers.subs.spot"]
    from routers import oidc as router
    app = FastAPI()
    app.include_router(router.public_app)
    return TestClient(app, follow_redirects=False, base_url="https://replay.example.com")


def test_router_login_redirect_sets_signed_cookie(http):
    r = _client().get("/sso/oidc/login", params={"return_to": "/x"})
    assert r.status_code == 302 and r.headers["location"].startswith(ISSUER + "/oauth2/auth?")
    c = r.headers["set-cookie"].lower()
    assert "httponly" in c and "secure" in c and "samesite=lax" in c and "max-age=600" in c


def test_router_callback_rejects_state_mismatch_and_missing_cookie(http):
    cl = _client()
    r = cl.get("/sso/oidc/login")
    cl.cookies.set(oidc.STATE_COOKIE, r.headers["set-cookie"].split(";")[0].split("=", 1)[1])
    bad = cl.get("/sso/oidc/callback", params={"state": "forged", "code": "c"})
    assert bad.status_code == 303 and "ssoError=state_invalid" in bad.headers["location"]
    none = _client().get("/sso/oidc/callback", params={"state": "s", "code": "c"})
    assert "ssoError=state_missing" in none.headers["location"]


def test_router_disabled_is_404(monkeypatch):
    monkeypatch.delenv("OIDC_CLIENT_ID")
    assert _client().get("/sso/oidc/login").status_code == 404


def test_router_full_callback_sets_session(http, fake, monkeypatch):
    cl = _client()
    r = cl.get("/sso/oidc/login", params={"return_to": "/sessions"})
    cookie = r.headers["set-cookie"].split(";")[0].split("=", 1)[1]
    flow = oidc.read_state(cookie)
    monkeypatch.setattr(oidc, "_http_post_form", lambda *a, **k: {
        "access_token": "a", "id_token": _token(_claims(nonce=flow["nonce"]))})
    monkeypatch.setattr(oidc, "issue_session", lambda user: {
        "jwt": "J", "spotJwt": "S", "refreshToken": "R", "refreshTokenMaxAge": 10,
        "spotRefreshToken": "SR", "spotRefreshTokenMaxAge": 10})
    cl.cookies.set(oidc.STATE_COOKIE, cookie)
    ok = cl.get("/sso/oidc/callback", params={"state": flow["state"], "code": "c"})
    assert ok.status_code == 303
    assert ok.headers["location"] == "https://replay.example.com/login?jwt=J&spotJwt=S&returnTo=%2Fsessions"
    cookies = " ".join(ok.headers.get_list("set-cookie"))
    assert "refreshToken=R" in cookies and "spotRefreshToken=SR" in cookies
    assert fake.created == [("jane@example.com", "Jane", False)]
