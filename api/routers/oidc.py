import hmac
import logging

from fastapi import Request
from starlette.responses import JSONResponse, RedirectResponse

from chalicelib.core import oidc
from chalicelib.utils.log import sanitize
from routers import core_dynamic
from routers.base import get_routers
from routers.subs import spot as spot_router

logger = logging.getLogger(__name__)
public_app, _, _ = get_routers()

# the state cookie is only sent back to the OIDC endpoints
COOKIE_PATH = oidc.api_prefix() + "/sso/oidc"


def _fail(code: str, detail: str = "") -> RedirectResponse:
    logger.warning(f"OIDC login failed: {code} {sanitize(detail)}")
    r = RedirectResponse(url=oidc.error_url(code), status_code=303)
    r.delete_cookie(oidc.STATE_COOKIE, path=COOKIE_PATH)
    return r


@public_app.get("/sso/oidc/login", tags=["authentication"])
def oidc_login(return_to: str = ""):
    s = oidc.get_settings()
    if not oidc.is_enabled(s):
        return JSONResponse(status_code=404, content={"errors": ["OIDC login is not configured."]})
    try:
        flow = oidc.new_flow(return_to)
        url = oidc.build_authorization_url(s, flow)
    except oidc.OIDCError as e:
        return _fail(e.code, e.detail)
    r = RedirectResponse(url=url, status_code=302)
    r.set_cookie(key=oidc.STATE_COOKIE, value=oidc.sign_state(flow), path=COOKIE_PATH, max_age=oidc.STATE_TTL_S,
                 secure=True, httponly=True, samesite="lax")
    return r


@public_app.get("/sso/oidc/callback", tags=["authentication"])
def oidc_callback(request: Request):
    s = oidc.get_settings()
    if not oidc.is_enabled(s):
        return JSONResponse(status_code=404, content={"errors": ["OIDC login is not configured."]})
    q = request.query_params
    try:
        flow = oidc.read_state(request.cookies.get(oidc.STATE_COOKIE))
        # constant-time comparison of the state echoed by the provider with the one in the signed cookie
        if not hmac.compare_digest(q.get("state", "").encode(), str(flow.get("state", "")).encode()):
            raise oidc.OIDCError("state_invalid", "state mismatch")
        if q.get("error"):
            raise oidc.OIDCError("access_denied", f"provider error {q.get('error')}")
        code = q.get("code")
        if not code:
            raise oidc.OIDCError("access_denied", "no code")
        # RFC 9207 issuer identification, when the provider sends it
        if q.get("iss") and not s.oauth2_only and q["iss"].rstrip("/") != oidc.expected_issuer(s).rstrip("/"):
            raise oidc.OIDCError("state_invalid", "issuer mismatch")
        tokens = oidc.exchange_code(s, code, flow["cv"])
        ident = oidc.identity_from_callback(s, tokens, flow["nonce"])
        user = oidc.find_or_create_user(s, ident)
        session = oidc.issue_session(user)
    except oidc.OIDCError as e:
        return _fail(e.code, e.detail)
    except Exception as e:  # network errors, DB errors: never leak details to the browser
        logger.exception(e)
        return _fail("login_failed")

    r = RedirectResponse(url=oidc.landing_url(session, flow.get("rt", "")), status_code=303)
    r.set_cookie(key="refreshToken", value=session["refreshToken"], path=core_dynamic.COOKIE_PATH,
                 max_age=session["refreshTokenMaxAge"], secure=True, httponly=True)
    r.set_cookie(key="spotRefreshToken", value=session["spotRefreshToken"], path=spot_router.COOKIE_PATH,
                 max_age=session["spotRefreshTokenMaxAge"], secure=True, httponly=True)
    r.delete_cookie(oidc.STATE_COOKIE, path=COOKIE_PATH)
    return r

