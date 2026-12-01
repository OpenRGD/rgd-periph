"""Real provider checks. No actual host gate/authority grant, no token output."""
import base64
from dataclasses import replace
import hashlib
import hmac
from html.parser import HTMLParser
from http.cookiejar import CookieJar
import json
import secrets
import ssl
import struct
import time
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlencode, urljoin, urlsplit
from urllib.request import (build_opener, HTTPCookieProcessor, HTTPSHandler,
                            HTTPRedirectHandler, ProxyHandler, Request)

from authorization_candidate.provider_identity import ExpectedIdentity, IdentityDenied, project_current

MAX_BODY = 128 * 1024


class CheckFailure(RuntimeError):
    pass


def require(condition, label):
    if not condition:
        raise CheckFailure(label)
    print("PASS", label, flush=True)


def exact(condition, label):
    if not condition:
        raise CheckFailure(label)


class StopRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def context(private, name=None):
    ctx = ssl.create_default_context(cafile=str(private / "ca.pem"))
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    if name:
        ctx.load_cert_chain(str(private / (name+".pem")), str(private / (name+".key")))
    return ctx


def pin(private, name):
    der = ssl.PEM_cert_to_DER_cert((private / (name+".pem")).read_text())
    return hashlib.sha256(der).hexdigest()


def opener(private, name=None):
    # No proxy or automatic redirect; fresh cookie jar for each browser.
    return build_opener(ProxyHandler({}), HTTPSHandler(context=context(private, name)),
                        HTTPCookieProcessor(CookieJar()), StopRedirect())


def call(client, url, fields=None):
    headers = {"Accept": "application/json, text/html", "Cache-Control": "no-store"}
    body = None
    if fields is not None:
        body = urlencode(fields).encode("ascii")
        exact(len(body) <= 32768, "request_limit")
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    req = Request(url, data=body, headers=headers, method="POST" if body is not None else "GET")
    try:
        response = client.open(req, timeout=8)
    except HTTPError as error:
        response = error
    with response:
        raw = response.read(MAX_BODY+1)
        exact(len(raw) <= MAX_BODY, "response_limit")
        return response.code, response.headers, raw


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise CheckFailure("duplicate_provider_json_key")
        result[key] = value
    return result


def decode(response):
    status, headers, raw = response
    exact(headers.get_content_type() == "application/json", "json_content_type")
    row = json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                     parse_constant=lambda _: (_ for _ in ()).throw(CheckFailure("invalid_number")))
    exact(type(row) is dict, "json_object")
    return status, row


def success(client, url, fields):
    status, row = decode(call(client, url, fields))
    exact(status == 200, "provider_http_success")
    return row


def denied(client, url, fields):
    # In this request-mode mTLS lab wrong/missing client certificates are
    # refused by OAuth client authentication. Network failure is NOT PASS.
    status, _, _ = call(client, url, fields)
    return status in (400, 401, 403)


class Forms(HTMLParser):
    def __init__(self, raw):
        super().__init__(convert_charrefs=True)
        self.forms = []
        self.current = None
        self.feed(raw.decode("utf-8"))

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "form":
            self.current = (attrs, {})
        elif tag == "input" and self.current is not None and attrs.get("name"):
            if attrs.get("type") == "hidden":
                self.current[1][attrs["name"]] = attrs.get("value", "")

    def handle_endtag(self, tag):
        if tag == "form" and self.current is not None:
            self.forms.append(self.current)
            self.current = None

    def get(self, form_id):
        matches = [x for x in self.forms if x[0].get("id") == form_id]
        exact(len(matches) == 1, "expected_login_form:" + form_id)
        attrs, hidden = matches[0]
        exact(attrs.get("method", "").lower() == "post" and "action" in attrs, "form_action")
        return attrs["action"], hidden


def local_url(origin, url):
    parsed, base = urlsplit(url), urlsplit(origin)
    exact((parsed.scheme, parsed.netloc) == (base.scheme, base.netloc)
          and not parsed.username and not parsed.password and not parsed.fragment, "foreign_login_url")
    return url


def follow(client, origin, response, callback):
    # Follow only same origin and stop at the explicitly registered callback.
    for _ in range(6):
        code, headers, raw = response
        if code not in (301, 302, 303, 307, 308):
            return response, None
        loc = local_url(origin, urljoin(origin, headers["Location"]))
        if loc.split("?", 1)[0] == callback:
            return response, parse_qs(urlsplit(loc).query, strict_parsing=True)
        response = call(client, loc)
    raise CheckFailure("login_redirect_limit")


def totp(seed, counter):
    key = base64.b32decode(seed)
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = mac[-1] & 15
    return f"{(struct.unpack('>I', mac[offset:offset+4])[0] & 0x7fffffff) % 1000000:06d}"


def auth_code(private, origin, auth, callback, scope, pwd, seed, *, after_counter=None):
    browser = opener(private)
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode()
    state = secrets.token_urlsafe(24)
    nonce = secrets.token_urlsafe(24)
    url = auth + "?" + urlencode({
        "client_id": "rgd-human", "redirect_uri": callback, "response_type": "code",
        "scope": "openid "+scope, "state": state, "nonce": nonce,
        "code_challenge": challenge, "code_challenge_method": "S256",
        "prompt": "login",
    })
    response, loc = follow(browser, origin, call(browser, url), callback)
    exact(response[0] == 200 and loc is None, "login_page")
    action, hidden = Forms(response[2]).get("kc-form-login")
    response, loc = follow(browser, origin, call(browser, local_url(origin, urljoin(origin, action)),
        {**hidden, "username": "synthetic-operator", "password": pwd}), callback)
    # Password alone must not release an authorization code.
    exact(response[0] == 200 and loc is None, "mfa_not_enforced")
    action, hidden = Forms(response[2]).get("kc-otp-login-form")
    # Never reuse a one-time password. Bound any wait for the next counter.
    if after_counter is not None:
        limit = time.monotonic()+35
        while int(time.time())//30 <= after_counter:
            exact(time.monotonic() < limit, "otp_counter_timeout")
            time.sleep(0.5)
    counter = int(time.time())//30
    # Negative MFA test: choose an OTP outside the accepted lookahead window.
    nearby = {totp(seed, i) for i in range(counter-2, counter+3)}
    wrong_otp = next(f"{n:06d}" for n in range(1000000) if f"{n:06d}" not in nearby)
    response, loc = follow(browser, origin, call(browser, local_url(origin, urljoin(origin, action)),
        {**hidden, "otp": wrong_otp}), callback)
    exact(response[0] == 200 and loc is None, "incorrect_otp_not_denied")
    action, hidden = Forms(response[2]).get("kc-otp-login-form")
    counter = int(time.time())//30
    response, loc = follow(browser, origin, call(browser, local_url(origin, urljoin(origin, action)),
        {**hidden, "otp": totp(seed, counter)}), callback)
    exact(loc is not None and loc.get("state") == [state] and len(loc.get("code", [])) == 1
          and "error" not in loc, "authorization_code_state")
    return loc["code"][0], verifier, counter


def token_fields(code, verifier, callback):
    return {"grant_type": "authorization_code", "client_id": "rgd-human",
            "redirect_uri": callback, "code": code, "code_verifier": verifier}


def run_checks(origin, realm, scope, callback, private, pwd, seed, subject):
    issuer = origin + "/realms/" + realm
    base = issuer + "/protocol/openid-connect"
    discovery = issuer + "/.well-known/openid-configuration"
    token, auth = base+"/token", base+"/auth"
    introspect, revoke = base+"/token/introspect", base+"/revoke"
    reader = opener(private, "rgd-reader")
    human = opener(private, "rgd-human")
    workload = opener(private, "rgd-workload")
    other = opener(private, "rgd-other-reader")
    wrong = opener(private, "wrong-cert")
    anonymous = opener(private)
    until = time.monotonic()+180
    while True:
        try:
            status, metadata = decode(call(anonymous, discovery))
            if status == 200 and metadata.get("issuer") == issuer:
                break
        except (URLError, OSError, CheckFailure, ValueError):
            pass
        exact(time.monotonic() < until, "provider_discovery_timeout")
        time.sleep(2)
    require(metadata.get("issuer") == issuer
            and metadata.get("token_endpoint") == token
            and metadata.get("authorization_endpoint") == auth
            and metadata.get("introspection_endpoint") == introspect
            and metadata.get("revocation_endpoint") == revoke
            and "S256" in metadata.get("code_challenge_methods_supported", []),
            "01 OIDC discovery exact issuer/endpoints and PKCE S256")
    work_fields = {"grant_type": "client_credentials", "client_id": "rgd-workload", "scope": scope}
    require(denied(anonymous, token, work_fields), "02 workload without certificate denied")
    require(denied(wrong, token, work_fields), "03 wrong workload certificate denied")
    require(denied(human, token, {"grant_type": "password", "client_id": "rgd-human",
                                 "username": "synthetic-operator", "password": pwd}),
            "04 human password grant disabled")
    require(denied(human, token, {"grant_type": "client_credentials", "client_id": "rgd-human",
                                "scope": scope}), "05 human client cannot mint workload token")
    code, verifier, counter = auth_code(private, origin, auth, callback, scope, pwd, seed)
    require(True, "06 human password alone and incorrect TOTP denied; valid TOTP yields code/state")
    fields = token_fields(code, verifier, callback)
    human_tokens = success(human, token, fields)
    require(type(human_tokens.get("access_token")) is str and bool(human_tokens.get("id_token")),
            "07 actual human authorization-code token issuance")
    work_tokens = success(workload, token, work_fields)
    require(type(work_tokens.get("access_token")) is str and "refresh_token" not in work_tokens,
            "08 actual client-credentials token issuance without refresh")

    def inspect(access, client=reader, client_id="rgd-reader"):
        return success(client, introspect, {"client_id": client_id, "token": access,
                                           "token_type_hint": "access_token"})

    human_access = human_tokens["access_token"]
    work_access = work_tokens["access_token"]
    hr, wr = inspect(human_access), inspect(work_access)
    hp = ExpectedIdentity(issuer, "rgd-human", "human", "rgd-reader", scope, subject)
    wp = ExpectedIdentity(issuer, "rgd-workload", "workload", "rgd-reader", scope)

    def project(row, expectation, name):
        # This controlled lab uses same host UTC only. The peer pin is the
        # actual generated presenting certificate's DER, not an asserted
        # remote header. Protected-resource mTLS proof is tested separately
        # by existing C.4B; no operational peer identity claim here.
        now = int(time.time())
        return project_current(row, expectation, pin(private, name), utc_lower=now, utc_upper=now)

    # Only shape and equality diagnostics, no subjects, claims, certs or tokens.
    for label, row, profile, name in (("human", hr, hp, "rgd-human"),
                                       ("workload", wr, wp, "rgd-workload")):
        print("INTROSPECTION SHAPE", label, json.dumps({
            "active": row.get("active") is True,
            "issuer_matches": row.get("iss") == profile.issuer,
            "subject_present": type(row.get("sub")) is str and bool(row.get("sub")),
            "subject_matches_provisioned": (row.get("sub") == profile.subject) if profile.subject is not None else None,
            "client_matches": row.get("client_id") == profile.client_id,
            "azp_matches": row.get("azp", profile.client_id) == profile.client_id,
            "audience_exact": row.get("aud") in (profile.audience, [profile.audience]),
            "scope_present": type(row.get("scope")) is str and profile.required_scope in row.get("scope", "").split(" "),
            "access_type_matches": row.get("token_type") == "Bearer" and row.get("typ", "Bearer") == "Bearer",
            "certificate_confirmation_present": type(row.get("cnf")) is dict,
            "session_present": bool(row.get("sid") or row.get("session_state")),
            "iat_present": type(row.get("iat")) is int,
            "exp_present": type(row.get("exp")) is int,
        }, sort_keys=True), flush=True)
    hv = project(hr, hp, "rgd-human")
    wv = project(wr, wp, "rgd-workload")
    require(hv.subject == subject and hv.session is not None and hv.actor_kind == "human"
            and not hv.grants_authority and not hv.actuation_enabled,
            "09 actual human authenticated introspection / certificate-bound identity")
    require(wv.subject != hv.subject and wv.actor_kind == "workload"
            and not wv.grants_authority and not wv.actuation_enabled,
            "10 actual workload introspection / separate certificate-bound subject")
    for row, expectation, name in ((hr, hp, "rgd-workload"), (wr, wp, "rgd-human"),
                                   (hr, replace(hp, client_id="rgd-workload"), "rgd-human"),
                                   (wr, replace(wp, issuer=issuer+"-foreign"), "rgd-workload"),
                                   (hr, replace(hp, audience="rgd-other-reader"), "rgd-human")):
        try:
            project(row, expectation, name)
        except IdentityDenied:
            continue
        raise CheckFailure("substitution_accepted")
    require(True, "11 local certificate / issuer / client / audience substitution denied")
    require(denied(wrong, introspect, {"client_id": "rgd-reader", "token": human_access}),
            "12 wrong introspection client certificate denied")
    status, foreign = decode(call(other, introspect, {"client_id": "rgd-other-reader", "token": human_access}))
    require(status in (400, 401, 403) or (status == 200 and foreign.get("active") is False),
            "13 independently authenticated foreign audience reader denied")
    unknown = inspect(secrets.token_urlsafe(32))
    require(unknown.get("active") is False, "14 unknown access token inactive")
    status, id_result = decode(call(reader, introspect, {"client_id": "rgd-reader",
                    "token": human_tokens["id_token"], "token_type_hint": "access_token"}))
    if status == 200:
        try:
            project(id_result, hp, "rgd-human")
        except IdentityDenied:
            pass
        else:
            raise CheckFailure("id_token_accepted_as_access_token")
    else:
        exact(status in (400, 401, 403), "unexpected_id_token_response")
    require(True, "15 ID token not accepted as access identity")
    # Keycloak invalidates the authenticated client session on code reuse.
    # Keep this test after positive introspection and before separate revocation.
    require(denied(human, token, fields) and inspect(human_access).get("active") is False,
            "16 authorization-code replay denied and associated access becomes inactive")
    # Use a fresh independent login and token for RFC7009, rather than testing
    # revocation of an already invalidated session.
    code, verifier, counter = auth_code(private, origin, auth, callback, scope, pwd, seed,
                                        after_counter=counter)
    human_tokens = success(human, token, token_fields(code, verifier, callback))
    human_access = human_tokens["access_token"]
    project(inspect(human_access), hp, "rgd-human")
    # Revocation endpoint is exercised, not treated as proof of a complete
    # push/replay protocol or a revoked RGD grant. Report actual observation.
    # A new independently issued workload token is bound to the second
    # explicit synthetic grant. Never infer all-subject or session revocation.
    from revocation_checks import ProviderRevocationLab
    fresh_work = success(workload, token, work_fields)["access_token"]
    with ProviderRevocationLab(private, inspect, project, (
            (human_access, hp, "rgd-human", "fixture-human-grant"),
            (fresh_work, wp, "rgd-workload", "fixture-workload-grant"))) as delivery:
        delivery.initial()
        refresh = human_tokens.get("refresh_token")
        exact(type(refresh) is str and bool(refresh), "human_refresh_token_missing")
        response = call(human, revoke, {"client_id": "rgd-human", "token": refresh,
                                        "token_type_hint": "refresh_token"})
        require(response[0] == 200, "17 RFC7009 revocation endpoint acknowledges refresh token")
        require(denied(human, token, {"client_id": "rgd-human", "grant_type": "refresh_token",
                                     "refresh_token": refresh}), "18 revoked refresh token cannot renew")
        after = inspect(human_access)
        exact(type(after.get("active")) is bool, "revocation_introspection_shape")
        print("OBSERVED access token active after refresh revocation:", after["active"],
              "(not RGD revocation acceptance)", flush=True)
        exact(after.get("active") is False, "actual_human_inactivity_required")
        delivery.human_inactive_lost_ack()
        response = call(workload, revoke, {"client_id": "rgd-workload", "token": fresh_work,
                                           "token_type_hint": "access_token"})
        exact(response[0] == 200 and inspect(fresh_work).get("active") is False,
              "actual_workload_inactivity_required")
        delivery.workload_inactive_disconnected()
        print("REVOCATION_CONFORMANCE: 6/6 actual provider-linked delivery checks PASS", flush=True)
    # Fresh code with a different TOTP counter; wrong verifier cannot redeem.
    code, verifier, _ = auth_code(private, origin, auth, callback, scope, pwd, seed,
                                  after_counter=counter)
    require(denied(human, token, token_fields(code, secrets.token_urlsafe(48), callback)),
            "19 fresh authorization code with wrong PKCE verifier denied")
    print("PROVIDER_CONFORMANCE: 19/19 checks PASS; no policy/receipt/lease authority", flush=True)
