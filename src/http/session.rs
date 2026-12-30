//! The browser session (ADR-1716 (1) and (5); ADR-1713 UQ5, UQ7 and UQ8): the
//! cookie a session login sets, and `POST /auth/logout`, which clears it.
//!
//! **THE ONE FILE THAT NAMES THE COOKIE AND ITS HEADER.** [`super::auth`]
//! calls in here for the opt-in and names neither, so the names live in one
//! place and a search of `src/` for them finds this file and the tests.
//!
//! **THE ONE COOKIE READER IS HERE TOO** (web W2; ADR-1716 (2)-(4); UQ6,
//! ADR-1713): [`credential`] reads the cookie on [`COOKIE_ROUTES`] only.
//! Neither route registered here is in that set: logout clears the cookie
//! without reading it (ADR-1716 (2)), and login sets it.
//!
//! Its own file for the reason [`super::dispatch::routes`] gives: the route is
//! registered beside its handler so `observe-coverage` can see the `Call`.

use std::borrow::Cow;

use axum::http::header::{AUTHORIZATION, COOKIE as COOKIE_FIELD, SET_COOKIE};
use axum::http::HeaderValue;

use super::answer::*;
use super::dispatch::*;
use super::gate::*;
use super::*;

/// The bounded label (D67), and therefore also the throttle key: [`guard`]
/// keys its bucket on `(source address, endpoint)`, so logout spends its own
/// budget and never login's.
const AUTH_LOGOUT: &str = "auth/logout";

/// The cookie's name. The `__Host-` prefix makes a browser refuse the cookie
/// unless it is `Secure`, `Path=/` and has no `Domain`, which is the shape
/// [`ATTRIBUTES`] gives it.
const COOKIE: &str = "__Host-yadgar-session";

/// Every attribute the cookie carries, on set and on clear, and nothing else.
///
/// **NO `Max-Age`, NO `Expires`, NO `Domain` ON SET.** A session cookie, held
/// until the browser closes (UQ5 (a), ADR-1713). `Secure` is written
/// unconditionally: the gateway sees cleartext from the edge and reads no
/// `X-Forwarded-Proto`, and the browser keeps the cookie because its own
/// scheme is `https` (UQ15, ADR-1715).
const ATTRIBUTES: &str = "HttpOnly; Secure; SameSite=Strict; Path=/";

/// The header a session login and logout require, and its one accepted value
/// (UQ8 (b), ADR-1713). It makes the request non-simple, so a cross-origin
/// page needs a preflight this server never grants.
const HEADER: &str = "x-yadgar-session";

/// The closed route set the cookie is read on (ADR-1716 (2); UQ6, ADR-1713),
/// and the ONLY place a route joins it, by amending ADR-1716 (4). An entry
/// ending in `/` is a prefix; any other entry is one exact path.
///
/// **NOT `/auth/logout`**, which clears the cookie without reading it, and
/// never `/` (ADR-1716 (3)).
pub(super) const COOKIE_ROUTES: [&str; 2] = ["/auth/whoami", "/admin/"];

/// The credential a request presents on `path`, in the shape
/// [`attest::attest_admin`] takes: an `Authorization` value. **THE ONE COOKIE
/// READER**, so a route that calls it with a path outside [`COOKIE_ROUTES`]
/// gets no cookie by construction.
///
/// 1. **`Authorization` wins** (ADR-1716 (2)). A field that is present is the
///    answer, readable or not and well-formed or not: falling back to the
///    cookie on a bad bearer would let the cookie beat the header.
/// 2. **The path must be in [`COOKIE_ROUTES`]**, and the request must carry
///    exactly one `X-Yadgar-Session: 1` (UQ8, ADR-1713).
/// 3. **Exactly one value of the cookie**, across every `Cookie` field: HTTP/2
///    sends one field per cookie (RFC 9113 §8.2.3). Two values, an
///    unreadable field, an empty value or one that is not RFC 6265
///    `cookie-octet` is no credential, so the route answers 401.
///
/// The value goes in no log line: it is returned and nothing else.
pub(super) fn credential<'a>(headers: &'a HeaderMap, path: &str) -> Option<Cow<'a, str>> {
    if headers.contains_key(AUTHORIZATION) {
        return header(headers, AUTHORIZATION.as_str()).map(Cow::Borrowed);
    }
    if !in_cookie_routes(path) || !header_ok(headers) {
        return None;
    }
    let mut found = None;
    for field in headers.get_all(COOKIE_FIELD) {
        for pair in field.to_str().ok()?.split(';') {
            let Some((name, value)) = pair.trim().split_once('=') else {
                continue;
            };
            if name == COOKIE && found.replace(value).is_some() {
                return None;
            }
        }
    }
    let token = found.filter(|v| cookie_octets(v))?;
    Some(Cow::Owned(format!("Bearer {token}")))
}

/// Whether `path` is a member of [`COOKIE_ROUTES`].
fn in_cookie_routes(path: &str) -> bool {
    COOKIE_ROUTES.iter().any(|route| {
        if route.ends_with('/') {
            path.starts_with(route)
        } else {
            path == *route
        }
    })
}

/// This module's routes. See [`super::dispatch::routes`] for why each set is
/// registered beside its own handlers.
pub(super) fn routes() -> Router<Arc<AppState>> {
    Router::new()
        // POST only: a GET that changed browser state would be reachable from
        // a link. ABOVE the body limit layer like every other route.
        .route("/auth/logout", post(logout).fallback(method_not_allowed))
}

/// Whether the request carries exactly one `X-Yadgar-Session` and it is `1`.
///
/// TWO FIELDS ARE NOT ONE: `HeaderMap::get` reads only the first, so a second
/// would ride on the first's value unchecked, the shape [`origin_ok`] refuses.
fn header_ok(headers: &HeaderMap) -> bool {
    let mut all = headers.get_all(HEADER).iter();
    matches!((all.next(), all.next()), (Some(v), None) if v == "1")
}

/// A login's `session` key, judged from the request alone: `None` to carry on,
/// or the 400 the caller must be sent.
///
/// **REQUEST-ONLY**, the property [`label_ok`] states: the answer depends on
/// the caller's own bytes and on no stored state, so a sharp 400 here leaks
/// nothing, and it is raised before `iam` is asked anything.
///
/// An ABSENT key is the base's login, unchanged. `true` needs the header.
/// Every other value, `false` and `null` included, is a 400: a key that is
/// present asks for something, and only one thing can be asked.
pub(super) fn refused(req: &Value, headers: &HeaderMap) -> Option<Response> {
    match req.get("session")? {
        Value::Bool(true) if header_ok(headers) => None,
        Value::Bool(true) => Some(text(
            StatusCode::BAD_REQUEST,
            r#"{"error":"a session login needs the header `X-Yadgar-Session: 1`"}"#,
        )),
        _ => Some(text(
            StatusCode::BAD_REQUEST,
            r#"{"error":"`session` is `true` or absent"}"#,
        )),
    }
}

/// Whether this login asked for a session. Meaningful only after [`refused`]
/// passed, which is what makes `true` the one value left.
fn asked(req: &Value) -> bool {
    req.get("session") == Some(&Value::Bool(true))
}

/// What a successful login's body starts from: the token, or under the opt-in
/// nothing, because the token rides the cookie and script never sees it
/// (ADR-1716 (1): "The token is left out of the body").
pub(super) fn shown(req: &Value, token: &str) -> Value {
    if asked(req) {
        json!({})
    } else {
        json!({ "token": token })
    }
}

/// The successful login's answer, with the cookie when the login asked for a
/// session, and the status its `Call` records.
///
/// **A TOKEN THAT CANNOT BE A COOKIE VALUE IS REFUSED, NEVER ESCAPED.** RFC
/// 6265 `cookie-octet` excludes space, `"`, `,`, `;` and `\`; a `;` in the
/// value would end it and start an attribute. Escaping would set a value that
/// is not the token. `iam` mints no such token, so this arm is the guard
/// against one that someday does, and it answers what every other failure on
/// this path answers. The token goes in no log line, here or anywhere.
pub(super) fn answer(req: &Value, token: &str, ok: Response) -> (Response, &'static str) {
    if !asked(req) {
        return (ok, "OK");
    }
    let Some(cookie) = cookie_octets(token)
        .then(|| HeaderValue::from_str(&format!("{COOKIE}={token}; {ATTRIBUTES}")).ok())
        .flatten()
    else {
        tracing::warn!("a minted token cannot be a cookie value; the session login is refused");
        return (login_failure(tonic::Code::Internal), "INTERNAL");
    };
    let mut ok = ok;
    ok.headers_mut().append(SET_COOKIE, cookie);
    (ok, "OK")
}

/// RFC 6265 §4.1.1 `cookie-octet`, for every byte, and at least one byte.
pub(super) fn cookie_octets(token: &str) -> bool {
    !token.is_empty()
        && token
            .bytes()
            .all(|b| matches!(b, 0x21 | 0x23..=0x2B | 0x2D..=0x3A | 0x3C..=0x5B | 0x5D..=0x7E))
}

/// Clear the session cookie (ADR-1716 (5); UQ7 (a), ADR-1713).
///
/// **IT REVOKES NOTHING AND READS NOTHING.** No `iam` call, no read of the
/// cookie and no read of the body: the answer is the same with or without a
/// cookie, so it says nothing about whether one was held. A revoke on logout
/// is a stage R gate (UQ7).
///
/// `guard` FIRST, as on every non-MCP route: the Origin check and a
/// `credential_limits` bucket under this route's own label, so logout never
/// spends login's budget. Then the header: without it a cross-site form could
/// sign a browser out.
pub(super) async fn logout(
    State(state): State<Arc<AppState>>,
    PeerAddr(peer): PeerAddr,
    headers: HeaderMap,
) -> Response {
    let limits = state.credential_limits;
    if let Some(refusal) = guard(&state, AUTH_LOGOUT, Kind::Write, limits, peer, &headers).await {
        return refusal;
    }
    // NO identity: logout attests nobody.
    let call = Call::start(SERVICE, AUTH_LOGOUT, Kind::Write, tel(crate::request_id()));
    if !header_ok(&headers) {
        call.fail("INVALID_ARGUMENT");
        return text(
            StatusCode::BAD_REQUEST,
            r#"{"error":"logout needs the header `X-Yadgar-Session: 1`"}"#,
        );
    }
    let clear = format!("{COOKIE}=; Max-Age=0; {ATTRIBUTES}");
    call.finish(Outcome {
        status: "OK",
        ..Default::default()
    });
    (StatusCode::NO_CONTENT, [(SET_COOKIE, clear)]).into_response()
}
