//! Web W2 follow-ups (yaadgaar 1413): the cookie gate decides on the REAL
//! request path and not on a D67 label, and the cookie value is in no log line
//! and no D67 record on `/admin/list-credentials`.

use std::sync::Arc;

use axum::extract::{OriginalUri, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::Router;
use tower::ServiceExt;

use super::cookie_scope::{cookie, gateway, request, send, LIST, LIST_BODY, SESSION, T};
use crate::admin::{Ask, Verb};
use crate::http::authority::authorise;
use crate::http::AppState;

/// A handler that carries an `admin/` label but is mounted wherever the test
/// puts it. A stand-in for "a future route calls `authorise` with a label under
/// `admin/`".
async fn mislabelled(
    State(state): State<Arc<AppState>>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
) -> Response {
    match authorise(
        &state,
        "admin/list-credentials",
        Verb::ListCredentials,
        Ask::plain(),
        &headers,
        uri.path(),
        "req-1".into(),
    )
    .await
    {
        Ok(_) => StatusCode::OK.into_response(),
        Err(refusal) => refusal.response,
    }
}

async fn hit(path: &str) -> (StatusCode, Vec<String>) {
    let (state, seen) = gateway(false).await;
    let app = Router::new()
        .route(path, post(mislabelled))
        .with_state(Arc::clone(&state));
    let c = cookie(T);
    let req = request(Method::POST, path, &[("cookie", &c), SESSION], LIST_BODY);
    let resp = app.oneshot(req).await.expect("the router answers");
    let asked = seen.0.lock().unwrap().clone();
    (resp.status(), asked)
}

/// The label says `admin/`; the route is not. The cookie must not be read.
#[tokio::test]
async fn a_label_under_admin_does_not_open_the_cookie_outside_admin() {
    let (status, asked) = hit("/other/probe").await;
    assert!(asked.is_empty(), "the cookie was read at /other: {asked:?}");
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

/// The control: the same handler mounted under `/admin/` reads the cookie, so
/// the zero above is the gate's and not a broken handler's.
#[tokio::test]
async fn the_same_handler_under_admin_reads_the_cookie() {
    let (_, asked) = hit("/admin/probe").await;
    assert_eq!(asked, vec![T.to_string()]);
}

#[derive(Clone, Default)]
struct Captured(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
impl std::io::Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Captured {
    type Writer = Self;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

#[derive(Clone, Default)]
struct Records(std::sync::Arc<std::sync::Mutex<Vec<String>>>);
impl yadgar_telemetry::record::Sink for Records {
    fn write_record(&self, line: &str) -> std::io::Result<()> {
        self.0.lock().unwrap().push(line.to_string());
        Ok(())
    }
}

/// Web W2 follow-up: the cookie's value reaches no log line and no D67 record
/// on `/admin/list-credentials`, on a served call and on a refused one.
/// Current-thread, so the thread-local captures see every call. The refused
/// call is a cookie WITHOUT the session header: it reaches attestation with no
/// credential and is 401.
#[tokio::test(flavor = "current_thread")]
async fn the_cookie_value_reaches_no_event_or_record_on_an_admin_route() {
    crate::test_logs::listen_for_logs();
    let records = Records::default();
    let _sink = yadgar_telemetry::record::set_sink(Arc::new(records.clone()));
    let captured = Captured::default();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(captured.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    tracing::callsite::rebuild_interest_cache();

    let c = cookie(T);
    let (state, seen) = gateway(false).await;
    let (served, _) = send(
        &state,
        request(Method::POST, LIST, &[("cookie", &c), SESSION], LIST_BODY),
    )
    .await;
    assert_eq!(served, StatusCode::OK);
    assert_eq!(seen.0.lock().unwrap().clone(), vec![T.to_string()]);
    let (state, _) = gateway(false).await;
    let (refused, _) = send(
        &state,
        request(Method::POST, LIST, &[("cookie", &c)], LIST_BODY),
    )
    .await;
    assert_eq!(refused, StatusCode::UNAUTHORIZED);

    let logs = String::from_utf8(captured.0.lock().unwrap().clone()).expect("utf8");
    assert!(!logs.is_empty(), "the capture saw nothing");
    assert!(!logs.contains(T), "the cookie reached a log line: {logs}");
    let records = records.0.lock().unwrap().join("\n");
    assert!(
        records.contains("admin/list-credentials"),
        "no record: {records}"
    );
    assert!(
        !records.contains(T),
        "the cookie reached a record: {records}"
    );
}
