//! The telemetry boundary (audit plan, "Telemetry boundary"; D72): no log
//! line, span field or `Call` record in the gateway carries an address.
//!
//! **THE BEHAVIOURAL TEST IS THE GATE.** It drives `/auth/login` and
//! `/auth/enrol` with the attributed address `198.51.100.7`, on a mint and on
//! a refusal, captures every tracing event at every level (TRACE included) and
//! every `Call` record, and finds that string in none of them. It also asserts
//! the address DID reach `iam`, so its absence from telemetry means something.
//!
//! **THE SOURCE WALK IS A TRIPWIRE, AND IT IS NOT VACUOUS.** It walks `src/`
//! and fails when one macro invocation, taken from its opening token to its
//! matching close bracket, names the address field or `attributed()`. It
//! proves its matcher on a multi-line fixture and that it walked a file.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use axum::http::StatusCode;

use super::auth_source::{au1, gateway, request, send, CLIENT, ENROL, LOGIN, PROXY};

/// The tokens that open a telemetry-bearing invocation.
const OPENERS: [&str; 9] = [
    "tracing::",
    "info!",
    "warn!",
    "error!",
    "debug!",
    "trace!",
    "tel(",
    "Call::",
    "Outcome {",
];

/// The names that must never reach one. Built at run time so this file's own
/// text does not match itself.
fn forbidden() -> [String; 2] {
    [["source", "_addr"].concat(), ["attributed", "()"].concat()]
}

/// `line` up to its `//` comment. A `//` right after `:` is a URL in a
/// string, not a comment: cutting there would unbalance the brackets.
fn code_of(line: &str) -> &str {
    let mut from = 0;
    while let Some(at) = line[from..].find("//") {
        let at = from + at;
        if !line[..at].ends_with(':') {
            return &line[..at];
        }
        from = at + 2;
    }
    line
}

/// Every invocation in `text` that opens with an [`OPENERS`] token and names
/// a [`forbidden`] word before its matching close bracket.
fn leaks(text: &str) -> Vec<String> {
    let text: String = text.lines().map(code_of).collect::<Vec<_>>().join("\n");
    let mut found = Vec::new();
    for opener in OPENERS {
        let mut from = 0;
        while let Some(at) = text[from..].find(opener) {
            let start = from + at;
            from = start + opener.len();
            if let Some(span) = invocation(&text[start..]) {
                if forbidden().iter().any(|word| span.contains(word.as_str())) {
                    found.push(span.to_string());
                }
            }
        }
    }
    found
}

/// The text from the start of `text` to the bracket that closes the first
/// one opened, or `None` when a `;` comes before any bracket (a `use` line).
fn invocation(text: &str) -> Option<&str> {
    let open = text.find(['(', '{', '['])?;
    if text[..open].contains(';') {
        return None;
    }
    let mut depth = 0usize;
    for (i, c) in text[open..].char_indices() {
        match c {
            '(' | '{' | '[' => depth += 1,
            ')' | '}' | ']' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&text[..open + i + 1]);
                }
            }
            _ => {}
        }
    }
    Some(text)
}

fn rust_files(dir: &Path, into: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read src") {
        let path = entry.expect("an entry").path();
        if path.is_dir() {
            rust_files(&path, into);
        } else if path.extension().is_some_and(|e| e == "rs") {
            into.push(path);
        }
    }
}

#[test]
fn the_matcher_finds_a_multi_line_leak() {
    let fixture = format!(
        "tracing::warn!(\n    {} = %a,\n    \"x\"\n)",
        forbidden()[0]
    );
    assert!(!leaks(&fixture).is_empty(), "the fixture must be caught");
    assert!(leaks("tracing::warn!(\n    rpc,\n    \"x\"\n)").is_empty());
    // A URL in a string is not a comment, so the brackets stay balanced.
    assert!(leaks("tracing::warn!(\"http://x\", rpc);\nlet a = x.source_addr;").is_empty());
}

#[test]
fn no_telemetry_invocation_in_src_names_the_address() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rust_files(&src, &mut files);
    let this = Path::new(file!())
        .file_name()
        .expect("this file's name")
        .to_owned();
    files.retain(|f| f.file_name() != Some(this.as_os_str()));
    assert!(files.len() > 1, "the walk found no source file");
    let mut found = Vec::new();
    for file in &files {
        let text = std::fs::read_to_string(file).expect("read a source file");
        for leak in leaks(&text) {
            found.push(format!("{}: {leak}", file.display()));
        }
    }
    assert!(found.is_empty(), "{}", found.join("\n---\n"));
}

/// A `MakeWriter` that keeps every formatted log line for the test to read.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("log buffer").extend_from_slice(buf);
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

/// Every D67 record this thread emits, one line each.
#[derive(Clone, Default)]
struct Records(Arc<Mutex<Vec<String>>>);

impl yadgar_telemetry::record::Sink for Records {
    fn write_record(&self, line: &str) -> std::io::Result<()> {
        self.0.lock().expect("record buffer").push(line.to_string());
        Ok(())
    }
}

/// Both credential routes, on a mint and on a refusal, leave the attributed
/// address in no tracing event and no `Call` record. Current-thread, so the
/// thread-local captures see every call.
#[tokio::test(flavor = "current_thread")]
async fn a_sign_in_leaves_the_address_in_no_event_and_no_record() {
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

    let (state, seen) = gateway(au1()).await;
    let xff = format!("203.0.113.9, {CLIENT}");
    for (refuse, want) in [(false, StatusCode::OK), (true, StatusCode::UNAUTHORIZED)] {
        seen.refuse
            .store(refuse, std::sync::atomic::Ordering::SeqCst);
        for (path, body) in [("/auth/login", LOGIN), ("/auth/enrol", ENROL)] {
            let status = send(&state, request(path, PROXY, &xff, body)).await;
            assert_eq!(status, want, "{path}, refuse {refuse}");
        }
    }
    let sent = Some(CLIENT.to_string());
    assert_eq!(
        *seen.logins.lock().unwrap(),
        vec![sent.clone(), sent.clone()]
    );
    assert_eq!(*seen.enrols.lock().unwrap(), vec![sent.clone(), sent]);

    let logs = String::from_utf8(captured.0.lock().expect("log buffer").clone()).expect("utf8");
    for line in ["login refused or failed", "enrolment refused or failed"] {
        assert!(logs.contains(line), "the refusal was logged: {logs}");
    }
    assert!(
        !logs.contains(CLIENT),
        "{CLIENT} reached a log line: {logs}"
    );
    let records = records.0.lock().expect("record buffer").join("\n");
    for endpoint in ["\"auth/login\"", "\"auth/enrol\""] {
        assert!(
            records.contains(endpoint),
            "the {endpoint} record was captured: {records}"
        );
    }
    assert!(
        !records.contains(CLIENT),
        "{CLIENT} reached a Call record: {records}"
    );
}
