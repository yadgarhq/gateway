//! `inputs` wires twelve same-typed transports, the cache transport, two
//! passwords and a token into `rotate::watch_set` by position. These tests give
//! every slot its own certificate, key and CA paths. A hop passed in another
//! hop's place, or dropped, then changes the ordered list of watched files
//! (yaadgaar #1302). `tests/assembly.rs` covers `rotate::watch_set` itself.

use std::path::{Path, PathBuf};

use yadgar_gateway::rotate::{Configuration, GatewayDocument};
use yadgar_gateway::upstream::{self, UpstreamTls};

use super::super::adr::Adr;
use super::super::audit::Audit;
use super::super::queue::Queue;
use super::super::recall::Recall;
use super::super::upstreams::Transports;
use super::super::wiki::Wiki;
use super::inputs;

/// One upstream with its own three paths, `/m/<name>/{ca,cert,key}.pem`.
fn tls(prefix: &'static str) -> UpstreamTls {
    let name = prefix.to_lowercase();
    let lookup = |key: &str| {
        let suffix = key.strip_prefix(prefix)?.strip_prefix('_')?;
        match suffix {
            "TLS_ENABLED" => Some("1".to_string()),
            "TLS_CA_FILE" => Some(format!("/m/{name}/ca.pem")),
            "TLS_CLIENT_CERT_FILE" => Some(format!("/m/{name}/cert.pem")),
            "TLS_CLIENT_KEY_FILE" => Some(format!("/m/{name}/key.pem")),
            _ => None,
        }
    };
    UpstreamTls::from_lookup(prefix, lookup)
        .expect("the lookup is valid")
        .expect("TLS is enabled")
}

/// The three paths `tls(prefix)` carries, in the order the watch set adds them.
fn paths(prefix: &str) -> Vec<PathBuf> {
    let name = prefix.to_lowercase();
    ["ca", "cert", "key"]
        .iter()
        .map(|f| PathBuf::from(format!("/m/{name}/{f}.pem")))
        .collect()
}

/// Which of the optional hops are configured.
#[derive(Clone, Copy)]
struct Optional {
    wiki: bool,
    queue: bool,
    audit: bool,
    adr: bool,
    recall: bool,
}

fn transports(on: Optional) -> Transports {
    Transports {
        task: Some(tls(upstream::TASK)),
        iam: Some(tls(upstream::IAM)),
        project: Some(tls(upstream::PROJECT)),
        tag: Some(tls(upstream::TAG)),
        memory: Some(tls(upstream::MEMORY)),
        wiki: on.wiki.then(|| Wiki {
            tls: Some(tls(upstream::WIKI)),
        }),
        queue: on
            .queue
            .then(|| Queue::with_tls(Some(tls(upstream::QUEUE)))),
        block: Some(tls(upstream::BLOCK)),
        agent_prompt: Some(tls(upstream::AGENT_PROMPT)),
        audit: on.audit.then(|| Audit {
            tls: Some(tls(upstream::AUDIT)),
        }),
        adr: on.adr.then(|| Adr {
            tls: Some(tls(upstream::ADR)),
        }),
        recall: on.recall.then(|| Recall {
            tls: Some(tls(upstream::RECALL)),
            handle_ttl: std::time::Duration::from_secs(3600),
            handle_max_bytes: 131_072,
        }),
    }
}

/// The ordered file list `inputs` returns. The cache password and the bootstrap
/// token are fixed paths; `valkey` switches the cache transport on.
fn watched(t: &Transports, valkey: bool) -> Vec<PathBuf> {
    let valkey_tls = valkey.then(|| tls("VALKEY"));
    let password = Some(("secret".to_string(), PathBuf::from("/m/cache-password")));
    let all = inputs(
        t,
        &None,
        &password,
        valkey_tls.as_ref(),
        Some(Path::new("/m/bootstrap-token")),
        &Configuration::mounted(),
        &GatewayDocument::mounted(),
    );
    all.watched().into_iter().map(Path::to_path_buf).collect()
}

/// Every hop configured: the list is each hop's three paths, in the order of
/// the `watch_set` arguments, then the cache hop, the cache password and the
/// bootstrap token. Swapping any two fields reorders it.
#[test]
fn every_slot_lands_in_its_own_position() {
    let all = Optional {
        wiki: true,
        queue: true,
        audit: true,
        adr: true,
        recall: true,
    };
    let got = watched(&transports(all), true);

    let order = [
        upstream::TASK,
        upstream::IAM,
        upstream::PROJECT,
        upstream::TAG,
        upstream::MEMORY,
        upstream::WIKI,
        upstream::QUEUE,
        upstream::BLOCK,
        upstream::AGENT_PROMPT,
        upstream::AUDIT,
        upstream::ADR,
        upstream::RECALL,
        "VALKEY",
    ];
    let mut want: Vec<PathBuf> = order.iter().flat_map(|p| paths(p)).collect();
    want.push(PathBuf::from("/m/cache-password"));
    want.push(PathBuf::from("/m/bootstrap-token"));
    assert_eq!(&got[..want.len()], want.as_slice());
}

/// Every combination of the five optional hops: a configured hop's paths are
/// watched, and an unconfigured hop's paths are not. A `None` where
/// `tls.wiki...and_then(..)` belongs turns the matching combinations red.
#[test]
fn each_optional_hop_is_watched_exactly_when_configured() {
    for bits in 0..32u8 {
        let on = Optional {
            wiki: bits & 1 != 0,
            queue: bits & 2 != 0,
            audit: bits & 4 != 0,
            adr: bits & 8 != 0,
            recall: bits & 16 != 0,
        };
        let got = watched(&transports(on), false);

        let mut order = vec![
            upstream::TASK,
            upstream::IAM,
            upstream::PROJECT,
            upstream::TAG,
            upstream::MEMORY,
        ];
        if on.wiki {
            order.push(upstream::WIKI);
        }
        if on.queue {
            order.push(upstream::QUEUE);
        }
        order.push(upstream::BLOCK);
        order.push(upstream::AGENT_PROMPT);
        if on.audit {
            order.push(upstream::AUDIT);
        }
        if on.adr {
            order.push(upstream::ADR);
        }
        if on.recall {
            order.push(upstream::RECALL);
        }
        let mut want: Vec<PathBuf> = order.iter().flat_map(|p| paths(p)).collect();
        want.push(PathBuf::from("/m/cache-password"));
        want.push(PathBuf::from("/m/bootstrap-token"));
        assert_eq!(
            &got[..want.len()],
            want.as_slice(),
            "wiki={} queue={} audit={} adr={} recall={}",
            on.wiki,
            on.queue,
            on.audit,
            on.adr,
            on.recall
        );
    }
}

/// A hop that is configured but dials in cleartext (`tls: None`) adds nothing.
#[test]
fn an_optional_hop_without_tls_adds_no_paths() {
    let mut t = transports(Optional {
        wiki: true,
        queue: true,
        audit: true,
        adr: true,
        recall: true,
    });
    t.wiki = Some(Wiki { tls: None });
    t.queue = Some(Queue::with_tls(None));
    t.audit = Some(Audit { tls: None });
    t.adr = Some(Adr { tls: None });
    t.recall = Some(Recall {
        tls: None,
        handle_ttl: std::time::Duration::from_secs(3600),
        handle_max_bytes: 131_072,
    });
    let got = watched(&t, false);
    let leaked: Vec<_> = [
        upstream::WIKI,
        upstream::QUEUE,
        upstream::AUDIT,
        upstream::ADR,
        upstream::RECALL,
    ]
    .iter()
    .flat_map(|p| paths(p))
    .filter(|p| got.contains(p))
    .collect();
    assert!(leaked.is_empty(), "{leaked:?}");
}
