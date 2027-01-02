//! WHICH FILES THIS DEPLOYMENT WATCHES — the half of the rotation watcher that
//! is this gateway's own.
//!
//! The watcher's behaviour is `yadgar-lifecycle`'s and is tested there, against
//! the atomic `..data` swap kubelet really performs: that a change ends the
//! watch, that an identical-bytes swap does not, that an unreadable mount is
//! survived, that the leaf rather than the issuer is what the gauge reports.
//! None of that is repeated here. What is here is the claim only this repository
//! can make: **a `gateway` configured this way reads exactly these files, so
//! exactly these files are watched.**
//!
//! **THE MUTANT THIS FILE EXISTS TO KILL.** The watch set used to be two chained
//! builder calls in `main.rs`, and no test in this repository spawned the binary
//! then — so deleting either compiled, passed the whole suite, and shipped a process
//! that would never notice that file rotating. The old `tests/tls_rotation.rs`
//! could not catch it: it rebuilt the same assembly by hand, so `main.rs` and
//! the test could disagree while both stayed green. Every case below goes
//! through [`yadgar_gateway::rotate::watch_set`] — the SAME function `main.rs`
//! calls — so an upstream deleted from that list turns this red.
//!
//! **THE BUNDLES ARE DIFFERENT AUTHORITIES ON PURPOSE.** One client leaf is
//! presented to every upstream, so the identity pair de-duplicates to a single
//! entry; if `task`, `iam` and `project` also shared a CA bundle, dropping any
//! upstream from the list would change nothing observable and the mutant above
//! would be equivalent rather than killed. One authority per upstream is what
//! makes it a real kill.
//!
//! CERTIFICATES ARE MINTED PER RUN, for the reason `tests/iam_tls.rs` gives: a
//! fixture key in the repository is a secret in the repository, and it expires on
//! a date nobody is watching.

use std::path::{Path, PathBuf};

use metrics_util::debugging::{DebugValue, DebuggingRecorder, Snapshotter};
use rcgen::{
    date_time_ymd, BasicConstraints, CertificateParams, CertifiedIssuer, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};

use yadgar_gateway::invalidate::Broker;
use yadgar_gateway::rotate::{
    self, Configuration, GatewayDocument, Presented, CERTIFICATE_NOT_AFTER,
    WATCHED_FILES_UNREADABLE,
};
use yadgar_gateway::upstream::{self, UpstreamTls};

/// The CLIENT leaf's expiry, and the only certificate expiry this process has.
const CLIENT_NOT_AFTER: i64 = 1_844_640_000; // 2028-06-15T00:00:00Z

/// One generation of the mount: the file names the chart writes, and their
/// contents.
type Generation = Vec<(String, String)>;

/// The whole mount this process reads: the fourteen CA bundles it verifies its
/// peers against (`task`, `iam`, `project`, `tag`, `memory`, `wiki`, `queue`,
/// `block`, `agent-prompt`, `audit`, `adr`, `recall`, NATS and Valkey),
/// and the ONE
/// client leaf it presents to every peer (ADR-0516).
///
/// **THERE IS NO SERVING CERTIFICATE HERE, and that is the shape rather than an
/// omission.** This gateway terminates no TLS — the edge leaf belongs to the
/// ingress in front of it (D71, D80) — so the client leaf is the only
/// certificate the process holds, and the only one the expiry gauge can speak
/// for.
///
/// `client.pem` holds the leaf FOLLOWED BY the authority that issued it, which
/// is the shape cert-manager writes.
fn generation() -> Generation {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ca_params.not_after = date_time_ymd(2037, 6, 15);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "yadgar-gateway assembly test authority");
    let ca = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();

    // A SECOND authority, so the CA bundles are not all byte-identical (a third,
    // fourth, fifth, sixth, seventh, eighth, ninth, tenth, eleventh, twelfth, thirteenth and fourteenth follow). Watching one and calling it every bundle would
    // otherwise pass every case in this file.
    let other_key = KeyPair::generate().unwrap();
    let mut other_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    other_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    other_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    other_params.not_after = date_time_ymd(2037, 6, 15);
    other_params.distinguished_name.push(
        DnType::CommonName,
        "yadgar-gateway assembly test authority 2",
    );
    let other = CertifiedIssuer::self_signed(other_params, other_key).unwrap();

    // A THIRD authority, for `project` (ledger 881), on the same argument the
    // second one carries: three byte-identical bundles would make dropping any
    // ONE upstream from the watch set an equivalent mutant, and the per-half
    // cases below exist precisely to kill that edit.
    let third_key = KeyPair::generate().unwrap();
    let mut third_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    third_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    third_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    third_params.not_after = date_time_ymd(2037, 6, 15);
    third_params.distinguished_name.push(
        DnType::CommonName,
        "yadgar-gateway assembly test authority 3",
    );
    let third = CertifiedIssuer::self_signed(third_params, third_key).unwrap();

    // A FOURTH authority, for the broker hop (B-N3, ADR-0852), on the same
    // argument: a `nats-ca.pem` byte-identical to another bundle would make
    // dropping the broker's TLS arm from the watch set an equivalent mutant.
    let fourth_key = KeyPair::generate().unwrap();
    let mut fourth_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    fourth_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    fourth_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    fourth_params.not_after = date_time_ymd(2037, 6, 15);
    fourth_params.distinguished_name.push(
        DnType::CommonName,
        "yadgar-gateway assembly test authority 4",
    );
    let fourth = CertifiedIssuer::self_signed(fourth_params, fourth_key).unwrap();

    // A FIFTH authority, for the cache hop (B-V3, ADR-0852), on the same
    // argument: a `valkey-ca.pem` byte-identical to another bundle would make
    // dropping the cache's TLS arm from the watch set an equivalent mutant.
    let fifth_key = KeyPair::generate().unwrap();
    let mut fifth_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    fifth_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    fifth_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    fifth_params.not_after = date_time_ymd(2037, 6, 15);
    fifth_params.distinguished_name.push(
        DnType::CommonName,
        "yadgar-gateway assembly test authority 5",
    );
    let fifth = CertifiedIssuer::self_signed(fifth_params, fifth_key).unwrap();

    // A SIXTH authority, for `tag` (tag S8), on the same argument: a
    // `tag-ca.pem` byte-identical to another bundle would make dropping the tag
    // hop from the watch set an equivalent mutant.
    let sixth_key = KeyPair::generate().unwrap();
    let mut sixth_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    sixth_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    sixth_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    sixth_params.not_after = date_time_ymd(2037, 6, 15);
    sixth_params.distinguished_name.push(
        DnType::CommonName,
        "yadgar-gateway assembly test authority 6",
    );
    let sixth = CertifiedIssuer::self_signed(sixth_params, sixth_key).unwrap();

    // A SEVENTH authority, for `memory` (memory M6), on `tag`'s argument: a
    // `memory-ca.pem` byte-identical to another bundle would make dropping the
    // memory hop from the watch set an equivalent mutant.
    let seventh_key = KeyPair::generate().unwrap();
    let mut seventh_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    seventh_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    seventh_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    seventh_params.not_after = date_time_ymd(2037, 6, 15);
    seventh_params.distinguished_name.push(
        DnType::CommonName,
        "yadgar-gateway assembly test authority 7",
    );
    let seventh = CertifiedIssuer::self_signed(seventh_params, seventh_key).unwrap();

    // AN EIGHTH authority, for `wiki` (wiki W6), on `memory`'s argument.
    let eighth_key = KeyPair::generate().unwrap();
    let mut eighth_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    eighth_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    eighth_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    eighth_params.not_after = date_time_ymd(2037, 6, 15);
    eighth_params.distinguished_name.push(
        DnType::CommonName,
        "yadgar-gateway assembly test authority 8",
    );
    let eighth = CertifiedIssuer::self_signed(eighth_params, eighth_key).unwrap();

    // A NINTH authority, for `queue` (queue QU8), on `wiki`'s argument.
    let ninth_key = KeyPair::generate().unwrap();
    let mut ninth_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ninth_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ninth_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ninth_params.not_after = date_time_ymd(2037, 6, 15);
    ninth_params.distinguished_name.push(
        DnType::CommonName,
        "yadgar-gateway assembly test authority 9",
    );
    let ninth = CertifiedIssuer::self_signed(ninth_params, ninth_key).unwrap();

    // A TENTH authority, for `block` (block B6), on `memory`'s argument.
    let tenth_key = KeyPair::generate().unwrap();
    let mut tenth_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    tenth_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    tenth_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    tenth_params.not_after = date_time_ymd(2037, 6, 15);
    tenth_params.distinguished_name.push(
        DnType::CommonName,
        "yadgar-gateway assembly test authority 10",
    );
    let tenth = CertifiedIssuer::self_signed(tenth_params, tenth_key).unwrap();

    // AN ELEVENTH authority, for `agent-prompt` (agent-prompt AP6), on
    // `memory`'s argument.
    let eleventh_key = KeyPair::generate().unwrap();
    let mut eleventh_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    eleventh_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    eleventh_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    eleventh_params.not_after = date_time_ymd(2037, 6, 15);
    eleventh_params.distinguished_name.push(
        DnType::CommonName,
        "yadgar-gateway assembly test authority 11",
    );
    let eleventh = CertifiedIssuer::self_signed(eleventh_params, eleventh_key).unwrap();

    // A TWELFTH authority, for `audit` (audit AU10), on `memory`'s argument.
    let twelfth_key = KeyPair::generate().unwrap();
    let mut twelfth_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    twelfth_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    twelfth_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    twelfth_params.not_after = date_time_ymd(2037, 6, 15);
    twelfth_params.distinguished_name.push(
        DnType::CommonName,
        "yadgar-gateway assembly test authority 12",
    );
    let twelfth = CertifiedIssuer::self_signed(twelfth_params, twelfth_key).unwrap();

    // A THIRTEENTH authority, for `adr` (adr S7), on `memory`'s argument.
    let thirteenth_key = KeyPair::generate().unwrap();
    let mut thirteenth_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    thirteenth_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    thirteenth_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    thirteenth_params.not_after = date_time_ymd(2037, 6, 15);
    thirteenth_params.distinguished_name.push(
        DnType::CommonName,
        "yadgar-gateway assembly test authority 13",
    );
    let thirteenth = CertifiedIssuer::self_signed(thirteenth_params, thirteenth_key).unwrap();

    // A FOURTEENTH authority, for `recall` (recall R5), on `memory`'s argument.
    let fourteenth_key = KeyPair::generate().unwrap();
    let mut fourteenth_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    fourteenth_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    fourteenth_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    fourteenth_params.not_after = date_time_ymd(2037, 6, 15);
    fourteenth_params.distinguished_name.push(
        DnType::CommonName,
        "yadgar-gateway assembly test authority 14",
    );
    let fourteenth = CertifiedIssuer::self_signed(fourteenth_params, fourteenth_key).unwrap();

    // THE CLIENT LEAF, issued for `client auth` rather than `server auth`
    // (ADR-0516): a peer verifying a client chain refuses a leaf naming the
    // wrong purpose even though it trusts the issuer perfectly well.
    let client_key = KeyPair::generate().unwrap();
    let mut client_params = CertificateParams::new(vec!["gateway-caller".to_string()]).unwrap();
    client_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    client_params.not_after = date_time_ymd(2028, 6, 15);
    client_params
        .distinguished_name
        .push(DnType::CommonName, "gateway-caller");
    let client_leaf = client_params.signed_by(&client_key, &ca).unwrap();

    vec![
        ("task-ca.pem".to_string(), ca.pem()),
        ("iam-ca.pem".to_string(), other.pem()),
        ("project-ca.pem".to_string(), third.pem()),
        ("tag-ca.pem".to_string(), sixth.pem()),
        ("memory-ca.pem".to_string(), seventh.pem()),
        ("wiki-ca.pem".to_string(), eighth.pem()),
        ("queue-ca.pem".to_string(), ninth.pem()),
        ("block-ca.pem".to_string(), tenth.pem()),
        ("agent-prompt-ca.pem".to_string(), eleventh.pem()),
        ("audit-ca.pem".to_string(), twelfth.pem()),
        ("adr-ca.pem".to_string(), thirteenth.pem()),
        ("recall-ca.pem".to_string(), fourteenth.pem()),
        ("nats-ca.pem".to_string(), fourth.pem()),
        ("valkey-ca.pem".to_string(), fifth.pem()),
        (
            "client.pem".to_string(),
            format!("{}{}", client_leaf.pem(), ca.pem()),
        ),
        ("client-key.pem".to_string(), client_key.serialize_pem()),
        // THE TWO PASSWORDS, which are not certificates and are watched on
        // exactly the same ground: this process read each of them once at boot
        // and holds the VALUE for its whole life, so a rotated file reaches it
        // through nothing but a restart. The trailing newline is the shape
        // `kubectl create secret --from-file` really writes.
        (
            "nats-password".to_string(),
            "sentinel-of-the-broker-password\n".to_string(),
        ),
        (
            "valkey-password".to_string(),
            "sentinel-of-the-cache-password\n".to_string(),
        ),
        // AND D73'S BOOTSTRAP TOKEN (ADR-0492), on the same ground as the two
        // above and with one addition of its own: `main.rs` keeps only the
        // DIGEST, so a rotated file is even less visible from inside the process
        // than a password held verbatim would be.
        (
            "admin-bootstrap-token".to_string(),
            "sentinel-of-the-bootstrap-token\n".to_string(),
        ),
    ]
}

/// A directory shaped the way kubelet shapes a mounted Secret.
///
/// ```text
///   <root>/..1234-5678/client.pem
///   <root>/..data      -> ..1234-5678
///   <root>/client.pem  -> ..data/client.pem
/// ```
///
/// The service is handed `<root>/client.pem` and never learns any of the rest,
/// which is exactly what the chart does: a DIRECTORY mount, never `subPath`,
/// because a `subPath` mount is a one-time copy kubelet never refreshes. The
/// shape is kept here even though nothing below rotates the mount, so that what
/// the configuration names is a symlink through `..data` — the path shape the
/// deployed process actually holds.
struct Mount {
    root: PathBuf,
}

impl Mount {
    fn new(files: &Generation) -> Self {
        let root = std::env::temp_dir().join(format!("yadgar-gateway-assembly-{}", unique()));
        std::fs::create_dir(&root).unwrap();
        let generation = root.join(format!("..{}", unique()));
        std::fs::create_dir(&generation).unwrap();
        for (name, contents) in files {
            std::fs::write(generation.join(name), contents).unwrap();
        }
        std::os::unix::fs::symlink(generation.file_name().unwrap(), root.join("..data")).unwrap();
        for (name, _) in files {
            std::os::unix::fs::symlink(Path::new("..data").join(name), root.join(name)).unwrap();
        }
        Self { root }
    }

    /// The path the SERVICE is given — a symlink through `..data`.
    fn path(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }
}

impl Drop for Mount {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// One reading of the clock per PROCESS, so two runs the OS gave the same
/// recycled pid do not name the same files. It varies per run and never
/// within one, which is what leaves [`unique`] with exactly one varying part.
fn run_id() -> u128 {
    static RUN: std::sync::OnceLock<u128> = std::sync::OnceLock::new();
    *RUN.get_or_init(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    })
}

/// A name no other case in this run can collide with.
///
/// **THE CLOCK IS NOT A UNIQUENESS SOURCE ACROSS THREADS** (ledger 629/706).
/// Two concurrent calls used to be able to read the same nanosecond and
/// return the same name, and whichever `Mount`'s `Drop` ran first then
/// deleted a directory a sibling test was still reading. The counter is the
/// ONLY part that varies within a run, which is what makes two names differ
/// BY CONSTRUCTION rather than by chance.
fn unique() -> String {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    format!(
        "{}-{}-{}",
        std::process::id(),
        run_id(),
        SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    )
}

/// THE SEQUENTIAL PROPERTY, and it is a mutation guard rather than a
/// reproduction — stated plainly because the distinction was measured
/// (ledger 707). It PASSES against the clock-based name this change
/// replaces: same-thread readings advance by tens of nanoseconds and never
/// repeat, so a sequential assertion cannot see the defect.
#[test]
fn two_temporary_names_are_never_the_same_name() {
    assert_ne!(unique(), unique());

    let many: std::collections::HashSet<String> = (0..1000).map(|_| unique()).collect();
    assert_eq!(many.len(), 1000, "1000 names must be 1000 distinct names");
}

/// THE CONCURRENT PROPERTY, which is the one that reproduces ledger 706.
/// Cross-thread readings of `SystemTime::now()` repeat constantly; same-thread
/// ones do not, which is why only a threaded assertion can see it.
#[test]
fn concurrent_names_are_all_distinct() {
    const THREADS: usize = 16;
    const PER_THREAD: usize = 2000;

    let start = std::sync::Arc::new(std::sync::Barrier::new(THREADS));
    let handles: Vec<_> = (0..THREADS)
        .map(|_| {
            let start = std::sync::Arc::clone(&start);
            std::thread::spawn(move || {
                start.wait();
                (0..PER_THREAD).map(|_| unique()).collect::<Vec<_>>()
            })
        })
        .collect();

    let all: Vec<String> = handles
        .into_iter()
        .flat_map(|h| h.join().unwrap())
        .collect();
    let distinct: std::collections::HashSet<&String> = all.iter().collect();
    assert_eq!(
        distinct.len(),
        THREADS * PER_THREAD,
        "{} of {} names collided across {THREADS} threads",
        THREADS * PER_THREAD - distinct.len(),
        THREADS * PER_THREAD
    );
}

/// The mounted document `yadgarhq/config` renders into the `shared` ConfigMap
/// (step 2a) — under its OWN root, never [`Mount`]'s, because the two
/// ConfigMaps land in separate directories in the real deployment and nothing
/// here should suggest otherwise.
fn configuration(body: &str) -> Configuration {
    let root = std::env::temp_dir().join(format!("yadgar-gateway-assembly-config-{}", unique()));
    std::fs::create_dir_all(root.join("shared")).unwrap();
    std::fs::write(root.join("shared").join("shared.yaml"), body).unwrap();
    Configuration::under(root)
}

/// The same shape as [`configuration`], for `gateway.yaml` — this service's OWN
/// document, distinct from `shared.yaml` and mounted from a separate ConfigMap
/// under a separate directory in the real deployment.
fn gateway_config(body: &str) -> GatewayDocument {
    let root = std::env::temp_dir().join(format!(
        "yadgar-gateway-assembly-gateway-config-{}",
        unique()
    ));
    std::fs::create_dir_all(root.join("gateway")).unwrap();
    std::fs::write(root.join("gateway").join("gateway.yaml"), body).unwrap();
    GatewayDocument::under(root)
}

/// The body every case in this file passes to [`gateway_config`], naming a
/// deliberately odd interval so a test asserting against it can never be
/// satisfied by a compiled-in number.
const GATEWAY_CONFIG_BODY: &str = "toolsPoll:\n  intervalSeconds: 437\n";

/// How one upstream is verified, and who this gateway says it is on that hop.
///
/// **THE SAME CLIENT LEAF FOR EVERY PEER**, which is what the chart mounts: one
/// `gateway-client-tls`, fourteen peers.
///
/// **Built from the configuration rather than from paths spelled out here.** A
/// helper naming four paths would prove only that the watcher watches what it is
/// handed; going through `from_lookup` proves that a deployment's CONFIGURATION
/// puts them there, which is the half that can silently be wrong.
fn upstream_tls(mount: &Mount, prefix: &'static str, ca: &str) -> UpstreamTls {
    let vars = [
        (format!("{prefix}_TLS_ENABLED"), "1".to_string()),
        (
            format!("{prefix}_TLS_CA_FILE"),
            mount.path(ca).display().to_string(),
        ),
        (
            format!("{prefix}_TLS_CLIENT_CERT_FILE"),
            mount.path("client.pem").display().to_string(),
        ),
        (
            format!("{prefix}_TLS_CLIENT_KEY_FILE"),
            mount.path("client-key.pem").display().to_string(),
        ),
    ];
    UpstreamTls::from_lookup(prefix, move |k| {
        vars.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone())
    })
    .expect("a complete configuration")
    .expect("the flag is set")
}

/// Where the broker is and what this gateway presents to it.
///
/// **Built from the configuration rather than from a path spelled out here**,
/// for the reason [`upstream_tls`] gives: going through `Broker::from_lookup`
/// proves that a deployment's CONFIGURATION puts the password file where the
/// watch set then finds it. `Broker` keeps the path beside the value precisely
/// so the set can be built from the resolved credential and never by reading
/// the environment a second time — a second reading could name a different file
/// from the one actually opened.
fn broker(mount: &Mount) -> Broker {
    let vars = [
        ("NATS_URL".to_string(), "nats://nats:4222".to_string()),
        ("NATS_TLS_ENABLED".to_string(), "0".to_string()),
        ("NATS_USER".to_string(), "gateway".to_string()),
        (
            "NATS_PASSWORD_FILE".to_string(),
            mount.path("nats-password").display().to_string(),
        ),
    ];
    Broker::from_lookup(move |k| vars.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone()))
        .expect("a complete configuration")
        .expect("the broker is configured")
}

/// The same broker with TLS on (B-N3, ADR-0852): its own CA bundle, and the
/// SAME client leaf the gRPC hops present — the chart points
/// `NATS_TLS_CLIENT_*` at the one `client-cert` mount.
///
/// **THESE FILES ARE READ INSIDE `async-nats`, on every dial**, so the
/// `boot-reads-watched` gate, which scans `src/` for reads, cannot see them. This
/// helper and the case that uses it are what hold them in the watch set.
fn tls_broker(mount: &Mount) -> Broker {
    let vars = [
        ("NATS_URL".to_string(), "nats://nats:4222".to_string()),
        ("NATS_TLS_ENABLED".to_string(), "1".to_string()),
        (
            "NATS_TLS_CA_FILE".to_string(),
            mount.path("nats-ca.pem").display().to_string(),
        ),
        (
            "NATS_TLS_CLIENT_CERT_FILE".to_string(),
            mount.path("client.pem").display().to_string(),
        ),
        (
            "NATS_TLS_CLIENT_KEY_FILE".to_string(),
            mount.path("client-key.pem").display().to_string(),
        ),
        ("NATS_USER".to_string(), "gateway".to_string()),
        (
            "NATS_PASSWORD_FILE".to_string(),
            mount.path("nats-password").display().to_string(),
        ),
    ];
    Broker::from_lookup(move |k| vars.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone()))
        .expect("a complete TLS configuration")
        .expect("the broker is configured")
}

/// THE BROKER HOP WATCHES ITS BUNDLE AND THE IDENTITY IT PRESENTS (B-N3), with
/// every gRPC hop in cleartext — the B-N4.2 shape, where NATS is the first hop
/// to turn TLS on.
///
/// Delete the TLS arm from `impl Material for Broker` and this goes red: the
/// bundle and the pair are read by `async-nats` on every dial, and a rotation
/// of any of them must end this process the way a rotated upstream bundle does.
/// The client certificate is recorded as `Presented::Client`, so the expiry
/// gauge speaks for it even when no gRPC hop presents it.
#[test]
fn the_broker_hop_watches_its_bundle_and_the_identity_it_presents() {
    let mount = Mount::new(&generation());
    let broker = tls_broker(&mount);
    let config = configuration("tlsRotation:\n  pollSeconds: 17\n  splayMaxSeconds: 941\n");
    let gw_config = gateway_config(GATEWAY_CONFIG_BODY);
    let inputs = rotate::watch_set(
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        Some(&broker),
        None,
        None,
        None,
        &config,
        &gw_config,
    );

    assert_eq!(
        inputs.watched(),
        vec![
            mount.path("nats-password").as_path(),
            mount.path("nats-ca.pem").as_path(),
            mount.path("client.pem").as_path(),
            mount.path("client-key.pem").as_path(),
            config.path(),
            gw_config.path(),
        ],
        "the broker's password, its CA bundle and the client pair it presents"
    );
    assert_eq!(inputs.not_after(Presented::Client), Some(CLIENT_NOT_AFTER));

    // AND THE SHARED LEAF IS STILL HASHED ONCE when a gRPC hop presents it too.
    let task = upstream_tls(&mount, upstream::TASK, "task-ca.pem");
    assert_eq!(
        rotate::watch_set(
            Some(&task),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(&broker),
            None,
            None,
            None,
            &config,
            &gw_config
        )
        .watched(),
        vec![
            mount.path("task-ca.pem").as_path(),
            mount.path("client.pem").as_path(),
            mount.path("client-key.pem").as_path(),
            mount.path("nats-password").as_path(),
            mount.path("nats-ca.pem").as_path(),
            config.path(),
            gw_config.path(),
        ],
        "one client leaf, presented to a gRPC hop and to the broker, is one member"
    );
}

/// THE CACHE HOP WATCHES ITS BUNDLE AND THE IDENTITY IT PRESENTS (B-V3), with
/// every other hop in cleartext — the B-V4.2 shape, where valkey is the first
/// hop to turn TLS on.
///
/// Delete the `valkey` argument from `rotate::watch_set`'s call in
/// `boot::wiring` (or from the array inside it) and this goes red: `redis`
/// re-reads neither file after boot, so a rotation of either must end this
/// process the way a rotated upstream bundle does, and only this set is what
/// makes that happen. `valkey-ca.pem` is its own authority (the fifth), so
/// dropping it from the set is not an equivalent mutant of dropping any other
/// member.
#[test]
fn the_cache_hop_watches_its_bundle_and_the_identity_it_presents() {
    let mount = Mount::new(&generation());
    let valkey = upstream_tls(&mount, "VALKEY", "valkey-ca.pem");
    let config = configuration("tlsRotation:\n  pollSeconds: 17\n  splayMaxSeconds: 941\n");
    let gw_config = gateway_config(GATEWAY_CONFIG_BODY);
    let inputs = rotate::watch_set(
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        Some(&valkey),
        None,
        None,
        &config,
        &gw_config,
    );

    assert_eq!(
        inputs.watched(),
        vec![
            mount.path("valkey-ca.pem").as_path(),
            mount.path("client.pem").as_path(),
            mount.path("client-key.pem").as_path(),
            config.path(),
            gw_config.path(),
        ],
        "the cache's CA bundle and the client pair it presents"
    );
    assert_eq!(inputs.not_after(Presented::Client), Some(CLIENT_NOT_AFTER));
}

/// EVERY FILE THE CACHE LIBRARY READS AT BOOT IS WATCHED (yaadgaar 274).
///
/// The cache hop's files are read inside `yadgar_cache::tls`, not in this
/// repository, so the `boot-reads-watched` gate sees no read to mark here. The
/// library names what it reads in `yadgar_cache::tls::watched_files`, and
/// `rotate::watch_set` folds that list in. This case calls the LIBRARY'S
/// function by its full path, so the `tls` the watch set folds is held to be
/// `yadgar_cache`'s and not a local module of the same name, which the gate's
/// regex cannot tell apart.
#[test]
fn every_file_the_cache_library_reads_at_boot_is_watched() {
    let mount = Mount::new(&generation());
    let valkey = upstream_tls(&mount, "VALKEY", "valkey-ca.pem");
    let config = configuration("tlsRotation:\n  pollSeconds: 17\n  splayMaxSeconds: 941\n");
    let gw_config = gateway_config(GATEWAY_CONFIG_BODY);
    let inputs = rotate::watch_set(
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        Some(&valkey),
        None,
        None,
        &config,
        &gw_config,
    );

    let read = yadgar_cache::tls::watched_files(
        valkey.ca_file(),
        valkey
            .client_certificate_file()
            .zip(valkey.client_key_file()),
    );
    assert_eq!(
        read,
        vec![
            mount.path("valkey-ca.pem").as_path(),
            mount.path("client.pem").as_path(),
            mount.path("client-key.pem").as_path(),
        ],
        "the library reads the CA bundle and the client pair"
    );
    let watched = inputs.watched();
    for path in read {
        assert!(
            watched.contains(&path),
            "{} is read by yadgar_cache::tls and not watched",
            path.display()
        );
    }
}

/// EVERY FILE THE CONFIGURATION NAMED IS IN THE WATCH SET, IN ORDER, AND NOTHING
/// ELSE.
///
/// This is the assertion the whole lift was for. Delete ANY member from the list
/// in `rotate::watch_set` and this case goes red; before the lift the equivalent
/// edit in `main.rs` was a mutant nothing killed.
///
/// **THE TWO PASSWORDS ARE MEMBERS, and they are the half this service was
/// missing.** Neither is transport and neither is a certificate. Each is a file
/// this process reads once at boot and then holds as a VALUE for the life of the
/// process — the cache password baked into `Limiter`, the broker password baked
/// into the `async-nats` client — and each is mounted as a DIRECTORY by the
/// chart precisely so it can rotate. ADR-0523's rule is about provenance rather
/// than payload, so both are watched exactly as the bundles are. `iam` has
/// watched its broker password since the set was lifted; this gateway watched
/// neither of its own.
///
/// **THE ORDER IS THE FOLD'S.** `task`'s bundle, then the shared identity pair
/// in the position it first appeared, then the bundles of `iam`, `project` and
/// `tag`, then the broker password, then the cache's bundle and password, then the
/// bootstrap token, then the two mounted configuration documents last — which
/// is what one client leaf presented to every peer, plus the credentials, plus
/// the shared document every service now mounts (step 2a), looks like once
/// de-duplicated.
#[test]
fn the_watch_set_holds_every_file_this_deployment_configured() {
    let mount = Mount::new(&generation());
    let task = upstream_tls(&mount, upstream::TASK, "task-ca.pem");
    let iam = upstream_tls(&mount, upstream::IAM, "iam-ca.pem");
    let project = upstream_tls(&mount, upstream::PROJECT, "project-ca.pem");
    let tag = upstream_tls(&mount, upstream::TAG, "tag-ca.pem");
    let memory = upstream_tls(&mount, upstream::MEMORY, "memory-ca.pem");
    let wiki = upstream_tls(&mount, upstream::WIKI, "wiki-ca.pem");
    let queue = upstream_tls(&mount, upstream::QUEUE, "queue-ca.pem");
    let block = upstream_tls(&mount, upstream::BLOCK, "block-ca.pem");
    let agent_prompt = upstream_tls(&mount, upstream::AGENT_PROMPT, "agent-prompt-ca.pem");
    let audit = upstream_tls(&mount, upstream::AUDIT, "audit-ca.pem");
    let adr = upstream_tls(&mount, upstream::ADR, "adr-ca.pem");
    let recall = upstream_tls(&mount, upstream::RECALL, "recall-ca.pem");
    let broker = broker(&mount);
    let valkey = upstream_tls(&mount, "VALKEY", "valkey-ca.pem");
    let cache_password = mount.path("valkey-password");
    let bootstrap_token = mount.path("admin-bootstrap-token");
    let config = configuration("tlsRotation:\n  pollSeconds: 17\n  splayMaxSeconds: 941\n");
    let gw_config = gateway_config(GATEWAY_CONFIG_BODY);

    assert_eq!(
        rotate::watch_set(
            Some(&task),
            Some(&iam),
            Some(&project),
            Some(&tag),
            Some(&memory),
            Some(&wiki),
            Some(&queue),
            Some(&block),
            Some(&agent_prompt),
            Some(&audit),
            Some(&adr),
            Some(&recall),
            Some(&broker),
            Some(&valkey),
            Some(&cache_password),
            Some(&bootstrap_token),
            &config,
            &gw_config
        )
        .watched(),
        vec![
            mount.path("task-ca.pem").as_path(),
            mount.path("client.pem").as_path(),
            mount.path("client-key.pem").as_path(),
            mount.path("iam-ca.pem").as_path(),
            mount.path("project-ca.pem").as_path(),
            mount.path("tag-ca.pem").as_path(),
            mount.path("memory-ca.pem").as_path(),
            mount.path("wiki-ca.pem").as_path(),
            mount.path("queue-ca.pem").as_path(),
            mount.path("block-ca.pem").as_path(),
            mount.path("agent-prompt-ca.pem").as_path(),
            mount.path("audit-ca.pem").as_path(),
            mount.path("adr-ca.pem").as_path(),
            mount.path("recall-ca.pem").as_path(),
            mount.path("nats-password").as_path(),
            // THE SHARED CLIENT PAIR DEDUPLICATES AGAIN HERE: `valkey`'s own
            // pair is the same two paths `task` already contributed, so only
            // its CA bundle is new.
            mount.path("valkey-ca.pem").as_path(),
            mount.path("valkey-password").as_path(),
            mount.path("admin-bootstrap-token").as_path(),
            config.path(),
            gw_config.path(),
        ],
        "a fully configured `gateway` reads twenty files at boot: a bundle per upstream — three \
         of them since ledger 881 added `project`, a fourth since B-V3 added the cache, a fifth \
         since tag S8 added `tag`, a sixth since memory M6 added `memory`, a seventh since wiki \
         W6 added `wiki`, an eighth since queue QU8 added `queue`, a ninth since block B6 added \
         `block`, a tenth since agent-prompt AP6 added `agent-prompt`, an eleventh since audit \
         AU10 added `audit`, a twelfth since adr S7 added `adr`, a thirteenth since recall R5 \
         added `recall` — the \
         one client identity it presents to all of them (ADR-0516), the broker password (D72), \
         the cache password (D74), D73's administrative bootstrap token (ADR-0492), the shared \
         configuration document every service watches (step 2a), and this service's OWN \
         document"
    );
}

/// THE CLIENT CERTIFICATE IS THE ONE THE GAUGE SPEAKS FOR, and it is recorded as
/// a certificate rather than merely watched.
///
/// A file can be in the watch set without being the leaf the gauge reports —
/// `File::read` puts it there and records no certificate — so this asserts the
/// second half rather than assuming it follows from the first.
///
/// **AND THERE IS NO SERVING LEAF.** This process terminates no TLS, so a
/// `Presented::Serving` that was ever `Some` here would mean an implementation
/// had labelled the client leaf as the thing this gateway serves.
#[test]
fn the_client_certificate_is_the_one_the_gauge_speaks_for() {
    let mount = Mount::new(&generation());
    let task = upstream_tls(&mount, upstream::TASK, "task-ca.pem");
    let iam = upstream_tls(&mount, upstream::IAM, "iam-ca.pem");
    let project = upstream_tls(&mount, upstream::PROJECT, "project-ca.pem");
    let broker = broker(&mount);
    let cache_password = mount.path("valkey-password");
    let bootstrap_token = mount.path("admin-bootstrap-token");
    let config = configuration("tlsRotation:\n  pollSeconds: 17\n  splayMaxSeconds: 941\n");
    let gw_config = gateway_config(GATEWAY_CONFIG_BODY);
    let inputs = rotate::watch_set(
        Some(&task),
        Some(&iam),
        Some(&project),
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        Some(&broker),
        None,
        Some(&cache_password),
        Some(&bootstrap_token),
        &config,
        &gw_config,
    );

    assert_eq!(inputs.not_after(Presented::Client), Some(CLIENT_NOT_AFTER));
    assert_eq!(
        inputs.not_after(Presented::Serving),
        None,
        "the edge leaf belongs to the ingress in front of this process (D71, D80)"
    );
}

/// EACH MEMBER CONTRIBUTES ON ITS OWN, AND THE SHARED LEAF IS COUNTED ONCE.
///
/// It also pins the cleartext default: with nothing else configured this process
/// watches only the mounted configuration document (step 2a) — never nothing,
/// now that every service mounts `shared.yaml` unconditionally — and
/// `rotate::watch` idles until an operator edits that file. `iam` differs — its
/// enrolment CA (D73) is watched too, and its chart ships a default for it.
///
/// **AN ABSENT CREDENTIAL CONTRIBUTES NOTHING RATHER THAN A MISSING FILE**, and
/// the last case below is the one that says so. Both passwords are SET in the
/// deployment running today — the chart sets `rateLimit.passwordSecret` by
/// default and points `nats.url` at a broker whose authorization block declares
/// a `gateway` user — so this is the off-reference shape rather than the
/// reference one (D80). It still has to hold: an implementation that watched a
/// path it had not actually read would put every open-broker gateway permanently
/// above zero on `yadgar_rotation_watched_files_unreadable`, which is a gauge an
/// operator is meant to be able to read as a fault.
#[test]
fn each_configured_half_contributes_on_its_own() {
    let mount = Mount::new(&generation());
    let config = configuration("tlsRotation:\n  pollSeconds: 17\n  splayMaxSeconds: 941\n");
    let gw_config = gateway_config(GATEWAY_CONFIG_BODY);

    assert_eq!(
        rotate::watch_set(
            None, None, None, None, None, None, None, None, None, None, None, None, None, None,
            None, None, &config, &gw_config
        )
        .watched(),
        vec![config.path(), gw_config.path()],
        "with every upstream cleartext and no password or token configured, the two mounted \
         configuration documents are the only thing watched — both are unconditional, unlike \
         everything either side of them"
    );

    let task = upstream_tls(&mount, upstream::TASK, "task-ca.pem");
    assert_eq!(
        rotate::watch_set(
            Some(&task),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            &config,
            &gw_config
        )
        .watched(),
        vec![
            mount.path("task-ca.pem").as_path(),
            mount.path("client.pem").as_path(),
            mount.path("client-key.pem").as_path(),
            config.path(),
            gw_config.path(),
        ],
        "one upstream: its bundle, plus the identity pair, plus both mounted documents"
    );

    let iam = upstream_tls(&mount, upstream::IAM, "iam-ca.pem");
    assert_eq!(
        rotate::watch_set(
            None,
            Some(&iam),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            &config,
            &gw_config
        )
        .watched(),
        vec![
            mount.path("iam-ca.pem").as_path(),
            mount.path("client.pem").as_path(),
            mount.path("client-key.pem").as_path(),
            config.path(),
            gw_config.path(),
        ],
        "`iam` on its own names a DIFFERENT bundle from `task`, which is what makes \
         dropping either from the list observable"
    );

    // AN ENCRYPTED HOP WITH NO IDENTITY — the state a cut-over passes through,
    // and the default shipped today.
    let vars = [
        ("TASK_TLS_ENABLED".to_string(), "1".to_string()),
        (
            "TASK_TLS_CA_FILE".to_string(),
            mount.path("task-ca.pem").display().to_string(),
        ),
    ];
    let server_only = UpstreamTls::from_lookup(upstream::TASK, move |k| {
        vars.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone())
    })
    .expect("a complete configuration")
    .expect("the flag is set");
    assert_eq!(
        rotate::watch_set(
            Some(&server_only),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            &config,
            &gw_config
        )
        .watched(),
        vec![
            mount.path("task-ca.pem").as_path(),
            config.path(),
            gw_config.path(),
        ],
        "an encrypted hop with no identity watches the bundle, both mounted documents, and \
         nothing else"
    );

    // THE THIRD UPSTREAM ON ITS OWN (ledger 881). `project` is dialled by the
    // registry loader and by the refusal path, so a rotated bundle for that hop
    // must end this process exactly as a rotated `task` bundle does — and a
    // bundle NOBODY watches is the one whose rotation is silent until the next
    // load fails with a certificate error nothing explains. It names a THIRD
    // authority, so dropping this entry from the list cannot be an equivalent
    // mutant.
    let project_only = upstream_tls(&mount, upstream::PROJECT, "project-ca.pem");
    assert_eq!(
        rotate::watch_set(
            None,
            None,
            Some(&project_only),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            &config,
            &gw_config
        )
        .watched(),
        vec![
            mount.path("project-ca.pem").as_path(),
            mount.path("client.pem").as_path(),
            mount.path("client-key.pem").as_path(),
            config.path(),
            gw_config.path(),
        ],
        "the registry hop on its own names its own bundle, plus the identity pair this gateway \
         presents to every upstream"
    );

    // THE FOURTH UPSTREAM ON ITS OWN (tag S8). `tag` is dialled by the four
    // `/admin/*-tag` routes, so a rotated bundle for that hop must end this
    // process as a rotated `project` bundle does. It names a FOURTH authority,
    // so dropping this entry from the list cannot be an equivalent mutant.
    let tag_only = upstream_tls(&mount, upstream::TAG, "tag-ca.pem");
    assert_eq!(
        rotate::watch_set(
            None,
            None,
            None,
            Some(&tag_only),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            &config,
            &gw_config
        )
        .watched(),
        vec![
            mount.path("tag-ca.pem").as_path(),
            mount.path("client.pem").as_path(),
            mount.path("client-key.pem").as_path(),
            config.path(),
            gw_config.path(),
        ],
        "the tag hop on its own names its own bundle, plus the identity pair this gateway \
         presents to every upstream"
    );

    // THE FIFTH UPSTREAM ON ITS OWN (memory M6). `memory` is dialled by the
    // five memory tools, so a rotated bundle for that hop must end this process
    // as a rotated `tag` bundle does. It names its own authority, so dropping
    // this entry from the list cannot be an equivalent mutant.
    let memory_only = upstream_tls(&mount, upstream::MEMORY, "memory-ca.pem");
    assert_eq!(
        rotate::watch_set(
            None,
            None,
            None,
            None,
            Some(&memory_only),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            &config,
            &gw_config
        )
        .watched(),
        vec![
            mount.path("memory-ca.pem").as_path(),
            mount.path("client.pem").as_path(),
            mount.path("client-key.pem").as_path(),
            config.path(),
            gw_config.path(),
        ],
        "the memory hop on its own names its own bundle, plus the identity pair this gateway \
         presents to every upstream"
    );

    // THE SIXTH UPSTREAM ON ITS OWN (wiki W6), for `memory`'s reason.
    let wiki_only = upstream_tls(&mount, upstream::WIKI, "wiki-ca.pem");
    assert_eq!(
        rotate::watch_set(
            None,
            None,
            None,
            None,
            None,
            Some(&wiki_only),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            &config,
            &gw_config
        )
        .watched(),
        vec![
            mount.path("wiki-ca.pem").as_path(),
            mount.path("client.pem").as_path(),
            mount.path("client-key.pem").as_path(),
            config.path(),
            gw_config.path(),
        ],
        "the wiki hop on its own names its own bundle, plus the identity pair this gateway \
         presents to every upstream"
    );

    // THE SEVENTH UPSTREAM ON ITS OWN (queue QU8), for `wiki`'s reason.
    let queue_only = upstream_tls(&mount, upstream::QUEUE, "queue-ca.pem");
    assert_eq!(
        rotate::watch_set(
            None,
            None,
            None,
            None,
            None,
            None,
            Some(&queue_only),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            &config,
            &gw_config
        )
        .watched(),
        vec![
            mount.path("queue-ca.pem").as_path(),
            mount.path("client.pem").as_path(),
            mount.path("client-key.pem").as_path(),
            config.path(),
            gw_config.path(),
        ],
        "the queue hop on its own names its own bundle, plus the identity pair this gateway \
         presents to every upstream"
    );

    // THE ELEVENTH UPSTREAM ON ITS OWN (adr S7), for `wiki`'s reason.
    let adr_only = upstream_tls(&mount, upstream::ADR, "adr-ca.pem");
    assert_eq!(
        rotate::watch_set(
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(&adr_only),
            None,
            None,
            None,
            None,
            None,
            &config,
            &gw_config
        )
        .watched(),
        vec![
            mount.path("adr-ca.pem").as_path(),
            mount.path("client.pem").as_path(),
            mount.path("client-key.pem").as_path(),
            config.path(),
            gw_config.path(),
        ],
        "the adr hop on its own names its own bundle, plus the identity pair this gateway \
         presents to every upstream"
    );

    // THE TWELFTH UPSTREAM ON ITS OWN (recall R5), for `wiki`'s reason.
    let recall_only = upstream_tls(&mount, upstream::RECALL, "recall-ca.pem");
    assert_eq!(
        rotate::watch_set(
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(&recall_only),
            None,
            None,
            None,
            None,
            &config,
            &gw_config
        )
        .watched(),
        vec![
            mount.path("recall-ca.pem").as_path(),
            mount.path("client.pem").as_path(),
            mount.path("client-key.pem").as_path(),
            config.path(),
            gw_config.path(),
        ],
        "the recall hop on its own names its own bundle, plus the identity pair this gateway \
         presents to every upstream"
    );

    // THE TENTH UPSTREAM ON ITS OWN (audit AU10), for `wiki`'s reason.
    let audit_only = upstream_tls(&mount, upstream::AUDIT, "audit-ca.pem");
    assert_eq!(
        rotate::watch_set(
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(&audit_only),
            None,
            None,
            None,
            None,
            None,
            None,
            &config,
            &gw_config
        )
        .watched(),
        vec![
            mount.path("audit-ca.pem").as_path(),
            mount.path("client.pem").as_path(),
            mount.path("client-key.pem").as_path(),
            config.path(),
            gw_config.path(),
        ],
        "the audit hop on its own names its own bundle, plus the identity pair this gateway \
         presents to every upstream"
    );

    // THE NINTH UPSTREAM ON ITS OWN (agent-prompt AP6), for `wiki`'s reason.
    let agent_prompt_only = upstream_tls(&mount, upstream::AGENT_PROMPT, "agent-prompt-ca.pem");
    assert_eq!(
        rotate::watch_set(
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(&agent_prompt_only),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            &config,
            &gw_config
        )
        .watched(),
        vec![
            mount.path("agent-prompt-ca.pem").as_path(),
            mount.path("client.pem").as_path(),
            mount.path("client-key.pem").as_path(),
            config.path(),
            gw_config.path(),
        ],
        "the agent-prompt hop on its own names its own bundle, plus the identity pair this \
         gateway presents to every upstream"
    );

    // THE BROKER PASSWORD ON ITS OWN. A cleartext gateway that consumes D72's
    // invalidation still reads one file at boot, and a rotation of it is the one
    // with no other signal at all: the broker answers `AuthorizationViolation`,
    // `invalidate::run` redials at the refused rate for ever, and NO
    // invalidation is consumed — so a revoked credential keeps working until its
    // cache entry ages out, with no exit and no recovery but a restart.
    assert_eq!(
        rotate::watch_set(
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(&broker(&mount)),
            None,
            None,
            None,
            &config,
            &gw_config
        )
        .watched(),
        vec![
            mount.path("nats-password").as_path(),
            config.path(),
            gw_config.path(),
        ],
        "the broker password is a member on its own, exactly as `iam`'s already is"
    );

    // THE CACHE PASSWORD ON ITS OWN, and its rotation is worse than the broker's
    // because it is on the hot path: the old password stays baked into `Limiter`,
    // and `limit::Decision::Unauthenticated` deliberately does NOT take the
    // fail-open floor an unreachable cache takes. Every user-attributed call is
    // refused until somebody restarts the pod.
    assert_eq!(
        rotate::watch_set(
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(&mount.path("valkey-password")),
            None,
            &config,
            &gw_config
        )
        .watched(),
        vec![
            mount.path("valkey-password").as_path(),
            config.path(),
            gw_config.path(),
        ],
        "the cache password is a member on its own"
    );

    // THE BOOTSTRAP TOKEN ON ITS OWN (ADR-0492, ledger 638). Its rotation has the
    // `present-and-wrong` shape ADR-0596 names: the token is held as a DIGEST for
    // the life of the process, so a Secret rotated underneath a running pod
    // leaves this gateway comparing against the value it booted with, and no
    // existence check tells the two apart. Watching it is what turns an operator's
    // rotation into a restart.
    assert_eq!(
        rotate::watch_set(
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(&mount.path("admin-bootstrap-token")),
            &config,
            &gw_config
        )
        .watched(),
        vec![
            mount.path("admin-bootstrap-token").as_path(),
            config.path(),
            gw_config.path(),
        ],
        "the administrative bootstrap token is a member on its own"
    );

    // AND ABSENT IT CONTRIBUTES NOTHING, which is still the deployment running
    // today — but for a different reason than when this was written, and the
    // difference is worth the line. The chart can now mount the
    // `admin-bootstrap-token` Secret; `adminBootstrap.tokenSecret` simply defaults
    // to `""`, which renders no variable and no mount, and the reference
    // deployment turns it on with one entry in `yadgarhq/argocd`. So this is the
    // DEFAULT posture rather than an unbuilt one, and the case above is what a
    // deployment that has set the value watches. Both are supported and both stay
    // asserted. A path invented here would sit unreadable for ever on
    // `yadgar_rotation_watched_files_unreadable`, which is a gauge an operator
    // reads as a fault.
    assert_eq!(
        rotate::watch_set(
            None, None, None, None, None, None, None, None, None, None, None, None, None, None,
            None, None, &config, &gw_config
        )
        .watched(),
        vec![config.path(), gw_config.path()],
        "an unmounted bootstrap token names no file, so there is no file to watch"
    );

    // A BROKER THAT DEMANDS NO CREDENTIAL — an off-reference deployment rather
    // than this chart's, and the state that must contribute NOTHING. `NATS_URL`
    // is set, the account is not, and there is no file to watch: a path invented
    // here would be unreadable for ever on a gateway with nothing wrong with it.
    let open_broker = Broker::from_lookup(|k| match k {
        "NATS_URL" => Some("nats://nats:4222".to_string()),
        "NATS_TLS_ENABLED" => Some("0".to_string()),
        _ => None,
    })
    .expect("a broker that asks for no credential is a complete configuration")
    .expect("the url is set");
    assert_eq!(
        rotate::watch_set(
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(&open_broker),
            None,
            None,
            None,
            &config,
            &gw_config
        )
        .watched(),
        vec![config.path(), gw_config.path()],
        "a broker that demands no credential named no file, so there is no file to watch — \
         and inventing one would report it unreadable for ever"
    );
}

/// THE GAUGE THIS PROCESS PUBLISHES SAYS `service = "gateway"`.
///
/// The metric NAME belongs to the crate and is asserted there. What belongs here
/// is the label a dashboard selects this service on: `SERVICE` is a constant in
/// `rotate`, and a value that drifted would blank a panel with nothing failing.
///
/// **ONE SERIES HERE, not two.** This process holds only a client leaf, so only
/// `kind = "client"` is published — and under ADR-0516 that is the one whose
/// expiry STOPS a hop, so a gateway with no gauge at all would be blind to its
/// only dated failure.
///
/// A plain `#[test]`: `with_local_recorder` is thread-local and
/// `export_not_after` is synchronous, so there is no runtime to involve.
#[test]
fn the_gauge_names_this_service_and_the_one_certificate_it_holds() {
    let mount = Mount::new(&generation());
    let task = upstream_tls(&mount, upstream::TASK, "task-ca.pem");
    let iam = upstream_tls(&mount, upstream::IAM, "iam-ca.pem");
    let project = upstream_tls(&mount, upstream::PROJECT, "project-ca.pem");
    let config = configuration("tlsRotation:\n  pollSeconds: 17\n  splayMaxSeconds: 941\n");

    let broker = broker(&mount);
    let cache_password = mount.path("valkey-password");
    let bootstrap_token = mount.path("admin-bootstrap-token");
    let gw_config = gateway_config(GATEWAY_CONFIG_BODY);

    let recorder = DebuggingRecorder::new();
    let snapshotter: Snapshotter = recorder.snapshotter();
    metrics::with_local_recorder(&recorder, || {
        rotate::watch_set(
            Some(&task),
            Some(&iam),
            Some(&project),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(&broker),
            None,
            Some(&cache_password),
            Some(&bootstrap_token),
            &config,
            &gw_config,
        )
        .export_not_after()
    });

    let emitted = snapshotter.snapshot().into_vec();
    // A metrics-util built against another `metrics` major links a SECOND
    // facade: everything compiles, nothing is captured, and the assertions below
    // would pass vacuously against an empty snapshot.
    //
    // ONE, WITH TWO PASSWORDS IN THE SET. `File::read` puts a file in the watch
    // set and records no certificate for it, so neither credential can reach
    // this gauge — a second series here would mean an implementation had
    // labelled a password as something whose expiry a dashboard could plot.
    assert_eq!(
        emitted.len(),
        1,
        "one gauge per certificate this process loaded, and this process loads \
         one — check for a duplicate `metrics` crate"
    );
    let (composite, _unit, _description, value) = &emitted[0];
    let key = composite.key();

    assert_eq!(key.name(), CERTIFICATE_NOT_AFTER);
    let labels: Vec<(String, String)> = key
        .labels()
        .map(|l| (l.key().to_string(), l.value().to_string()))
        .collect();
    assert_eq!(
        labels,
        vec![
            ("service".to_string(), "gateway".to_string()),
            ("kind".to_string(), "client".to_string()),
        ],
        "the gateway serves nothing, so the only leaf it can speak for is the one \
         it presents"
    );
    match value {
        DebugValue::Gauge(seconds) => assert_eq!(
            seconds.into_inner(),
            CLIENT_NOT_AFTER as f64,
            "the gauge carries the LOADED leaf's expiry"
        ),
        other => panic!("expected a gauge, got {other:?}"),
    }
}

/// THE UNREADABLE-FILES GAUGE REACHES THE FACADE THIS BINARY EXPORTS FROM, AND
/// A ZERO IS ONE OF ITS VALUES.
///
/// `yadgar-lifecycle` v0.1.2 added `yadgar_rotation_watched_files_unreadable`
/// and the crate tests what it counts. What only this repository can say is that
/// the series a dashboard would select — this service's name, on this service's
/// own watch set — is the one that arrives, and that it arrives when NOTHING is
/// wrong. A gauge that appeared only on the bad day could not be told apart from
/// an exporter that is not running.
///
/// **NOTHING IS REGISTERED FOR IT AT THE SERVICE END, and this is the check that
/// says so rather than an assumption.** `yadgar_telemetry::metrics::install_prometheus`
/// installs `PrometheusBuilder::new()` with no allow-list and no idle timeout,
/// and `metrics-exporter-prometheus`'s `render` walks the gauge snapshot and
/// consults `descriptions` only for the `# HELP` line — so an undescribed gauge
/// renders, and no `describe_gauge!` call is needed here.
///
/// A plain `#[test]`, for the reason the case above gives.
#[test]
fn the_unreadable_gauge_carries_this_service_and_is_published_at_zero_too() {
    let mount = Mount::new(&generation());
    let task = upstream_tls(&mount, upstream::TASK, "task-ca.pem");
    let iam = upstream_tls(&mount, upstream::IAM, "iam-ca.pem");
    let project = upstream_tls(&mount, upstream::PROJECT, "project-ca.pem");
    let broker = broker(&mount);
    let cache_password = mount.path("valkey-password");
    let bootstrap_token = mount.path("admin-bootstrap-token");
    let config = configuration("tlsRotation:\n  pollSeconds: 17\n  splayMaxSeconds: 941\n");
    let gw_config = gateway_config(GATEWAY_CONFIG_BODY);
    let inputs = rotate::watch_set(
        Some(&task),
        Some(&iam),
        Some(&project),
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        Some(&broker),
        None,
        Some(&cache_password),
        Some(&bootstrap_token),
        &config,
        &gw_config,
    );

    let recorder = DebuggingRecorder::new();
    let snapshotter: Snapshotter = recorder.snapshotter();
    let gone = mount.path("task-ca.pem");

    let (nothing_wrong, at_zero, one_gone, at_one) =
        metrics::with_local_recorder(&recorder, || {
            let nothing_wrong = inputs.export_unreadable();
            let at_zero = snapshotter.snapshot().into_vec();
            std::fs::remove_file(&gone).expect("the mount is this test's own");
            let one_gone = inputs.export_unreadable();
            let at_one = snapshotter.snapshot().into_vec();
            (nothing_wrong, at_zero, one_gone, at_one)
        });

    assert!(
        nothing_wrong.is_empty(),
        "every file this mount names is readable: {nothing_wrong:?}"
    );
    assert_eq!(
        one_gone,
        vec![gone.display().to_string()],
        "one file was removed, so one file is unreadable and the rest are not"
    );

    for (emitted, expected) in [(at_zero, 0.0_f64), (at_one, 1.0_f64)] {
        // A metrics-util built against another `metrics` major links a SECOND
        // facade: everything compiles, nothing is captured, and the assertions
        // below would pass vacuously against an empty snapshot.
        assert_eq!(
            emitted.len(),
            1,
            "one series for the whole watch set, labelled by service and by \
             nothing per-path — check for a duplicate `metrics` crate"
        );
        let (composite, _unit, _description, value) = &emitted[0];
        let key = composite.key();
        assert_eq!(key.name(), WATCHED_FILES_UNREADABLE);
        let labels: Vec<(String, String)> = key
            .labels()
            .map(|l| (l.key().to_string(), l.value().to_string()))
            .collect();
        assert_eq!(
            labels,
            vec![("service".to_string(), "gateway".to_string())],
            "a path label would make this metric's cardinality a property of a \
             deployment's configuration"
        );
        match value {
            DebugValue::Gauge(count) => assert_eq!(count.into_inner(), expected),
            other => panic!("expected a gauge, got {other:?}"),
        }
    }
}

// ---------------------------------------------------------------------------
// THE CHART'S mountPath MUST AGREE WITH WHAT THE BINARY READS.
//
// Before v0.2.0, `Schedule::from_lookup` answered an unmatched key with a
// DEFAULT rather than an error, so a variable nobody read was silent in both
// directions — and this file used to derive the chart's env-var spelling from
// the TEMPLATE and feed it straight to that reader, a real coupling test. Both
// `from_lookup` and `from_env` are deleted from `yadgar-lifecycle` now, and
// this binary reads `rotate::Configuration::mounted()` instead (`main.rs`), so
// that particular coupling has nothing left to assert.
//
// STEP 2B (MIGRATION_NOTES.md, ADR-0569/ADR-0570) deleted the chart's two
// TLS_ROTATION_* environment variables, and with them the guard test that kept
// the chart rendering both for the OLD binary while this release's digest was
// still in flight to `yadgarhq/argocd`. That guard's job ended the moment the
// digest landed; it is not a coupling this binary needs to keep passing.
//
// WHAT STILL HAS TO HOLD: the chart's `mountPath` must keep agreeing with the
// path the binary reads, which `yadgarhq/config`'s README calls out by name
// ("The mount path and that constant must agree. They disagree LOUDLY") —
// asserted below by deriving the expected path from `Configuration::mounted()`
// itself, so a rename in `yadgar-lifecycle` turns this red rather than
// agreeing with a copy of itself.
// ---------------------------------------------------------------------------

/// The template this service is deployed from, read at COMPILE TIME so this can
/// never pass against a chart that is not in the tree.
const DEPLOYMENT: &str = include_str!("../chart/templates/deployment.yaml");

/// THE CHART'S `mountPath` AND THE PATH THIS BINARY ACTUALLY READS MUST AGREE.
///
/// `yadgarhq/config`'s README states the safety property by name: "The mount
/// path and that constant must agree. They disagree LOUDLY — a mismatch
/// produces a refusal naming the path this process looked in." Naming the
/// expected path a second time here would agree with itself for ever, so it is
/// derived from `Configuration::mounted()` — the exact call `main.rs` makes —
/// and a rename inside `yadgar-lifecycle` turns this red instead.
#[test]
fn the_chart_mounts_the_shared_configmap_where_this_binary_looks_for_it() {
    let mounted = Configuration::mounted();
    let shared_dir = mounted
        .path()
        .parent()
        .expect("the mounted document has a parent directory")
        .display()
        .to_string();

    assert!(
        DEPLOYMENT
            .lines()
            .any(|line| line.trim() == format!("mountPath: {shared_dir}")),
        "yadgar_lifecycle::rotate::Configuration::mounted() reads {}, but no volumeMount in \
         this chart's deployment.yaml names {shared_dir} as its mountPath — a pod would exit \
         at boot naming a path this chart never mounts",
        mounted.path().display()
    );
}

/// THE SAME AGREEMENT, FOR THIS SERVICE'S OWN DOCUMENT.
///
/// `config-gateway` has been mounted since step 2a with nothing behind it to
/// disagree with; this is the day it gains a reader, so this is the day the
/// same coupling test that guards `shared.yaml` starts guarding `gateway.yaml`
/// too. Derived from `GatewayDocument::mounted()` — the exact call
/// `boot::wiring` makes — for the same reason the case above derives rather
/// than restates: a rename here would agree with a copy of itself.
#[test]
fn the_chart_mounts_the_gateway_configmap_where_this_binary_looks_for_it() {
    let mounted = GatewayDocument::mounted();
    let gateway_dir = mounted
        .path()
        .parent()
        .expect("the mounted document has a parent directory")
        .display()
        .to_string();

    assert!(
        DEPLOYMENT
            .lines()
            .any(|line| line.trim() == format!("mountPath: {gateway_dir}")),
        "yadgar_gateway::rotate::GatewayDocument::mounted() reads {}, but no volumeMount in \
         this chart's deployment.yaml names {gateway_dir} as its mountPath — a pod would exit \
         at boot naming a path this chart never mounts",
        mounted.path().display()
    );
}

/// The template that renders this service's OWN configuration document, read at
/// COMPILE TIME for the reason [`DEPLOYMENT`] is.
const CONFIGMAP: &str = include_str!("../chart/templates/configmap.yaml");

/// The document that template renders, likewise — the chart's shipped default
/// for `toolsPoll.intervalSeconds` (ADR-0740).
const CHART_DOCUMENT: &str = include_str!("../chart/config/gateway.yaml");

/// The value of an indented `<key>: <value>` line, at any indent, taken from a
/// Helm template's SOURCE.
///
/// **ONE ANCHOR IS NOT ENOUGH, and the first version of this helper proved it.**
/// `deployment.yaml` holds TWO `configMap:` blocks — `config-shared`'s and
/// `config-gateway`'s — so anchoring on `configMap:` alone read `shared` and
/// compared the wrong two names. `anchors` is therefore a TRAIL followed in
/// order: each one is found after the previous, and `key` is read after the last.
/// A trail whose links are each unique after the one before it is what makes this
/// keep describing the chart rather than agreeing with itself.
///
/// **A MISSING ANCHOR OR KEY PANICS RATHER THAN DEFAULTING.** A parse that
/// answers a fallback when it finds nothing passes after somebody deletes the
/// field, which is the silence these chart tests exist to break.
fn value_after(source: &str, label: &str, anchors: &[&str], key: &str) -> String {
    let mut lines: Vec<&str> = source.lines().collect();
    for anchor in anchors {
        let at = lines
            .iter()
            .position(|line| line.trim() == *anchor)
            .unwrap_or_else(|| {
                panic!(
                    "{label}: no line reading `{anchor}` — the template this test describes has \
                     been restructured and the test can no longer find what it compares"
                )
            });
        lines = lines.split_off(at + 1);
    }
    let prefix = format!("{key}:");
    let found = lines
        .iter()
        .find_map(|line| line.trim().strip_prefix(&prefix))
        .unwrap_or_else(|| {
            panic!("{label}: no `{key}:` line after {anchors:?}");
        });
    found.trim().to_string()
}

/// THE VOLUME'S `configMap.name` AND THE NAME THE CONFIGMAP TEMPLATE RENDERS
/// MUST AGREE.
///
/// **THIS IS THE SILENT-HANG SEAM, and it is silent in the worst way.** The mount
/// is `optional: false`, which is deliberate — see `deployment.yaml`. A volume
/// naming a ConfigMap nothing renders therefore does not fail: kubelet holds the
/// pod in `ContainerCreating` INDEFINITELY, naming a missing ConfigMap in an
/// event nobody is watching, and the rollout simply never finishes. No exit code,
/// no `CrashLoopBackOff`, no failing probe.
///
/// **NEITHER SIDE IS A LITERAL IN THIS TEST.** Both are read out of the two
/// templates, so a rename in either one turns this red; a test naming
/// `gateway-knobs` itself would agree with its own copy for ever. The name being
/// `{{ .Chart.Name }}-knobs` rather than `gateway` is ADR-0740's migration
/// ordering — `yadgarhq/config` still renders a ConfigMap called `gateway` and
/// two Argo Applications owning one object is a fight neither wins — and this
/// test does not care WHAT the name is, only that the two sites say the same
/// thing.
#[test]
fn the_volume_names_the_configmap_this_chart_actually_renders() {
    let rendered = value_after(
        CONFIGMAP,
        "chart/templates/configmap.yaml",
        &["metadata:"],
        "name",
    );
    // THE TRAIL IS `volumes:` THEN THE VOLUME THEN `configMap:`, and every link
    // earns its place. `volumes:` skips the `volumeMounts:` list, which names
    // `config-gateway` too; the volume name narrows to this one of the two
    // ConfigMap volumes; `configMap:` reaches past the volume's own `- name:`
    // line to the object it mounts.
    let mounted = value_after(
        DEPLOYMENT,
        "chart/templates/deployment.yaml",
        &["volumes:", "- name: config-gateway", "configMap:"],
        "name",
    );

    assert_eq!(
        rendered, mounted,
        "configmap.yaml renders a ConfigMap named `{rendered}` and deployment.yaml's \
         `config-gateway` volume mounts one named `{mounted}`. The mount is `optional: false`, \
         so a pod built from these two templates sits in ContainerCreating for ever naming a \
         ConfigMap nothing renders — no error, no failing probe, no finished rollout"
    );
}

/// THE CONFIGMAP'S DATA KEY AND THE FILE NAME THIS BINARY OPENS MUST AGREE.
///
/// kubelet writes ONE FILE PER KEY into a directory-mounted ConfigMap, and
/// [`GatewayDocument::mounted`] opens one path inside that directory. Get the key
/// wrong and the directory mounts successfully with the wrong file name in it, so
/// the pod starts and then EXITS naming a path it cannot find — louder than the
/// case above, and still a rollout that never completes.
///
/// Derived from `GatewayDocument::mounted()` rather than restated, for the reason
/// the `mountPath` cases above give.
#[test]
fn the_configmap_key_is_the_file_name_this_binary_opens() {
    let mounted = GatewayDocument::mounted();
    let file = mounted
        .path()
        .file_name()
        .expect("the mounted document is a file")
        .to_string_lossy()
        .to_string();

    assert!(
        CONFIGMAP
            .lines()
            .any(|line| line.trim() == format!("{file}: |")),
        "yadgar_gateway::rotate::GatewayDocument::mounted() opens {}, but no `data:` key in \
         this chart's configmap.yaml is `{file}` — kubelet writes one file per key, so this pod \
         would mount a directory holding a file under some other name and exit at boot",
        mounted.path().display()
    );
}

/// THE CHART'S SHIPPED DOCUMENT MUST SATISFY THIS BINARY'S OWN PARSER.
///
/// `chart/config/gateway.yaml` is the default `toolsPoll.intervalSeconds` for
/// every installation that overrides nothing (ADR-0740), and it is thirty-odd
/// lines of prose around one number. Nothing else in this repository reads it:
/// the chart copies it verbatim into a ConfigMap and the binary parses it only in
/// a cluster, so a document this parser refuses would ship green and refuse the
/// boot of the very pod the chart built.
///
/// **THE PARSER IS THE REAL ONE, and the body is the real file.** Passing the
/// chart's own bytes through [`gateway_config`] is what makes this a check on the
/// chart rather than on a fixture — `GATEWAY_CONFIG_BODY` above deliberately
/// names 437 so no test can be satisfied by a compiled-in number, and this case
/// is the one place the SHIPPED number is read.
#[test]
fn the_charts_own_document_parses_as_a_poll_interval() {
    let interval = gateway_config(CHART_DOCUMENT).tools_poll_interval().expect(
        "chart/config/gateway.yaml must state toolsPoll.intervalSeconds as this binary's own \
         parser reads it — a document it refuses ships green here and refuses the boot of the \
         pod the chart built",
    );

    assert!(
        interval.as_secs() >= 1,
        "chart/config/gateway.yaml states {interval:?}; values.schema.json declares the leaf \
         `minimum: 1` and ToolsPollError::Zero refuses zero at boot"
    );
}
