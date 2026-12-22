//! The loaded registry: what `ListProjects` answered, and the gauge that says
//! whether it ever answered at all.
//!
//! **THE SET IS LOADED, NOT ASKED PER REQUEST.**
//! `plans/project-registry-callers.md` §2 rules this and gives the argument:
//! resolve-upward's COMMON case is an unregistered child, a demand-filled row
//! cache cannot hold an absence, so a cache would cost a round trip on exactly
//! the case that happens most and would have nothing to invalidate when the
//! answer changed. `ListProjects` is therefore the hot-path verb and
//! `ResolveProject` is the fallback — the opposite of what their names suggest.
//!
//! **THE LOAD IS A LOOP UNTIL THE TOKEN IS EMPTY.** The store pages by BYTES
//! rather than by count (D56), and a caller that took the first page would hold
//! a registry silently truncated at one page — every project past the boundary
//! would then resolve to an ancestor instead of to itself, which is the soft
//! failure the taxonomy exists to make visible, arriving from the loader.
//!
//! **BOOT, SERVE, RETRY (ADR-0674).** A gateway whose load fails still boots and
//! still serves: login, enrolment and health need no project at all, and
//! crash-looping on an absent twin spends the restart budget without changing
//! anything — the six-crash-loop shape ADR-0532 measured and removed. So
//! [`Registry::start`] returns immediately and the load happens behind it.
//!
//! **THE GAUGE IS PUBLISHED FROM BOOT, NOT FROM THE LOOP.** Ledger 601 is the
//! precedent and `crate::invalidate::start` is the shipped form of the fix: a
//! gauge published only where it succeeds makes "never loaded" and "never
//! scraped" the same observation, and a gauge published only inside the poll
//! loop is ABSENT for the whole first interval — which is precisely the window
//! an operator is looking at it for.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use crate::pb::yadgar::project::v1::{ProjectKind, ProjectStatus, RegisteredPath};

use super::grants::{GrantIndex, Level, ORG_ROWS_WITHOUT_EFFECTIVE_GRANT};
use super::listing::{list, Listed};

mod load;
mod row;
pub(super) use load::load;
pub use row::{Class, Row};

/// Whether this replica has EVER loaded the registry: `1` after the first
/// successful load, `0` before it.
///
/// **"EVER", NOT "CURRENTLY".** A reload that fails after a successful one
/// leaves the previous set in place and every claim still resolves against it.
pub const LOADED: &str = "yadgar_gateway_project_registry_loaded";

/// Rows in the last load that nobody they should admit can reach: owned rows
/// that arrived with no owner, and UNSPECIFIED rows that carry an owner (proto
/// v2.0.0: an UNSPECIFIED row admits no caller). Must read 0.
///
/// **SET ON EVERY LOAD, AND NOT AT BOOT.** [`LOADED`] already says whether a
/// load ever happened.
pub const PRIVATE_WITHOUT_OWNER: &str = "yadgar_gateway_project_registry_private_without_owner";

/// Spellings in the last load: live names and their aliases (yaadgaar #252).
pub const PATHS: &str = "yadgar_gateway_project_registry_paths";

/// How long one `ListProjects` page may take before the load is abandoned and
/// retried.
pub(super) const PAGE_DEADLINE: Duration = Duration::from_secs(5); // ADR-0569-EXCEPTION(CC): a bound, not a knob — see the module's own argument.

/// The reserved segment (ADR-0605). It is never an ancestor of anything, even
/// if a row sits on it.
const RESERVED_ROOT: &str = "local";

/// Every loaded row, and the indexes a resolution walks.
///
/// **SPELLINGS MAP TO A LIST OF ROWS, NOT TO ONE (ADR-1781).** Names are
/// per-caller labels: Max and another user may each own `torvalds/linux`.
/// Merging two rows under one folded key would lock both owners out, so every
/// row stays its own entry and the walk filters them by caller.
///
/// **LIVE NAMES AND ALIASES IN ONE INDEX** (D53: a rename is an alias), and
/// **STATUS IS NOT FILTERED** (`RegisteredPath`'s own comment): each alias
/// takes its row's status, owner and class.
#[derive(Debug, Default)]
pub struct Loaded {
    rows: Vec<Row>,
    /// Folded spelling (name or alias) -> row indexes.
    spellings: BTreeMap<String, Vec<usize>>,
    /// Folded LIVE name -> row indexes, sorted so "beneath" is one range.
    names: BTreeMap<String, Vec<usize>>,
    by_id: HashMap<String, usize>,
    grants: GrantIndex,
    owned_rows: usize,
    ownerless: usize,
}

impl Loaded {
    /// The set, from the rows `ListProjects` answered.
    pub fn from_registered(rows: impl IntoIterator<Item = RegisteredPath>) -> Self {
        let wire: Vec<RegisteredPath> = rows.into_iter().collect();
        let mut loaded = Self {
            grants: GrantIndex::build(wire.iter()),
            ..Self::default()
        };
        for registered in &wire {
            let at = loaded.rows.len();
            let row = Row::from_registered(registered);
            loaded.owned_rows += usize::from(row.class.owned());
            loaded.ownerless += usize::from(row.ownerless());
            let spellings = std::iter::once(&registered.path).chain(&registered.aliases);
            for spelling in spellings.filter(|s| !s.eq_ignore_ascii_case(RESERVED_ROOT)) {
                let entry = loaded.spellings.entry(spelling.to_ascii_lowercase());
                let rows = entry.or_default();
                if !rows.contains(&at) {
                    rows.push(at);
                }
            }
            loaded
                .names
                .entry(row.name.to_ascii_lowercase())
                .or_default()
                .push(at);
            loaded.by_id.entry(row.id.clone()).or_insert(at);
            loaded.rows.push(row);
        }
        loaded
    }

    /// Org rows named exactly by `paths`, every one ACTIVE, each with the id
    /// `yadgar:project:<path>`.
    ///
    /// For tests that do not care about owners or status.
    pub fn from_paths(paths: impl IntoIterator<Item = String>) -> Self {
        Self::from_registered(paths.into_iter().map(|path| RegisteredPath {
            id: format!("yadgar:project:{path}"),
            path,
            status: ProjectStatus::Active as i32,
            kind: ProjectKind::Org as i32,
            ..RegisteredPath::default()
        }))
    }

    /// One row by its index in this load.
    pub fn row(&self, at: usize) -> &Row {
        &self.rows[at]
    }

    /// The rows in `user_id`'s candidate set that hold this exact spelling,
    /// ASCII case folded.
    pub fn at(&self, spelling: &str, user_id: &str) -> Vec<usize> {
        self.spellings
            .get(&spelling.to_ascii_lowercase())
            .into_iter()
            .flatten()
            .copied()
            .filter(|&at| self.rows[at].candidate_for(user_id))
            .collect()
    }

    /// Every row whose LIVE name is strictly beneath `name`, any owner.
    ///
    /// **THE RANGE STARTS AT `name/`, WITH THE SLASH.** `-` and `.` sort before
    /// `/`, so a range on the bare prefix would admit a sibling.
    pub fn beneath(&self, name: &str) -> impl Iterator<Item = usize> + '_ {
        let prefix = format!("{}/", name.trim_end_matches('/').to_ascii_lowercase());
        self.names
            .range(prefix.clone()..)
            .take_while(move |(key, _)| key.starts_with(&prefix))
            .flat_map(|(_, rows)| rows.iter().copied())
    }

    /// The live name of the row with this id, or `None` when this load holds
    /// no such row.
    pub fn name_of(&self, id: &str) -> Option<&str> {
        self.by_id.get(id).map(|&at| self.rows[at].name.as_str())
    }

    /// The caller's effective grant level on the org row named `name` (§3).
    pub fn effective(&self, name: &str, team_ids: &[String]) -> Option<Level> {
        self.grants.effective(name, team_ids)
    }

    /// Org rows that no team can reach: no own grant, none inherited.
    pub fn org_rows_without_effective_grant(&self) -> usize {
        let orphan = |r: &&Row| r.class == Class::Org && !self.grants.any_effective(&r.name);
        self.rows.iter().filter(orphan).count()
    }

    /// The rows this caller may reach, for `list_projects` (§8).
    pub fn listing(&self, user_id: &str, team_ids: &[String]) -> Vec<Listed> {
        list(&self.rows, &self.grants, user_id, team_ids)
    }

    /// Owned rows in this load, for the load line.
    pub fn private_rows(&self) -> usize {
        self.owned_rows
    }

    /// Rows nobody they should admit can reach (see [`PRIVATE_WITHOUT_OWNER`]).
    pub fn private_rows_without_owner(&self) -> usize {
        self.ownerless
    }

    /// How many spellings this replica resolves against, for the boot line.
    pub fn len(&self) -> usize {
        self.spellings.len()
    }

    pub fn is_empty(&self) -> bool {
        self.spellings.is_empty()
    }

    /// Every distinct row id in this load, for tests and logs.
    pub fn ids(&self) -> BTreeSet<&str> {
        self.rows.iter().map(|r| r.id.as_str()).collect()
    }
}

/// The loaded set as the request path sees it: present, or never loaded.
///
/// **LOADS ARE ORDERED BY WHEN THEY STARTED.** The poll, a route's reload and
/// the broadcast reload each load and install, and nothing else orders them.
/// Each load takes a [`Ticket`] from [`Self::begin`] before it dials; a set is
/// installed only when its ticket is above the installed one. So a load that
/// started before a change committed, and answers after the load that saw it,
/// is dropped rather than undoing the change (PR #259 review).
#[derive(Clone)]
pub struct Registry {
    current: Arc<RwLock<Held>>,
    next: Arc<AtomicU64>,
}

/// The installed set and the ticket of the load that produced it.
#[derive(Default)]
struct Held {
    ticket: u64,
    set: Option<Arc<Loaded>>,
}

/// A load's place in start order, from [`Registry::begin`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Ticket(u64);

impl Registry {
    /// A registry that has never loaded and never will.
    ///
    /// The state ADR-0674 describes, and the one every test that does not care
    /// about resolution should be in.
    ///
    /// **IT PUBLISHES NO GAUGE**, unlike [`Self::start`]: this constructs a
    /// value rather than beginning a load, and a test process that published
    /// `0` from a constructor would make the boot-publish assertion pass
    /// without a boot.
    pub fn never_loaded() -> Self {
        Self {
            current: Arc::new(RwLock::new(Held::default())),
            next: Arc::new(AtomicU64::new(0)),
        }
    }

    /// A registry holding exactly these paths, loaded.
    ///
    /// For tests and for nothing else — the shipped binary reaches its set
    /// through [`Self::start`].
    pub fn loaded_with(paths: impl IntoIterator<Item = String>) -> Self {
        Self::holding(Loaded::from_paths(paths))
    }

    /// A registry holding exactly these rows, loaded, with their statuses.
    ///
    /// For tests and for nothing else, like [`Self::loaded_with`].
    pub fn loaded_from(rows: Vec<RegisteredPath>) -> Self {
        Self::holding(Loaded::from_registered(rows))
    }

    fn holding(loaded: Loaded) -> Self {
        Self {
            current: Arc::new(RwLock::new(Held {
                ticket: 0,
                set: Some(Arc::new(loaded)),
            })),
            next: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Publish the gauge, start loading behind this call, and return.
    ///
    /// **NOTHING IS AWAITED, AND THE BOOT IS NOT GATED (ADR-0674).** An
    /// unreachable `project` must not become a gateway that never listens:
    /// that converts one absent dependency into a total front-door outage — no
    /// login, no health — and a pod stuck in startup is one D68's autoscaler
    /// cannot help. The degraded window is observable instead, through [`LOADED`].
    pub fn start(project: crate::upstream::ProjectUpstream, poll: Duration) -> Self {
        // BEFORE THE FIRST DIAL AND BEFORE ANYTHING CAN FAIL. See [`LOADED`]: a
        // gauge that appeared only on success, or only on the loop's first
        // tick, would make a replica that has never loaded indistinguishable
        // from one nobody scraped.
        metrics::gauge!(LOADED).set(0.0);

        let registry = Self::never_loaded();
        tokio::spawn(run(project, poll, registry.clone()));
        registry
    }

    /// The set to resolve against, or `None` while none has ever loaded.
    pub fn loaded(&self) -> Option<Arc<Loaded>> {
        self.current
            .read()
            // A POISONED LOCK IS TREATED AS AN UNLOADED REGISTRY rather than
            // panicking the request that found it. Nothing between these two
            // guards can panic — the only writer replaces one `Arc` — so this
            // arm is unreachable by construction, and the honest unreachable
            // answer is the degraded one rather than a crash on the hot path.
            .ok()
            .and_then(|held| held.set.clone())
    }

    /// The ticket for a load that starts now. Take it BEFORE the dial.
    pub(super) fn begin(&self) -> Ticket {
        Ticket(self.next.fetch_add(1, Ordering::SeqCst) + 1)
    }

    /// Install `loaded` when `ticket` is newer than the installed set's.
    /// Answers whether it was installed.
    fn install(&self, ticket: Ticket, loaded: Loaded) -> bool {
        let Ok(mut held) = self.current.write() else {
            return false;
        };
        if ticket.0 <= held.ticket {
            return false;
        }
        held.ticket = ticket.0;
        held.set = Some(Arc::new(loaded));
        true
    }
}

/// Load, then keep loading — on [`super::retry`]'s schedule (ledger 1668).
///
/// Each arm is its own function, and not only for the complexity gate: what to do
/// with a set that loaded and what to say about one that did not are different
/// decisions, and the second one turns on a state the first one changes.
async fn run(project: crate::upstream::ProjectUpstream, poll: Duration, registry: Registry) {
    let loader = move || {
        let project = project.clone();
        async move { load(&project).await }
    };
    super::retry::drive(loader, poll, registry).await;
}

/// Install a freshly loaded set, and publish the gauge for it. A set from a
/// load that started before the installed one is dropped (see [`Registry`]).
pub(super) fn install(registry: &Registry, ticket: Ticket, rows: Vec<RegisteredPath>) {
    let loaded = Loaded::from_registered(rows);
    let count = loaded.len();
    let (private_rows, without_owner) =
        (loaded.private_rows(), loaded.private_rows_without_owner());
    let ungranted = loaded.org_rows_without_effective_grant();
    let first = registry.loaded().is_none();
    if !registry.install(ticket, loaded) {
        tracing::debug!(
            paths = count,
            "a registry load that started before the installed one answered last; its set is \
             dropped"
        );
        return;
    }
    // AFTER THE SET IS INSTALLED, never before: a gauge saying the registry is
    // loaded while the request path still answers `None` is a window in which the
    // instrument disagrees with the service.
    metrics::gauge!(LOADED).set(1.0);
    metrics::gauge!(PATHS).set(count as f64);
    metrics::gauge!(PRIVATE_WITHOUT_OWNER).set(without_owner as f64);
    metrics::gauge!(ORG_ROWS_WITHOUT_EFFECTIVE_GRANT).set(ungranted as f64);
    if first {
        tracing::info!(
            paths = count,
            private_rows,
            private_rows_without_owner = without_owner,
            org_rows_without_effective_grant = ungranted,
            "the project registry is loaded; claimed workspaces resolve against it"
        );
    } else {
        tracing::debug!(
            paths = count,
            private_rows,
            private_rows_without_owner = without_owner,
            org_rows_without_effective_grant = ungranted,
            "the project registry was refreshed"
        );
    }
}

/// Say what a failed load means, which depends on whether a set is already held.
///
/// **TWO SEVERITIES FOR TWO CONDITIONS.** With no set, no scoped claim can be
/// checked at all on this replica. With a stale one, everything still resolves and
/// only a recent registration is missing — and reporting that as an error would
/// send somebody hunting an outage that is not happening.
///
/// `retry` is the wait before the NEXT load, which differs from the poll while
/// nothing has loaded (ledger 1668) — so the log states the real one.
pub(super) fn report(registry: &Registry, e: &tonic::Status, retry: Duration) {
    // The id the failed load SENT, which `load` leaves on the status (yaadgaar
    // 275). Empty when the status did not come from `load`.
    let request_id = e
        .metadata()
        .get(crate::upstream::request_id::HEADER)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if registry.loaded().is_none() {
        tracing::error!(
            error = %e,
            request_id,
            retry_secs = retry.as_secs(),
            "the project registry has NEVER loaded, so no claimed workspace can be checked on \
             this replica (ADR-0674). Unscoped surfaces — login, enrolment, health — are \
             unaffected."
        );
    } else {
        tracing::warn!(
            error = %e,
            request_id,
            retry_secs = retry.as_secs(),
            "the project registry could not be refreshed; the previously loaded set stays in \
             force"
        );
    }
}
