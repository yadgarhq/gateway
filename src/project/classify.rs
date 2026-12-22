//! The grammar, the ancestor walk, and which row (or refusal) a claimed name
//! reaches for one caller.
//!
//! Split out of [`super`] for the file-size ceiling. This is the DECISION;
//! [`super`] owns the modes and the metrics that observe it, and
//! [`super::registry`] owns the set it decides against.
//!
//! **THE WALK IS OVER THE LOADED SET, AND THE STORE'S WALK IS THE SPEC.**
//! `project-db/src/read.rs` resolves a candidate by taking the DEEPEST match in
//! its segment-wise ancestor chain, having first dropped the bare reserved
//! segment from that chain, comparing ASCII-case-insensitively because the
//! column collates `utf8mb4_general_ci`. Three properties, and this module
//! reproduces all three — a walk that answered a different path than
//! `ResolveProject` answers for the same candidate would make the refusal
//! depend on which route a caller's request happened to take.
//!
//! **THE GRAMMAR IS A SECOND COPY OF `project-db`'s `validate`, and it is one
//! knowingly.** This gateway compiles against `ProjectService` and not against
//! that function, so the only alternative is a round trip per request to ask
//! whether a string is a path at all — which is the per-request call the loaded
//! set exists to avoid. The drift between the two copies is held down by the
//! table in [`super::tests`], whose rows are the store's own refusal cases.
//!
//! **WHAT THE PROSE MAY NOT CONTAIN.** `validate` refuses an over-long value
//! WITHOUT echoing it, on the ground that a caller must not decide how large
//! this service's log lines are. The same rule applies here and is applied more
//! widely: no refusal composed from a `PROJECT_INVALID` ever repeats the
//! caller's value, because the value is by definition something that failed the
//! grammar and may hold anything at all.

use super::registry::Loaded;
use super::{Reason, Refusal};

/// The width of `project.path`, and therefore of anything that could ever be
/// registered.
///
/// The same number `project-db/src/path.rs` declares as `MAX_LEN`, for the same
/// reason: a longer value cannot be a registered path, so refusing it here
/// answers the same question one hop earlier.
const MAX_LEN: usize = 255; // ADR-0569-EXCEPTION(CB): a contract bound, not a tuning knob.

/// The one segment reserved from the organisation namespace (ADR-0605).
///
/// `project-db/src/path.rs::RESERVED_ROOT`, by literal rather than through an
/// import this crate cannot have. ADR-0599's rule cuts the other way for an
/// interface string — this one is pinned by the table in [`super::tests`],
/// which spells `local/` in its own rows.
const RESERVED_ROOT: &str = "local";

/// What one claimed name resolves to for one caller, or why it does not.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// One row in the caller's candidate set holds the claim or its nearest
    /// registered ancestor. `at` indexes [`Loaded::row`]; `exact` is false on
    /// D52's soft landing.
    Resolved { at: usize, exact: bool },
    /// A refusal class.
    Refused(Refusal),
}

/// Every character a path segment may contain, as `project-db`'s
/// `segment_is_legal` admits them.
fn segment_is_legal(segment: &str) -> bool {
    !segment.is_empty()
        && segment != "."
        && segment != ".."
        && segment
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// Whether *claimed* is a project path at all.
///
/// Returns a bool rather than a message: the message is composed in
/// [`super::remediate`] from the reason alone, so there is no path by which the
/// caller's value can reach the prose.
pub fn is_well_formed(claimed: &str) -> bool {
    !claimed.is_empty()
        && claimed.len() <= MAX_LEN
        && !claimed.starts_with('/')
        && !claimed.ends_with('/')
        && claimed.split('/').all(segment_is_legal)
}

/// The claim and every ancestor of it, DEEPEST FIRST, with the bare reserved
/// segment dropped.
///
/// **THE FILTER IS `project-db/src/read.rs`'s, AND IT IS NOT AN OPTIMISATION.**
/// "The reserved segment is not an ancestor of anything, even if a row sits on
/// it": a row at `local` would otherwise be the nearest registered ancestor of
/// every private path in the estate, and every private write would be stamped
/// with one partition key. The tier already refuses to emit such a row
/// (`project.proto` on `ProjectServiceListProjectsResponse`), so this is the
/// second half of a guard neither half closes alone — a row an earlier build
/// accepted is still in the store.
fn chain(claimed: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = claimed;
    loop {
        if !rest.eq_ignore_ascii_case(RESERVED_ROOT) {
            out.push(rest);
        }
        match rest.rfind('/') {
            Some(cut) => rest = &rest[..cut],
            None => return out,
        }
    }
}

/// Decide one claim against the loaded set, for one caller.
///
/// **THE CANDIDATE SET IS PER CALLER (ADR-1781).** Every org row, every
/// UNSPECIFIED row, and the rows `user_id` owns. Another user's rows are never
/// candidates, so their names are neither matched nor disclosed.
///
/// **THE ORDER IS THE TAXONOMY'S: grammar, then resolution.**
///
/// **THE DEEPEST MATCH WINS (D52, kept by OQ13).** The chain is deepest first,
/// so the first spelling that holds any candidate row is the answer. Two
/// candidate rows on that spelling fail closed: [`Reason::Ambiguous`].
///
/// **A NAMESPACE ANCHOR IS NEVER A LANDING SITE (ADR-0673).** A hit whose
/// spelling or row name is a single segment refuses as
/// [`Reason::UnregisteredOrg`], exact or not.
///
/// **NO HIT IS `PROJECT_UNREGISTERED_PERSONAL` (R4).** A seeded root is a
/// registered single-segment row, so a name under one reaches the anchor arm
/// above; every other well-formed name is creatable by its owner.
pub fn classify(loaded: &Loaded, claimed: &str, user_id: &str) -> Outcome {
    if !is_well_formed(claimed) {
        return Outcome::Refused(Refusal::bare(Reason::Invalid));
    }
    let hit = chain(claimed).into_iter().find_map(|spelling| {
        let rows = loaded.at(spelling, user_id);
        (!rows.is_empty()).then_some((spelling, rows))
    });
    let Some((hit, rows)) = hit else {
        return Outcome::Refused(Refusal::unregistered(claimed));
    };
    let [at] = rows[..] else {
        return Outcome::Refused(Refusal::bare(Reason::Ambiguous));
    };
    let name = &loaded.row(at).name;
    if !hit.contains('/') || !name.contains('/') {
        let anchor = if name.contains('/') {
            hit
        } else {
            name.as_str()
        };
        return Outcome::Refused(Refusal::under_anchor(anchor));
    }
    Outcome::Resolved {
        at,
        exact: hit.len() == claimed.len(),
    }
}
