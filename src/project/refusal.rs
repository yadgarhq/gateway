//! The refusal taxonomy: why a claimed workspace was refused, and the shape a
//! refusal has before and after its prose is composed.
//!
//! Split out of [`super`] for the file-size ceiling. [`super::classify`] and
//! [`super::member`] decide WHICH reason applies; [`super::remediate`] composes
//! what the caller reads.

use std::fmt;

/// Why a claimed workspace was refused.
///
/// The `reason` label on [`super::REFUSALS`] and the machine token in
/// `error.data.reason`. A CLOSED SET, per ADR-0558: the enum keeps the metric's
/// cardinality bounded by the type system rather than by attention.
///
/// **EVERY REASON IS ANSWERED (OQ2).** Counting mode is gone: a name that does
/// not resolve to a row the caller may reach cannot be stored by any module,
/// because every store keeps the project id and not the name (ADR-1781).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// The value is not a project name at all (grammar). Its prose never
    /// repeats the value.
    Invalid,

    /// The nearest registered ancestor is a single-segment namespace ANCHOR
    /// (ADR-0673). The repository is not registered; the anchor names the
    /// repository whose PR flow governs the namespace.
    UnregisteredOrg,

    /// No row the caller may reach holds the name or an ancestor of it, and
    /// no seeded root governs it (ADR-1781 R4). The remediation is the CLI:
    /// `yaadgaar project create`.
    UnregisteredPersonal,

    /// No longer emitted (plans/projects-refactor-2026-12-22.md, "Resolution
    /// in the gateway"): every well-formed name outside a seeded root is
    /// creatable, so it is [`Self::UnregisteredPersonal`]. The token stays,
    /// because clients may branch on it.
    Unresolvable,

    /// The registry has never loaded, so no claim can be checked (ADR-0674).
    /// Not a judgement about the caller, and distinct for that reason.
    RegistryUnavailable,

    /// The claim resolved to an ARCHIVED project, and the call writes
    /// (ADR-0941). A read of the same project resolves normally.
    Archived,

    /// The claim resolved to a row the caller may not reach: an org row no
    /// team of the caller's is granted (ADR-0962, under `orgGrants:
    /// enforcing`), or a row whose kind is UNSPECIFIED, which admits nobody
    /// (proto v2.0.0, `RegisteredPath.kind`).
    NotMember,

    /// The claim resolved to an ORG row on which the caller's teams hold only
    /// a `read` grant, and the call writes (ADR-0963 (3)).
    ReadOnly,

    /// One spelling matches more than one row the caller may reach — an org
    /// row and one of the caller's own. The gateway never picks one; the
    /// store guards make this unreachable, and this is the backstop
    /// (plans/projects-refactor-2026-12-22.md, "Resolution in the gateway").
    Ambiguous,
}

impl Reason {
    /// The metric label and the `error.data.reason` token: one string for both.
    pub fn token(self) -> &'static str {
        match self {
            Self::Invalid => "PROJECT_INVALID",
            Self::UnregisteredOrg => "PROJECT_UNREGISTERED_ORG",
            Self::UnregisteredPersonal => "PROJECT_UNREGISTERED_PERSONAL",
            Self::Unresolvable => "PROJECT_UNRESOLVABLE",
            Self::RegistryUnavailable => "PROJECT_REGISTRY_UNAVAILABLE",
            Self::Archived => "PROJECT_ARCHIVED",
            Self::NotMember => "PROJECT_NOT_MEMBER",
            Self::ReadOnly => "PROJECT_READ_ONLY",
            Self::Ambiguous => "PROJECT_AMBIGUOUS",
        }
    }
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.token())
    }
}

/// One classified refusal, before any prose is composed for it.
///
/// The anchor is carried for [`Reason::UnregisteredOrg`]: composing its
/// remediation needs the anchor row's `source_repo`, which the loaded set does
/// not carry, so [`super::remediate`] dials the fallback rpc for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub reason: Reason,
    /// The single-segment anchor the claim resolved to, for
    /// [`Reason::UnregisteredOrg`] and nothing else.
    pub anchor: Option<String>,
    /// The claimed name, for [`Reason::UnregisteredPersonal`] and nothing else.
    /// It passed the grammar, so it holds only legal segment characters.
    pub name: Option<String>,
}

impl Refusal {
    /// A refusal that needs nothing looked up.
    pub(crate) fn bare(reason: Reason) -> Self {
        Self {
            reason,
            anchor: None,
            name: None,
        }
    }

    /// A claim whose nearest registered ancestor is a namespace anchor.
    pub(crate) fn under_anchor(anchor: &str) -> Self {
        Self {
            anchor: Some(anchor.to_string()),
            ..Self::bare(Reason::UnregisteredOrg)
        }
    }

    /// A well-formed name no row the caller may reach holds.
    pub(crate) fn unregistered(name: &str) -> Self {
        Self {
            name: Some(name.to_string()),
            ..Self::bare(Reason::UnregisteredPersonal)
        }
    }
}

/// What the caller is told.
///
/// **THE `Display` FORM IS FOR THE LOG**: `http::attest_answer` decides what
/// the caller is told. Only [`Reason::UnregisteredPersonal`]'s prose repeats
/// the claim, and only after the grammar admitted it.
#[derive(Debug, thiserror::Error)]
#[error("{reason}: {prose}")]
pub struct Denied {
    pub reason: Reason,
    /// The sentence a person reads.
    pub prose: String,
}
