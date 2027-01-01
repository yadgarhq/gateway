//! What one deployment OFFERS: the members of [`super::SERVED`] whose module
//! it configured.
//!
//! Its own file since agent-prompt AP6 made a second module optional, for the
//! 500-line ceiling on `tools.rs`. `agent-prompt` has been required since
//! ADR-1851 step 3, so `wiki`, `queue`, `adr` (adr S7) and `recall` (recall
//! R5) are the optional ones left. The rule
//! is unchanged: a module that can be
//! absent (ADR-1851) has its tools left out of `tools/list`, and a call of one
//! is the unknown-tool error, so a client never sees a tool that cannot work
//! here. `create_wiki_page` also needs the queue: its refusal arrives only as a
//! notice, and a deployment with no `QUEUE_HOST` fetches none (#1296).

use serde_json::Value;

use super::{definition, is_served, module_for, SERVED};

/// The OPTIONAL modules one deployment configured. Every other module is
/// always configured. Named fields, not positional booleans, so two optional
/// modules cannot be swapped at a call site.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Optional {
    /// `WIKI_HOST` is set (wiki W6).
    pub wiki: bool,
    /// `QUEUE_HOST` is set (queue QU8). `create_wiki_page` needs it (#1296).
    pub queue: bool,
    /// `ADR_HOST` is set (adr S7).
    pub adr: bool,
    /// `RECALL_HOST` is set (recall R5).
    pub recall: bool,
}

impl Optional {
    /// Every optional module configured: the whole [`SERVED`] set is offered.
    pub const ALL: Optional = Optional {
        wiki: true,
        queue: true,
        adr: true,
        recall: true,
    };
}

/// Whether one deployment OFFERS `name`: a member of [`SERVED`] whose module
/// it configured.
pub fn offered(name: &str, optional: Optional) -> bool {
    is_served(name)
        && match module_for(name) {
            // `create_wiki_page` queues: its refusal reaches the caller only
            // as a notice, and notices need a queue (#1296).
            Some("wiki") if name == super::wiki::CREATE_WIKI_PAGE => {
                optional.wiki && optional.queue
            }
            Some("wiki") => optional.wiki,
            Some("adr") => optional.adr,
            Some("recall") => optional.recall,
            _ => true,
        }
}

/// The `tools/list` payload one deployment sends: [`super::definitions`], less
/// any tool it does not [`offered`].
pub fn offered_definitions(optional: Optional) -> Value {
    Value::Array(
        SERVED
            .iter()
            .filter(|&&name| offered(name, optional))
            .map(|&name| definition(name))
            .collect(),
    )
}
