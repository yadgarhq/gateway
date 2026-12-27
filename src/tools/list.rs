//! `list_projects`' catalogue entry, split out of `definition` for
//! the function-size ceiling, and out of `tools.rs` since block B6 for the
//! 500-line file ceiling (#793 allows the split). The body is unchanged.

use serde_json::{json, Value};

/// `list_projects`' catalogue entry.
pub(super) fn definition() -> (&'static str, &'static str, Value) {
    (
        "List your projects",
        "List the projects you may reach: every organisation project one of \
         your teams is granted, with `access` read or readWrite, and your own \
         private and local projects, with `access` owner. Each entry carries \
         `name`, `id`, `status` (active or archived), `kind` (root, project, \
         private or local) and `access`. \
         Needs no x-yadgar-project header. Takes no arguments except \
         `page_token`, the `next_page_token` of the previous page.",
        json!({
            "type": "object",
            "properties": {
                "page_token": {
                    "type": "string",
                    "description": "The next_page_token a previous call answered",
                },
            },
            "additionalProperties": false,
        }),
    )
}
