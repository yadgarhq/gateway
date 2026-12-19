//! `create_project`'s catalogue entry (ADR-1767), split out of
//! [`super::definition`] for the function-size ceiling and `tools.rs`'s
//! file-size ceiling.
//!
//! The call itself is not here: `http::creating` serves it through
//! `crate::project::Validator::register_private`.

use serde_json::{json, Value};

/// The title, description and input schema.
pub(super) fn definition() -> (&'static str, &'static str, Value) {
    (
        "Create your private project",
        "Register your own private project for a repository, at \
         local/<your-user-uuid>/<owner>/<repo>, and answer its row in the \
         list_projects shape (`path`, `status`, `kind` private, `access` \
         owner). Needs no x-yadgar-project header. Idempotent: a repeat for a \
         repository you already registered answers the existing row, so a \
         retry is safe. Creates only your own private project; organisation \
         projects are registered by the seeder from the organisation's \
         GitOps declaration, never here.",
        json!({
            "type": "object",
            "properties": {
                "repo": {
                    "type": "string",
                    "description": "<owner>/<repo> in canonical form: the repository's \
                                    origin URL without the host and scheme, with one \
                                    trailing .git removed, in lowercase \
                                    (e.g. git@github.com:YadgarHQ/Gateway.git is \
                                    yadgarhq/gateway)",
                },
                "display_name": {
                    "type": "string",
                    "description": "Optional. Empty or absent means the last segment of \
                                    `repo`. On a repeat the stored name is kept",
                },
            },
            "required": ["repo"],
            "additionalProperties": false,
        }),
    )
}
