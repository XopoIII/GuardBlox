//! JSON output. Stable schema, versioned, one object per finding plus a summary.

use guardblox_core::Finding;
use serde_json::{Value, json};

/// The schema version. Bumped only on a breaking change.
pub const SCHEMA: u32 = 1;

/// Render findings as JSON.
pub fn render(files: usize, findings: &[Finding]) -> Result<String, serde_json::Error> {
    let document = json!({
        "schema": SCHEMA,
        "files": files,
        "findings": findings,
    });

    serde_json::to_string_pretty(&document)
}

/// The same document as a value, for callers that embed it.
pub fn document(files: usize, findings: &[Finding]) -> Value {
    json!({
        "schema": SCHEMA,
        "files": files,
        "findings": findings,
    })
}
