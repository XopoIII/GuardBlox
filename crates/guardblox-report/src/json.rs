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

/// The same document with extra top-level fields, such as the Studio context.
pub fn document_with(files: usize, findings: &[Finding], extra: Value) -> Value {
    let mut document = document(files, findings);

    if let (Some(object), Some(extra)) = (document.as_object_mut(), extra.as_object()) {
        for (key, value) in extra {
            object.insert(key.clone(), value.clone());
        }
    }

    document
}

/// Render the document with extra top-level fields.
pub fn render_with(
    files: usize,
    findings: &[Finding],
    extra: Value,
) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(&document_with(files, findings, extra))
}
