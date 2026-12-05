//! `GB116`: an unbounded `BlinkBlox` field reaches a server sink.
//!
//! `GB902` joins a schema field to the sink by name. This rule adds the schema
//! type: `u8` and `i16` carry a width, but `f64` and `string` do not. When a
//! field declared without a range or length bound reaches state, the IDL has
//! validated the type and not the value.
//!
//! The first version reuses `GB902`'s sink labels and only reports fields whose
//! declaration is unbounded. `WriteValidations` and generated writers are not
//! re-modelled here; `GB911` owns the schema-wide switch.

use std::collections::BTreeMap;

use plut_core::{Finding, Project, Severity, SourceFile};
use plut_syntax::LexedFile;

use crate::gb902::schema::Schema;
use crate::gb902::{self};

pub static GB116: crate::RuleMeta = crate::RuleMeta {
    id: "GB116",
    name: "unbounded-blink-field-reaches-sink",
    severity: Severity::Warning,
    confidence: plut_core::Confidence::Medium,
    cwe: None,
    targets: crate::TargetMask::ROBLOX,
    contexts: crate::ContextMask::SERVER,
    summary: "a BlinkBlox client field has no declared range and reaches a sink",
    default_enabled: false,
};

/// Whether the rule should run under these switches.
#[must_use]
pub fn enabled(switches: &BTreeMap<String, String>) -> bool {
    match switches.get(GB116.id).map(String::as_str) {
        Some("off") => false,
        Some("on") => true,
        _ => GB116.default_enabled,
    }
}

/// Report unbounded client fields that reach a sink.
#[must_use]
pub fn check(
    project: &Project,
    sources: &[(SourceFile, LexedFile)],
    switches: &BTreeMap<String, String>,
) -> Vec<Finding> {
    if !enabled(switches) {
        return Vec::new();
    }

    let schema = Schema::load(project);
    if schema.is_empty() {
        return Vec::new();
    }

    // `GB116` is a refinement of `GB902`; run the sink join even when the user
    // only enabled this rule.
    let mut switches = switches.clone();
    switches.insert(gb902::GB902.id.to_owned(), "on".to_owned());

    gb902::check_labelled(project, sources, &switches)
        .into_iter()
        .filter_map(|(finding, label)| refine(finding, &label, &schema))
        .collect()
}

fn refine(mut finding: Finding, label: &gb902::Label, schema: &Schema) -> Option<Finding> {
    let field = label.field.as_deref()?;
    let event = schema.get(&label.event)?;
    if !event.is_unbounded(field) {
        return None;
    }
    let ty = event.field_type(field)?;
    let sink = finding
        .message
        .split_once(" reaches ")
        .map_or("a sink", |(_, sink)| sink);

    GB116.id.clone_into(&mut finding.rule);
    finding.severity = GB116.severity;
    finding.message = format!(
        "the unbounded field '{field}: {ty}' from event '{}' reaches {sink}",
        label.event
    );
    finding.help = Some(format!(
        "BlinkBlox validates the type, not an undeclared range. Declare a bound in the \
         schema, such as `{field}: {ty}(0..100)` or `{field}: string(0..64)`, or validate \
         the value before this sink. The event is declared in {}:{}.",
        event.path.display(),
        event.line
    ));
    finding.exploit = Some(
        "A client can send a value outside every expected range because the schema does not \
         reject it."
            .to_owned(),
    );
    finding.remediation = Some(format!(
        "Declare the range in the IDL (`{field}: {ty}(0..100)` or          `{field}: string(0..64)`), or validate the field in the handler before the sink."
    ));

    Some(finding)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use plut_core::{FileKind, ModelSource, Project, RunContext, SourceFile};
    use plut_syntax::ParsedFile;

    use super::check;

    static NEXT: AtomicUsize = AtomicUsize::new(0);

    fn switches() -> BTreeMap<String, String> {
        BTreeMap::from([("GB116".to_owned(), "on".to_owned())])
    }

    fn project_with_blink(source: &str) -> Project {
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("plut-gb116-{}-{number}.blink", std::process::id()));
        std::fs::write(&path, source).expect("temporary schema is writable");

        Project {
            root: std::env::temp_dir(),
            files: vec![SourceFile {
                path: path.clone(),
                relative: PathBuf::from("net.blink"),
                kind: FileKind::Blink,
                instance_path: "ReplicatedStorage/Net".to_owned(),
                class_name: "ModuleScript".to_owned(),
                run_context: RunContext::Shared,
            }],
            generated: 0,
            dependencies: Vec::new(),
            aliases: Vec::new(),
            model: ModelSource::Suffixes,
            notes: Vec::new(),
        }
    }

    fn source_file() -> SourceFile {
        SourceFile {
            path: "Hit.server.luau".into(),
            relative: PathBuf::from("Hit.server.luau"),
            kind: FileKind::Luau,
            instance_path: "ServerScriptService/Hit".to_owned(),
            class_name: "Script".to_owned(),
            run_context: RunContext::Server,
        }
    }

    fn check_project(blink: &str, source: &str) -> usize {
        let project = project_with_blink(blink);
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let sources = vec![(source_file(), parsed.lexed())];
        let findings = check(&project, &sources, &switches());
        let _ = std::fs::remove_file(&project.files[0].path);
        findings.len()
    }

    fn schema(ty: &str) -> String {
        format!(
            "event Hit {{\n From: Client,\n Type: Reliable,\n Call: SingleSync,\n Rate: 10,\n Data: (Damage: {ty})\n}}\n"
        )
    }

    const SINK: &str =
        "Net.Hit.On(function(player, damage)\n\tplayer.leaderstats.Coins.Value += damage\nend)";

    #[test]
    fn fires_on_an_unbounded_f64() {
        assert_eq!(check_project(&schema("f64"), SINK), 1);
    }

    #[test]
    fn fires_on_an_unbounded_string() {
        assert_eq!(check_project(&schema("string"), SINK), 1);
    }

    #[test]
    fn fires_on_an_open_range() {
        assert_eq!(check_project(&schema("f64(0..)"), SINK), 1);
    }

    #[test]
    fn ignores_a_bounded_integer() {
        assert_eq!(check_project(&schema("u8(..100)"), SINK), 0);
    }

    #[test]
    fn ignores_a_closed_float_range() {
        assert_eq!(check_project(&schema("f64(0..100)"), SINK), 0);
    }

    #[test]
    fn ignores_a_bounded_string() {
        assert_eq!(check_project(&schema("string(0..64)"), SINK), 0);
    }

    #[test]
    fn ignores_a_field_that_never_reaches_a_sink() {
        assert_eq!(
            check_project(
                &schema("f64"),
                "Net.Hit.On(function(player, damage)\n\tprint(damage)\nend)"
            ),
            0
        );
    }
}
