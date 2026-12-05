//! `GB902`: a field from a `BlinkBlox` client event becomes authoritative server state.
//!
//! The `.blink` schema tells the server what a client may send. `BlinkBlox` validates the
//! shape, type and range of every value; it does not decide whether the game should trust
//! the value. This rule joins the schema to the server handler: a field declared under
//! `From: Client` that reaches `.Value`, a privileged call, Humanoid state, a transform or
//! a saved profile is reported by the name the schema gives it.
//!
//! The generic rules (`GB101`, `GB103`, `GB105`, `GB109`, `GB905`) already report the same
//! sinks by the handler parameter name. `GB902` is the specific rule for a project with an
//! IDL, so the analyzer drops the generic finding at the same span and keeps this one.

pub(crate) mod schema;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};

use plut_core::{Finding, Project, RunContext, Severity, SourceFile, Span};
use plut_syntax::LexedFile;
use plut_syntax::full_moon::tokenizer::Symbol;

use crate::blinknet;
use crate::gb101::calls::{self, LocalFn};
use crate::gb101::handler::Handler;
use crate::gb101::scan::{call_at, guarded_mask, sanitized, tainted_in};
use crate::gb103::flow;
use crate::tokens::Significant;
use crate::{ContextMask, RuleMeta};

use schema::{EventSchema, Schema, Shape};

/// `GB902` is a project-level rule: it joins the IDL to the server handlers.
pub static GB902: RuleMeta = RuleMeta {
    id: "GB902",
    name: "blinkblox-client-field-becomes-authoritative",
    severity: Severity::Error,
    confidence: plut_core::Confidence::High,
    cwe: Some(639),
    targets: crate::TargetMask::ROBLOX,
    contexts: ContextMask::SERVER,
    summary: "a field from a BlinkBlox client event reaches authoritative server state",
    default_enabled: false,
};

/// A field name from the schema, carried along with the tainted value.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Label {
    pub(crate) event: String,
    pub(crate) field: Option<String>,
}

/// One handler body to inspect. `labels` names the parameters that arrived from the schema.
struct Work {
    body: Handler,
    labels: BTreeMap<String, Label>,
}

/// Whether the rule should run under these switches.
#[must_use]
pub fn enabled(switches: &BTreeMap<String, String>) -> bool {
    match switches.get(GB902.id).map(String::as_str) {
        Some("off") => false,
        Some("on") => true,
        _ => GB902.default_enabled,
    }
}

/// Whether a generic rule finding is replaced by a `GB902` finding at the same span.
#[must_use]
pub fn supersedes(finding: &Finding, specific: &[Finding]) -> bool {
    matches!(
        finding.rule.as_str(),
        "GB101" | "GB103" | "GB105" | "GB109" | "GB905"
    ) && specific
        .iter()
        .any(|item| item.path == finding.path && item.span == finding.span)
}

/// Report schema fields that reach authoritative state.
#[must_use]
pub fn check(
    project: &Project,
    sources: &[(SourceFile, LexedFile)],
    switches: &BTreeMap<String, String>,
) -> Vec<Finding> {
    check_labelled(project, sources, switches)
        .into_iter()
        .map(|(finding, _)| finding)
        .collect()
}

/// The same findings with the schema label attached, for a rule that needs the field
/// declaration (`GB116`).
#[must_use]
pub(crate) fn check_labelled(
    project: &Project,
    sources: &[(SourceFile, LexedFile)],
    switches: &BTreeMap<String, String>,
) -> Vec<(Finding, Label)> {
    if !enabled(switches) {
        return Vec::new();
    }

    let schema = Schema::load(project);
    if schema.is_empty() {
        return Vec::new();
    }

    let with_keepblox = crate::gb901::dependencies_contain_keepblox(&project.dependencies);
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let mut followed = BTreeSet::new();
    let mut origins = BTreeMap::new();

    for (file_index, (file, lexed)) in sources.iter().enumerate() {
        if file.run_context != RunContext::Server {
            continue;
        }

        let tokens = Significant::from_lexed(lexed);
        let functions = calls::collect(&tokens);
        let mut queue = handlers(&tokens, &schema);
        for work in &queue {
            if let Some(label) = work.labels.values().next() {
                origins.insert((file_index, work.body.start), label.event.clone());
            }
        }

        while let Some(work) = queue.pop() {
            let tainted = work.body.tainted(&tokens);
            let labels = labelled(
                &work.body,
                &tokens,
                &work.labels,
                &work_shape(&work, &schema),
            );

            for (span, sink, value) in sinks(&work.body, &tokens, &tainted, with_keepblox) {
                let Some(mut label) = labels.get(&value).cloned() else {
                    continue;
                };
                if label.field.is_none()
                    && let Some(event) = schema.get(&label.event)
                    && let Shape::Struct(fields) = &event.shape
                    && let Some(field) = field_at(&tokens, &work.body, span, &value, fields)
                {
                    label.field = Some(field);
                }

                if !seen.insert((file.relative.clone(), span.start)) {
                    continue;
                }
                let item = finding(file, lexed, span, &label, &sink, &schema, &[]);
                out.push((item, label));
            }

            follow(
                &mut queue,
                &mut followed,
                &tokens,
                &work.body,
                &labels,
                &functions,
            );
        }
    }

    for hit in flow::walk(project, sources, cross_sinks) {
        let Some(event) = origins.get(&hit.origin) else {
            continue;
        };
        let (file, lexed) = &sources[hit.file];
        if !seen.insert((file.relative.clone(), hit.span.start)) {
            continue;
        }
        let label = Label {
            event: event.clone(),
            field: None,
        };
        let item = finding(file, lexed, hit.span, &label, &hit.sink, &schema, &hit.via);
        out.push((item, label));
    }

    out
}

/// Sinks followed across a `require` for `GB902`. Profile writes stay with `GB905`.
fn cross_sinks(
    body: &Handler,
    tokens: &Significant<'_>,
    tainted: &[String],
) -> Vec<(Span, String, String)> {
    let mut out = body.sinks(tokens, tainted);
    out.extend(body.humanoid_sinks(tokens, tainted));
    out.extend(body.transform_sinks(tokens, tainted));
    out
}

fn handlers(tokens: &Significant<'_>, schema: &Schema) -> Vec<Work> {
    let mut out = Vec::new();

    for index in 0..tokens.len() {
        let Some(name) = blinknet::event_name(tokens, index) else {
            continue;
        };
        let Some(event) = schema.get(name) else {
            continue;
        };
        let Some(body) = blinknet::handler(tokens, index) else {
            continue;
        };
        let labels = initial_labels(&body, event, name);
        if !labels.is_empty() {
            out.push(Work { body, labels });
        }
    }

    out
}

fn initial_labels(body: &Handler, event: &EventSchema, name: &str) -> BTreeMap<String, Label> {
    let mut labels = BTreeMap::new();

    match &event.shape {
        Shape::Pack(fields) => {
            for (param, field) in body.params.iter().zip(fields) {
                labels.insert(
                    param.clone(),
                    Label {
                        event: name.to_owned(),
                        field: Some(field.clone()),
                    },
                );
            }
        }
        Shape::Value | Shape::Struct(_) => {
            if let Some(param) = body.params.first() {
                labels.insert(
                    param.clone(),
                    Label {
                        event: name.to_owned(),
                        field: None,
                    },
                );
            }
        }
    }

    labels
}

fn work_shape(work: &Work, schema: &Schema) -> Shape {
    work.labels
        .values()
        .next()
        .and_then(|label| schema.get(&label.event))
        .map_or(Shape::Value, |event| event.shape.clone())
}

fn labelled(
    body: &Handler,
    tokens: &Significant<'_>,
    initial: &BTreeMap<String, Label>,
    shape: &Shape,
) -> BTreeMap<String, Label> {
    let mut labels = initial.clone();

    for _ in 0..3 {
        let before = labels.len();

        for index in body.start..body.end {
            if !tokens.symbol(index, Symbol::Local) {
                continue;
            }
            let Some(name) = tokens.identifier_at(index + 1) else {
                continue;
            };
            let end = tokens.statement_end(index);

            if sanitized(tokens, index, end) {
                labels.remove(name);
                continue;
            }

            let Some(equal) = (index + 2..=end).find(|token| tokens.symbol(*token, Symbol::Equal))
            else {
                continue;
            };
            let keys = labels.keys().cloned().collect::<Vec<_>>();
            let Some(source) = tainted_in(tokens, equal + 1, end, &keys) else {
                continue;
            };
            let Some(label) = labels.get(&source).cloned() else {
                continue;
            };

            let label = if label.field.is_none()
                && let Shape::Struct(fields) = shape
                && let Some(field) = field_in(tokens, equal + 1, end, &source, fields)
            {
                Label {
                    field: Some(field),
                    ..label
                }
            } else {
                label
            };

            labels.insert(name.to_owned(), label);
        }

        if labels.len() == before {
            break;
        }
    }

    labels
}

fn follow(
    queue: &mut Vec<Work>,
    seen: &mut BTreeSet<(usize, String, Option<String>, String)>,
    tokens: &Significant<'_>,
    body: &Handler,
    labels: &BTreeMap<String, Label>,
    functions: &[LocalFn],
) {
    let tainted = labels.keys().cloned().collect::<Vec<_>>();
    let guarded = guarded_mask(tokens, body.start, body.end, &tainted);

    for index in body.start..body.end {
        if guarded[index - body.start] {
            continue;
        }
        let Some(call) = call_at(tokens, index) else {
            continue;
        };
        if call.path.len() != 1 || call.method {
            continue;
        }
        let Some(target) = functions
            .iter()
            .position(|function| function.name == call.path[0])
        else {
            continue;
        };

        for (position, (from, to)) in call.args.iter().enumerate() {
            let Some(source) = tainted_in(tokens, *from, *to, &tainted) else {
                continue;
            };
            let Some(label) = labels.get(&source) else {
                continue;
            };
            let Some(param) = functions[target].params.get(position) else {
                continue;
            };
            if !seen.insert((
                functions[target].start,
                param.clone(),
                label.field.clone(),
                label.event.clone(),
            )) {
                continue;
            }
            queue.push(Work {
                body: Handler::from_parts(
                    vec![param.clone()],
                    functions[target].start,
                    functions[target].end,
                ),
                labels: BTreeMap::from([(param.clone(), label.clone())]),
            });
        }
    }
}

fn sinks(
    body: &Handler,
    tokens: &Significant<'_>,
    tainted: &[String],
    with_keepblox: bool,
) -> Vec<(Span, String, String)> {
    let mut out = body.sinks(tokens, tainted);
    out.extend(body.humanoid_sinks(tokens, tainted));
    out.extend(body.transform_sinks(tokens, tainted));
    if with_keepblox {
        out.extend(body.profile_sinks(tokens, tainted));
    }
    out
}

/// The field a sink names, when the value is a struct and the statement reads one of its fields.
fn field_at(
    tokens: &Significant<'_>,
    body: &Handler,
    span: Span,
    base: &str,
    fields: &BTreeSet<String>,
) -> Option<String> {
    let token = (body.start..body.end).find(|index| {
        tokens
            .span(*index, *index)
            .is_some_and(|item| item.start == span.start)
    })?;
    let start = tokens.statement_start(token);
    let end = tokens.statement_end(start);
    field_in(tokens, start, end, base, fields)
}

fn field_in(
    tokens: &Significant<'_>,
    from: usize,
    to: usize,
    base: &str,
    fields: &BTreeSet<String>,
) -> Option<String> {
    for index in from..=to {
        if !tokens.identifier(index, base) || !tokens.symbol(index + 1, Symbol::Dot) {
            continue;
        }
        let Some(field) = tokens.identifier_at(index + 2) else {
            continue;
        };
        if fields.contains(field) {
            return Some(field.to_owned());
        }
    }

    None
}

fn finding(
    file: &SourceFile,
    lexed: &LexedFile,
    span: Span,
    label: &Label,
    sink: &str,
    schema: &Schema,
    via: &[String],
) -> Finding {
    let (line, column) = lexed.line_index.line_col(span.start);
    let subject = match &label.field {
        Some(field) => format!("the client field '{field}' from event '{}'", label.event),
        None => format!("the client payload of event '{}'", label.event),
    };
    let route = if via.is_empty() {
        String::new()
    } else {
        format!(" through {}", via.join(" -> "))
    };
    let declaration = schema.get(&label.event).map_or_else(String::new, |event| {
        format!(
            " The event is declared in {}:{}.",
            event.path.display(),
            event.line
        )
    });

    Finding {
        rule: GB902.id.to_owned(),
        severity: GB902.severity,
        path: file.relative.clone(),
        line,
        column,
        span,
        message: format!("{subject} reaches {sink}{route}"),
        help: Some(format!(
            "The schema proves the type and range, not that the value is legitimate.{declaration} \
             Derive the value from server state, or clamp it against the game's rules, before \
             writing it."
        )),
        ..Default::default()
    }
}
