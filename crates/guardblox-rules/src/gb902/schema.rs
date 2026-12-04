//! The client events declared by a project's `.blink` files.
//!
//! The schema index is deliberately shallow: it answers which fields a handler for a
//! `From: Client` event receives, and whether those fields are positional or a table.
//! Named structs are resolved by their last name segment, which is what a handler names
//! when it reads a field.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use guardblox_core::{FileKind, Project};
use guardblox_syntax::blink::{self, Data, Field, Idl};

/// One client event, with the shape of its `Data` payload.
#[derive(Debug, Clone)]
pub struct EventSchema {
    pub path: PathBuf,
    pub line: usize,
    pub shape: Shape,
    /// Field name to the declared Blink type, for `GB116`.
    pub fields: BTreeMap<String, String>,
}

impl EventSchema {
    /// The declared type of one field.
    #[must_use]
    pub fn field_type(&self, field: &str) -> Option<&str> {
        self.fields.get(field).map(String::as_str)
    }

    /// Whether the field has no declared range or length bound.
    #[must_use]
    pub fn is_unbounded(&self, field: &str) -> bool {
        self.field_type(field).is_some_and(is_unbounded_type)
    }
}

/// The values a handler receives from an event.
#[derive(Debug, Clone)]
pub enum Shape {
    /// One value without named fields, such as `Data: u16`.
    Value,
    /// A type pack: one value per element, in declaration order.
    Pack(Vec<String>),
    /// One table whose fields are named.
    Struct(BTreeSet<String>),
}

/// Every `From: Client` event in the project, by its last name segment.
#[derive(Debug, Default)]
pub struct Schema {
    events: BTreeMap<String, EventSchema>,
}

impl Schema {
    /// Read every `.blink` file in the project.
    #[must_use]
    pub fn load(project: &Project) -> Self {
        let mut events = BTreeMap::new();

        for file in &project.files {
            if file.kind != FileKind::Blink {
                continue;
            }
            let Ok(source) = std::fs::read_to_string(&file.path) else {
                continue;
            };
            collect(&blink::parse(&source), &file.relative, &mut events);
        }

        Self { events }
    }

    /// The declaration for an event name.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&EventSchema> {
        self.events.get(name)
    }

    /// Whether any client event was declared.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }
}

fn collect(idl: &Idl, path: &std::path::Path, events: &mut BTreeMap<String, EventSchema>) {
    for event in &idl.events {
        if event.from() != Some("Client") {
            continue;
        }
        let Some((shape, fields)) = shape(idl, &event.data) else {
            continue;
        };
        events
            .entry(event.name.clone())
            .or_insert_with(|| EventSchema {
                path: path.to_path_buf(),
                line: event.line,
                shape,
                fields,
            });
    }
}

fn shape(idl: &Idl, data: &Data) -> Option<(Shape, BTreeMap<String, String>)> {
    match data {
        Data::None => None,
        Data::Named(name) => idl
            .resolve_struct(name)
            .map_or(Some((Shape::Value, BTreeMap::new())), |item| {
                Some((struct_shape(&item.fields)?, field_types(&item.fields)))
            }),
        Data::Pack(fields) => {
            let labels = fields
                .iter()
                .enumerate()
                .map(|(index, field)| label(field, index))
                .collect::<Vec<_>>();
            let types = fields
                .iter()
                .enumerate()
                .map(|(index, field)| (label(field, index), field.ty.clone()))
                .collect();
            (!labels.is_empty()).then_some((Shape::Pack(labels), types))
        }
        Data::Struct(fields) => Some((struct_shape(fields)?, field_types(fields))),
    }
}

fn field_types(fields: &[Field]) -> BTreeMap<String, String> {
    fields
        .iter()
        .filter_map(|field| field.name.clone().map(|name| (name, field.ty.clone())))
        .collect()
}

/// Whether a Blink type has no declared range or length bound.
///
/// `u8` and `i16` are bounded by their width. `f32`, `f64`, `f16` and `string`
/// are unbounded unless the declaration adds `(...)`. An open range (`0..` or
/// `..100`) is still unbounded.
#[must_use]
pub fn is_unbounded_type(ty: &str) -> bool {
    let ty = ty.trim().trim_end_matches('?');
    let ty = ty.split('[').next().unwrap_or(ty);
    let (base, range) = ty.split_once('(').map_or((ty, None), |(base, range)| {
        (base, Some(range.trim_end_matches(')')))
    });

    match base.trim() {
        "f16" | "f32" | "f64" | "string" => range.is_none_or(|range| !bounded_range(range)),
        _ => false,
    }
}

fn bounded_range(range: &str) -> bool {
    let range = range.trim();
    if let Some((lower, upper)) = range.split_once("..") {
        !lower.trim().is_empty() && !upper.trim().is_empty()
    } else {
        !range.is_empty()
    }
}

fn struct_shape(fields: &[Field]) -> Option<Shape> {
    let names = fields
        .iter()
        .filter_map(|field| field.name.clone())
        .collect::<BTreeSet<_>>();
    (!names.is_empty()).then_some(Shape::Struct(names))
}

/// The generated parameter name for a pack element.
fn label(field: &Field, index: usize) -> String {
    field
        .name
        .clone()
        .unwrap_or_else(|| format!("Value{}", index + 1))
}
