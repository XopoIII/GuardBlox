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
        let Some(shape) = shape(idl, &event.data) else {
            continue;
        };
        events
            .entry(event.name.clone())
            .or_insert_with(|| EventSchema {
                path: path.to_path_buf(),
                line: event.line,
                shape,
            });
    }
}

fn shape(idl: &Idl, data: &Data) -> Option<Shape> {
    match data {
        Data::None => None,
        Data::Named(name) => idl
            .resolve_struct(name)
            .and_then(|item| struct_shape(&item.fields))
            .or(Some(Shape::Value)),
        Data::Pack(fields) => {
            let labels = fields
                .iter()
                .enumerate()
                .map(|(index, field)| label(field, index))
                .collect::<Vec<_>>();
            (!labels.is_empty()).then_some(Shape::Pack(labels))
        }
        Data::Struct(fields) => struct_shape(fields),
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
