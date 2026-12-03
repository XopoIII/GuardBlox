//! A reader for the `BlinkBlox` IDL (`.blink`).
//!
//! The format is line oriented: `option Name = value` at the top, `event Name { ... }` with
//! `Key: value` fields, and a `Data:` body. This reader is deliberately small: it does not
//! validate the IDL, it only reports what the schema says so a rule can ask whether a client
//! event has a rate limit or which fields a handler receives.

mod parse;

#[cfg(test)]
mod tests;

pub use parse::parse;

/// One IDL file.
#[derive(Debug, Default)]
pub struct Idl {
    pub options: Vec<Option_>,
    pub events: Vec<Event>,
    pub structs: Vec<Struct>,
}

/// One `option Name = value` line.
#[derive(Debug)]
pub struct Option_ {
    pub name: String,
    pub value: String,
    pub line: usize,
}

/// One declared event.
#[derive(Debug)]
pub struct Event {
    pub name: String,
    /// The scopes around the declaration, outermost first.
    pub scope: Vec<String>,
    pub line: usize,
    pub fields: Vec<(String, String)>,
    pub data: Data,
}

/// One declared struct.
#[derive(Debug)]
pub struct Struct {
    pub name: String,
    /// The scopes around the declaration, outermost first.
    pub scope: Vec<String>,
    pub line: usize,
    pub fields: Vec<Field>,
}

/// The type carried by an event's `Data` field.
#[derive(Debug, Default)]
pub enum Data {
    /// No `Data:` line.
    #[default]
    None,
    /// A single named type, or a primitive such as `u8`.
    Named(String),
    /// A type pack: several positional values.
    Pack(Vec<Field>),
    /// A struct: one table value with named fields.
    Struct(Vec<Field>),
}

impl Data {
    /// The fields of an inline struct or a type pack.
    #[must_use]
    pub fn fields(&self) -> &[Field] {
        match self {
            Self::Pack(fields) | Self::Struct(fields) => fields,
            Self::None | Self::Named(_) => &[],
        }
    }
}

/// One field of a `struct` or one element of a type pack.
#[derive(Debug)]
pub struct Field {
    /// The declared name. A type pack may leave an element unnamed.
    pub name: Option<String>,
    pub ty: String,
    pub line: usize,
}

impl Idl {
    /// The value of an option, if it is declared.
    #[must_use]
    pub fn option(&self, name: &str) -> Option<&str> {
        self.options
            .iter()
            .find(|option| option.name == name)
            .map(|option| option.value.as_str())
    }

    /// The option line, for a finding.
    #[must_use]
    pub fn option_line(&self, name: &str) -> Option<usize> {
        self.options
            .iter()
            .find(|option| option.name == name)
            .map(|option| option.line)
    }

    /// Resolve a struct by its last name segment, ignoring generic arguments.
    ///
    /// `BlinkBlox` scopes qualify a name such as `Shop.Offer`; a handler only needs the fields
    /// of the struct, so the last segment is enough.
    #[must_use]
    pub fn resolve_struct(&self, name: &str) -> Option<&Struct> {
        let name = name.split('<').next().unwrap_or(name).trim();
        let name = name.rsplit('.').next().unwrap_or(name);
        self.structs.iter().find(|item| item.name == name)
    }
}

impl Event {
    /// The direction the event travels, if declared.
    #[must_use]
    pub fn from(&self) -> Option<&str> {
        self.fields
            .iter()
            .find(|(key, _)| key == "From")
            .map(|(_, value)| value.as_str())
    }

    /// The value of a field such as `Rate`, if declared.
    #[must_use]
    pub fn field(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    /// The declaration path, including its scopes.
    #[must_use]
    pub fn path(&self) -> String {
        if self.scope.is_empty() {
            self.name.clone()
        } else {
            format!("{}.{}", self.scope.join("."), self.name)
        }
    }
}

impl Struct {
    /// The declaration path, including its scopes.
    #[must_use]
    pub fn path(&self) -> String {
        if self.scope.is_empty() {
            self.name.clone()
        } else {
            format!("{}.{}", self.scope.join("."), self.name)
        }
    }
}
