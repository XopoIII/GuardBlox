//! A reader for the `BlinkBlox` IDL (`.blink`).
//!
//! The format is line oriented: `option Name = value` at the top, `event Name { ... }` with
//! `Key: value` fields, and a `Data: struct { field: type, ... }` body. This reader is
//! deliberately small: it does not validate the IDL, it only reports what the schema says
//! so a rule can ask whether a client event has a rate limit.

/// One IDL file.
#[derive(Debug, Default)]
pub struct Idl {
    pub options: Vec<Option_>,
    pub events: Vec<Event>,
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
    pub line: usize,
    pub fields: Vec<(String, String)>,
    pub data: Vec<Field>,
}

/// One field of a `struct`.
#[derive(Debug)]
pub struct Field {
    pub name: String,
    pub ty: String,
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
}

/// Parse an IDL file.
#[must_use]
pub fn parse(source: &str) -> Idl {
    let mut idl = Idl::default();
    let mut event: Option<Event> = None;
    let mut depth = 0usize;
    let mut in_data = false;

    for (number, raw) in source.lines().enumerate() {
        let line = strip_comment(raw).trim();
        if line.is_empty() {
            continue;
        }

        if let Some(current) = event.as_mut() {
            if line.starts_with('}') {
                depth = depth.saturating_sub(1);
                if depth == 0 || (in_data && depth == 1) {
                    in_data = false;
                }
                if depth == 0 {
                    idl.events.push(event.take().expect("event is open"));
                }
                continue;
            }

            if in_data {
                if let Some(field) = parse_field(line) {
                    current.data.push(field);
                }
                depth += line.matches('{').count();
                depth = depth.saturating_sub(line.matches('}').count());
                continue;
            }

            if line.starts_with("Data:") && line.contains("struct") {
                // A struct can be written on one line or spread over several.
                if let (Some(open), Some(close)) = (line.find('{'), line.rfind('}')) {
                    if close > open {
                        for part in line[open + 1..close].split(',') {
                            if let Some(field) = parse_field(part.trim()) {
                                current.data.push(field);
                            }
                        }
                        continue;
                    }
                }

                in_data = true;
                depth += 1;
                continue;
            }

            if let Some((key, value)) = parse_pair(line) {
                current.fields.push((key, value));
            }
            continue;
        }

        if let Some(rest) = line.strip_prefix("option ") {
            if let Some((name, value)) = parse_option(rest) {
                idl.options.push(Option_ {
                    name,
                    value,
                    line: number + 1,
                });
            }
            continue;
        }

        if line.starts_with("event ") {
            let name = line
                .trim_start_matches("event ")
                .split_whitespace()
                .next()
                .unwrap_or_default()
                .to_owned();
            event = Some(Event {
                name,
                line: number + 1,
                fields: Vec::new(),
                data: Vec::new(),
            });
            depth = line.matches('{').count();
        }
    }

    idl
}

fn strip_comment(line: &str) -> &str {
    match line.find("--") {
        Some(index) => &line[..index],
        None => line,
    }
}

fn parse_option(body: &str) -> Option<(String, String)> {
    let (key, value) = body.split_once('=')?;
    Some((
        key.trim().to_owned(),
        value.trim().trim_matches('"').to_owned(),
    ))
}

fn parse_pair(line: &str) -> Option<(String, String)> {
    let (key, value) = line.split_once(':')?;
    let value = value.trim().trim_end_matches(',').trim();
    Some((key.trim().to_owned(), value.to_owned()))
}

fn parse_field(line: &str) -> Option<Field> {
    let (name, ty) = line.split_once(':')?;
    let ty = ty.trim().trim_end_matches(',').trim();
    if ty.is_empty() {
        return None;
    }
    Some(Field {
        name: name.trim().to_owned(),
        ty: ty.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::parse;

    const SAMPLE: &str = r"
option WriteValidations = true
option MaxPacketSize = 128

event Intent {
    From: Client,
    Type: Reliable,
    Call: SingleSync,
    Rate: 30,
    Burst: 40,
    Data: struct { action: u8(1..64), choice: u8(0..255), sequence: u32 }
}

event Snapshot {
    From: Server,
    Type: Unreliable,
    Data: struct { id: u32 }
}
";

    #[test]
    fn reads_options() {
        let idl = parse(SAMPLE);
        assert_eq!(idl.option("WriteValidations"), Some("true"));
        assert_eq!(idl.option("MaxPacketSize"), Some("128"));
    }

    #[test]
    fn reads_events_and_directions() {
        let idl = parse(SAMPLE);
        assert_eq!(idl.events.len(), 2);
        assert_eq!(idl.events[0].name, "Intent");
        assert_eq!(idl.events[0].from(), Some("Client"));
        assert_eq!(idl.events[1].from(), Some("Server"));
    }

    #[test]
    fn reads_rate_and_fields() {
        let idl = parse(SAMPLE);
        assert_eq!(idl.events[0].field("Rate"), Some("30"));
        assert_eq!(idl.events[0].data.len(), 3);
        assert_eq!(idl.events[0].data[0].name, "action");
        assert_eq!(idl.events[0].data[0].ty, "u8(1..64)");
    }

    #[test]
    fn ignores_comments() {
        let idl = parse("-- event Nope {\nevent Real {\n From: Client,\n Rate: 5,\n}\n");
        assert_eq!(idl.events.len(), 1);
        assert_eq!(idl.events[0].name, "Real");
    }
}
