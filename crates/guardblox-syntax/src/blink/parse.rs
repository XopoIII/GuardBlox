//! The line-oriented parser behind [`super::parse`].

use super::{Data, Event, Field, Idl, Option_, Struct};

/// A `Data:` body that continues on the next line.
struct DataBuilder {
    text: String,
    depth: usize,
    line: usize,
}

impl DataBuilder {
    fn start(text: &str, line: usize) -> Option<Self> {
        let text = text.trim().trim_end_matches(',').to_owned();
        let depth = delimiter_delta(&text);
        let multiline = depth > 0
            && (text.starts_with("struct") || text.starts_with('('))
            && text.contains(['{', '(']);
        multiline.then_some(Self {
            text,
            depth: usize::try_from(depth).unwrap_or(0),
            line,
        })
    }

    fn push(&mut self, text: &str) {
        let delta = delimiter_delta(text);
        if delta < 0 {
            self.depth = self.depth.saturating_sub(delta.unsigned_abs());
        } else {
            self.depth += usize::try_from(delta).unwrap_or(0);
        }
        self.text.push('\n');
        self.text.push_str(text);
    }
}

/// The parser's position between lines.
#[derive(Default)]
struct State {
    scope: Vec<String>,
    event: Option<Event>,
    structure: Option<Struct>,
    data: Option<DataBuilder>,
    pending_field: String,
    struct_depth: usize,
    skip_depth: usize,
}

/// Parse an IDL file.
#[must_use]
pub fn parse(source: &str) -> Idl {
    let mut idl = Idl::default();
    let mut state = State::default();

    for (number, raw) in source.lines().enumerate() {
        let line = strip_comment(raw).trim();
        if !line.is_empty() {
            state.step(&mut idl, line, number + 1);
        }
    }

    idl
}

impl State {
    fn step(&mut self, idl: &mut Idl, line: &str, number: usize) {
        if let Some(builder) = self.data.as_mut() {
            builder.push(line);
            if builder.depth == 0 {
                let builder = self.data.take().expect("data builder is open");
                if let Some(current) = self.event.as_mut() {
                    current.data = parse_data(&builder.text, builder.line);
                }
            }
            return;
        }

        if self.skip_depth > 0 {
            self.skip_depth = update_depth(self.skip_depth, line);
            return;
        }

        if self.event.is_some() {
            self.event_line(idl, line, number);
            return;
        }

        if self.structure.is_some() {
            self.struct_line(idl, line, number);
            return;
        }

        self.top_line(idl, line, number);
    }

    fn event_line(&mut self, idl: &mut Idl, line: &str, number: usize) {
        let current = self.event.as_mut().expect("event is open");

        if line == "}" {
            idl.events.push(self.event.take().expect("event is open"));
        } else if let Some(rest) = line.strip_prefix("Data:") {
            let rest = rest.trim();
            if let Some(builder) = DataBuilder::start(rest, number) {
                self.data = Some(builder);
            } else {
                current.data = parse_data(rest, number);
            }
        } else if let Some((key, value)) = parse_pair(line) {
            current.fields.push((key, value));
        }
    }

    fn struct_line(&mut self, idl: &mut Idl, line: &str, number: usize) {
        let current = self.structure.as_mut().expect("struct is open");

        if self.struct_depth > 0 {
            self.pending_field.push('\n');
            self.pending_field.push_str(line);
            self.struct_depth = update_depth(self.struct_depth, line);
            if self.struct_depth == 0 {
                if let Some(field) = parse_struct_field(&self.pending_field, number) {
                    current.fields.push(field);
                }
                self.pending_field.clear();
            }
            return;
        }

        if line == "}" {
            idl.structs
                .push(self.structure.take().expect("struct is open"));
        } else if !line.starts_with("..") {
            let delta = delimiter_delta(line);
            if delta > 0 {
                line.clone_into(&mut self.pending_field);
                self.struct_depth = usize::try_from(delta).unwrap_or(0);
            } else if let Some(field) = parse_struct_field(line, number) {
                current.fields.push(field);
            }
        }
    }

    fn top_line(&mut self, idl: &mut Idl, line: &str, number: usize) {
        if line == "}" {
            self.scope.pop();
            return;
        }

        if let Some(name) = line.strip_prefix("scope ") {
            self.scope.push(declaration_name(name));
            return;
        }

        if let Some(rest) = line.strip_prefix("option ")
            && let Some((name, value)) = parse_option(rest)
        {
            idl.options.push(Option_ {
                name,
                value,
                line: number,
            });
            return;
        }

        if let Some(rest) = line.strip_prefix("event ") {
            let mut current = Event {
                name: declaration_name(rest),
                scope: self.scope.clone(),
                line: number,
                fields: Vec::new(),
                data: Data::None,
            };
            if let Some(body) = inline_body(line) {
                parse_event_fields(&mut current, body, number);
                idl.events.push(current);
            } else {
                self.event = Some(current);
            }
            return;
        }

        if let Some(rest) = line.strip_prefix("struct ") {
            let mut current = Struct {
                name: declaration_name(rest)
                    .split('<')
                    .next()
                    .unwrap_or_default()
                    .to_owned(),
                scope: self.scope.clone(),
                line: number,
                fields: Vec::new(),
            };
            if let Some(body) = inline_body(line) {
                current.fields = parse_struct_fields(body, number);
                idl.structs.push(current);
            } else {
                self.structure = Some(current);
            }
            return;
        }

        // `enum`, `map`, `set`, `function` and `import` bodies are not read; skip them
        // rather than treating a line inside one as a declaration.
        if line.contains('{') && !line.contains('}') {
            self.skip_depth = 1;
        }
    }
}

/// The body of a declaration written on one line: `event X { ... }`.
fn inline_body(line: &str) -> Option<&str> {
    let open = line.find('{')?;
    let close = line.rfind('}')?;
    (close > open).then(|| &line[open + 1..close])
}

fn parse_event_fields(event: &mut Event, body: &str, line: usize) {
    for part in split_top_level(body) {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((key, value)) = parse_pair(part) {
            if key == "Data" {
                event.data = parse_data(&value, line);
            } else {
                event.fields.push((key, value));
            }
        }
    }
}

fn parse_data(text: &str, line: usize) -> Data {
    let text = text.trim().trim_end_matches(',').trim();
    if text.is_empty() {
        return Data::None;
    }

    if text.starts_with("struct")
        && let (Some(open), Some(close)) = (text.find('{'), text.rfind('}'))
        && close > open
    {
        return Data::Struct(parse_struct_fields(&text[open + 1..close], line));
    }

    if text.starts_with('(') && text.ends_with(')') {
        return Data::Pack(parse_pack(&text[1..text.len() - 1], line));
    }

    Data::Named(text.to_owned())
}

fn parse_struct_fields(text: &str, line: usize) -> Vec<Field> {
    split_top_level(text)
        .into_iter()
        .filter(|part| !part.trim().is_empty() && !part.trim().starts_with(".."))
        .filter_map(|part| parse_struct_field(part, line))
        .collect()
}

fn parse_pack(text: &str, line: usize) -> Vec<Field> {
    split_top_level(text)
        .into_iter()
        .filter(|part| !part.trim().is_empty())
        .map(|part| {
            if let Some((name, ty)) = part.split_once(':') {
                Field {
                    name: Some(clean_name(name)),
                    ty: ty.trim().trim_end_matches(',').trim().to_owned(),
                    line,
                }
            } else {
                Field {
                    name: None,
                    ty: part.trim().to_owned(),
                    line,
                }
            }
        })
        .collect()
}

fn parse_struct_field(text: &str, line: usize) -> Option<Field> {
    let (name, ty) = text.split_once(':')?;
    let name = clean_name(name);
    let ty = ty.trim().trim_end_matches(',').trim();
    if name.is_empty() || ty.is_empty() {
        return None;
    }
    Some(Field {
        name: Some(name),
        ty: ty.to_owned(),
        line,
    })
}

fn clean_name(name: &str) -> String {
    let name = name.trim();
    let name = name
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(name);
    name.trim_matches('"').to_owned()
}

fn parse_pair(line: &str) -> Option<(String, String)> {
    let (key, value) = line.split_once(':')?;
    let value = value.trim().trim_end_matches(',').trim();
    Some((key.trim().to_owned(), value.to_owned()))
}

fn parse_option(body: &str) -> Option<(String, String)> {
    let (key, value) = body.split_once('=')?;
    Some((
        key.trim().to_owned(),
        value.trim().trim_matches('"').to_owned(),
    ))
}

/// The first word of a declaration, without the opening brace.
fn declaration_name(text: &str) -> String {
    text.trim_start()
        .split([' ', '{'])
        .next()
        .unwrap_or_default()
        .to_owned()
}

fn strip_comment(line: &str) -> &str {
    match line.find("--") {
        Some(index) => &line[..index],
        None => line,
    }
}

/// The number of block delimiters opened on one line.
fn delimiter_delta(line: &str) -> isize {
    let mut delta = 0isize;
    for character in line.chars() {
        match character {
            '{' | '(' => delta += 1,
            '}' | ')' => delta -= 1,
            _ => {}
        }
    }
    delta
}

fn update_depth(depth: usize, line: &str) -> usize {
    let delta = delimiter_delta(line);
    if delta < 0 {
        depth.saturating_sub(delta.unsigned_abs())
    } else {
        depth + usize::try_from(delta).unwrap_or(0)
    }
}

/// Split on commas that are not inside braces, brackets or parentheses.
fn split_top_level(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0isize;
    let mut start = 0usize;

    for (index, character) in text.char_indices() {
        match character {
            '{' | '(' | '[' => depth += 1,
            '}' | ')' | ']' => depth -= 1,
            ',' if depth == 0 => {
                out.push(&text[start..index]);
                start = index + character.len_utf8();
            }
            _ => {}
        }
    }

    out.push(&text[start..]);
    out
}
