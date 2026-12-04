//! Reading a place through the Studio MCP tools.
//!
//! The place is enumerated with one `execute_luau` script per page: a table of scripts
//! would be truncated by the tool's output cap, so each page is a newline-separated list
//! of JSON objects. Sources are read with `script_read`; a name containing a dot is not
//! addressable in dot notation, so those scripts fall back to a component walk in
//! `execute_luau`.

use serde_json::json;

use super::Error;
use super::client::Client;

mod lua;
mod parse;

use lua::{PAGE, READ_PAGE};
use parse::{parse_page, parse_studios, returned_value, source_of};

/// How many scripts one enumeration page asks for. The cap is well under the tool's
/// output limit, which keeps names with long paths from truncating the page.
const PAGE_SIZE: usize = 50;

/// How many source lines one fallback read asks for. `execute_luau` caps its output at
/// 200 lines, so this leaves room for the line count.
const READ_CHUNK: usize = 150;

/// One connected Studio instance.
#[derive(Debug, Clone)]
pub struct Studio {
    pub id: String,
    pub name: String,
    pub place: Option<String>,
}

impl Studio {
    /// A readable identity for a log line.
    #[must_use]
    pub fn describe(&self) -> String {
        match &self.place {
            Some(place) => format!("{} ({}, place {})", self.name, self.id, place),
            None => format!("{} ({})", self.name, self.id),
        }
    }
}

/// One script in the place.
#[derive(Debug, Clone)]
pub struct ScriptRef {
    /// The dot-notation path from `GetFullName`, such as `game.ServerScriptService.Shop`.
    pub path: String,
    /// The parent chain, which stays unambiguous when a name contains a dot.
    pub parts: Vec<String>,
    pub class: String,
    /// The `RunContext` property of a `Script` or `LocalScript`, when the instance has one.
    pub run_context: Option<String>,
}

impl ScriptRef {
    /// The instance path used by the project model.
    #[must_use]
    pub fn instance_path(&self) -> String {
        if self.parts.is_empty() {
            self.path
                .strip_prefix("game.")
                .unwrap_or(&self.path)
                .replace('.', "/")
        } else {
            self.parts.join("/")
        }
    }
}

/// The datamodel a tool call runs against. `Edit` is the saved place; `Server` and
/// `Client` are the playtest datamodels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Datamodel {
    Edit,
    Server,
    Client,
}

impl Datamodel {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Edit => "Edit",
            Self::Server => "Server",
            Self::Client => "Client",
        }
    }
}

/// What Studio says it can analyze right now.
#[derive(Debug, Clone)]
pub struct PlaceState {
    pub datamodel: Datamodel,
    pub mode: Option<String>,
}

/// List the connected Studio instances.
pub fn studios(client: &mut Client) -> Result<Vec<Studio>, Error> {
    let result = client.call("list_roblox_studios", json!({}))?;
    if result.is_error {
        return Err(Error::Tool(result.text.trim().to_owned()));
    }

    parse_studios(&result.json())
}

/// Pick the requested Studio instance, or the only one connected.
pub fn select(studios: Vec<Studio>, requested: Option<&str>) -> Result<Studio, Error> {
    if let Some(requested) = requested {
        let found = studios
            .into_iter()
            .find(|studio| studio.id == requested || studio.name.eq_ignore_ascii_case(requested));

        return found.ok_or_else(|| Error::UnknownStudio(requested.to_owned()));
    }

    match studios.len() {
        0 => Err(Error::NoStudio),
        1 => studios
            .into_iter()
            .next()
            .ok_or_else(|| Error::Protocol("a Studio list disappeared".to_owned())),
        _ => Err(Error::SeveralStudios(
            studios
                .iter()
                .map(|studio| format!("{} ({})", studio.name, studio.id))
                .collect::<Vec<_>>()
                .join(", "),
        )),
    }
}

/// Choose the datamodel the scan can use. A place in play mode has no `Edit` datamodel,
/// so the server datamodel is the next best view of the scripts that run there.
pub fn state(client: &mut Client, studio: &Studio, supported: bool) -> Result<PlaceState, Error> {
    if !supported {
        return Ok(PlaceState {
            datamodel: Datamodel::Edit,
            mode: None,
        });
    }

    let result = client.call("get_studio_state", json!({ "studio_id": studio.id }))?;
    if result.is_error {
        return Err(Error::Tool(result.text.trim().to_owned()));
    }

    let mode = result
        .text
        .lines()
        .find_map(|line| line.strip_prefix("- Current Studio Mode: "))
        .map(|value| value.trim().to_owned());

    let available: Vec<String> = result
        .text
        .lines()
        .find_map(|line| line.strip_prefix("- Available DataModels: "))
        .map_or_default(|list| {
            list.split(',')
                .map(|item| item.trim().to_owned())
                .filter(|item| !item.is_empty())
                .collect()
        });

    let datamodel = if available.iter().any(|item| item == "Edit") {
        Datamodel::Edit
    } else if available.iter().any(|item| item == "Server") {
        Datamodel::Server
    } else if available.iter().any(|item| item == "Client") {
        Datamodel::Client
    } else {
        return Err(Error::Protocol(format!(
            "Studio reports no usable datamodel: {}",
            result.text.trim()
        )));
    };

    Ok(PlaceState { datamodel, mode })
}

/// Enumerate every Lua source container in the place.
pub fn enumerate(
    client: &mut Client,
    studio: &Studio,
    datamodel: Datamodel,
) -> Result<Vec<ScriptRef>, Error> {
    let mut scripts = Vec::new();
    let mut offset = 0;
    let mut pages = 0;

    loop {
        let code = PAGE
            .replace("__OFFSET__", &offset.to_string())
            .replace("__LIMIT__", &PAGE_SIZE.to_string());

        let result = client.call(
            "execute_luau",
            json!({
                "studio_id": studio.id,
                "datamodel_type": datamodel.as_str(),
                "code": code,
            }),
        )?;

        if result.is_error {
            return Err(Error::Tool(result.text.trim().to_owned()));
        }

        let value = returned_value(&result).ok_or_else(|| {
            Error::Protocol(format!(
                "execute_luau returned no string: {}",
                result.text.chars().take(200).collect::<String>()
            ))
        })?;

        let (total, page) = parse_page(&value)?;
        if page.is_empty() {
            break;
        }

        offset += page.len();
        scripts.extend(page);
        pages += 1;

        if offset >= total {
            break;
        }
        if pages > total / PAGE_SIZE + 4 {
            return Err(Error::Protocol(
                "script enumeration did not converge".to_owned(),
            ));
        }
    }

    scripts.sort_by(|left, right| left.path.cmp(&right.path));
    scripts.dedup_by(|left, right| left.path == right.path);
    Ok(scripts)
}

/// Read one script's source.
pub fn read(
    client: &mut Client,
    studio: &Studio,
    script: &ScriptRef,
    datamodel: Datamodel,
) -> Result<String, Error> {
    let result = client.call(
        "script_read",
        json!({
            "studio_id": studio.id,
            "target_file": script.path,
            "should_read_entire_file": true,
        }),
    )?;

    if !result.is_error {
        return source_of(&result);
    }

    let reason = result.text.trim().to_owned();
    match read_parts(client, studio, script, datamodel) {
        Ok(source) => Ok(source),
        Err(Error::Tool(fallback)) => Err(Error::Tool(format!("{reason}; {fallback}"))),
        Err(error) => Err(error),
    }
}

fn read_parts(
    client: &mut Client,
    studio: &Studio,
    script: &ScriptRef,
    datamodel: Datamodel,
) -> Result<String, Error> {
    if script.parts.is_empty() {
        return Err(Error::Tool(
            "the script has no component path to fall back to".to_owned(),
        ));
    }

    let encoded = serde_json::to_string(&script.parts)
        .map_err(|error| Error::Protocol(format!("could not encode a script path: {error}")))?;
    // `READ_PAGE` takes the JSON array as a Lua string literal, so it is encoded twice.
    let parts = serde_json::to_string(&encoded)
        .map_err(|error| Error::Protocol(format!("could not quote a script path: {error}")))?;

    let mut out = String::new();
    let mut first = 1;

    loop {
        let code = READ_PAGE
            .replace("__PARTS__", &parts)
            .replace("__FIRST__", &first.to_string())
            .replace("__LIMIT__", &READ_CHUNK.to_string());

        if std::env::var_os("GUARDBLOX_STUDIO_DEBUG").is_some() {
            eprintln!(
                "guardblox: studio: fallback code for {}: {}",
                script.path, code
            );
        }

        let result = client.call(
            "execute_luau",
            json!({
                "studio_id": studio.id,
                "datamodel_type": datamodel.as_str(),
                "code": code,
            }),
        )?;

        if result.is_error {
            return Err(Error::Tool(result.text.trim().to_owned()));
        }

        let text = returned_value(&result).ok_or_else(|| {
            Error::Protocol(format!(
                "execute_luau returned no source text for {} (structured: {}, text: {})",
                script.path,
                result.structured.is_some(),
                result.text.chars().take(300).collect::<String>()
            ))
        })?;
        let mut lines = text.lines();
        let total = lines
            .next()
            .and_then(|line| line.trim().parse::<usize>().ok())
            .ok_or_else(|| {
                Error::Protocol("a source page did not start with a count".to_owned())
            })?;

        if total == 0 {
            return Err(Error::Tool(
                "the script disappeared during the scan".to_owned(),
            ));
        }

        let chunk: Vec<&str> = lines.collect();
        if chunk.is_empty() {
            break;
        }

        for line in &chunk {
            out.push_str(line);
            out.push('\n');
        }

        first += READ_CHUNK;
        if first > total {
            break;
        }
    }

    Ok(out)
}
