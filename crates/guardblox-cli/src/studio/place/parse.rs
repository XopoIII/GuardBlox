//! Parsing the Studio tool payloads.

use serde_json::Value;

use super::super::client::ToolResult;
use super::Error;
use super::ScriptRef;
use super::Studio;

pub(super) fn parse_studios(value: &Value) -> Result<Vec<Studio>, Error> {
    let items = array_of(value, &["studios", "instances", "items", "result"]).ok_or_else(|| {
        Error::Protocol(format!(
            "list_roblox_studios returned {}",
            value.to_string().chars().take(200).collect::<String>()
        ))
    })?;

    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Some(id) = field(item, &["studio_id", "studioId", "id"]) else {
            continue;
        };

        out.push(Studio {
            name: field(item, &["name", "display_name", "place_name"])
                .unwrap_or_else(|| id.clone()),
            place: field(item, &["place_id", "placeId"]),
            id,
        });
    }

    Ok(out)
}

fn array_of<'a>(value: &'a Value, keys: &[&str]) -> Option<&'a Vec<Value>> {
    if let Some(array) = value.as_array() {
        return Some(array);
    }

    let object = value.as_object()?;
    for key in keys {
        if let Some(array) = object.get(*key).and_then(Value::as_array) {
            return Some(array);
        }
    }

    None
}

fn field(value: &Value, keys: &[&str]) -> Option<String> {
    let object = value.as_object()?;

    for key in keys {
        match object.get(*key) {
            Some(Value::String(text)) => return Some(text.clone()),
            Some(Value::Number(number)) => return Some(number.to_string()),
            _ => {}
        }
    }

    None
}

pub(super) fn parse_page(text: &str) -> Result<(usize, Vec<ScriptRef>), Error> {
    let mut lines = text.lines();
    let first = lines
        .next()
        .ok_or_else(|| Error::Protocol("the enumeration page was empty".to_owned()))?;

    let total = first.trim().parse::<usize>().map_err(|_| {
        Error::Protocol(format!(
            "the enumeration page did not start with a count: {}",
            first.chars().take(120).collect::<String>()
        ))
    })?;

    let mut scripts = Vec::new();
    for line in lines {
        if line.trim().is_empty() {
            continue;
        }

        let value: Value = serde_json::from_str(line)
            .map_err(|error| Error::Protocol(format!("a script entry was not JSON: {error}")))?;

        let Some(path) = value.get("path").and_then(Value::as_str) else {
            continue;
        };
        let Some(class) = value.get("class").and_then(Value::as_str) else {
            continue;
        };

        let parts = value
            .get("parts")
            .and_then(Value::as_array)
            .map_or_default(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(ToOwned::to_owned)
                    .collect()
            });

        scripts.push(ScriptRef {
            path: path.to_owned(),
            parts,
            class: class.to_owned(),
            run_context: value
                .get("context")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
        });
    }

    Ok((total, scripts))
}

pub(super) fn returned_value(result: &ToolResult) -> Option<String> {
    if let Some(structured) = &result.structured
        && let Some(text) = source_field(structured)
    {
        return Some(text);
    }

    if result.text.is_empty() {
        return None;
    }

    // A returned page can look like a JSON number (`38`) or start with `{`, so the raw
    // text is the value unless it is an object that actually carries one.
    if let Ok(Value::Object(object)) = serde_json::from_str::<Value>(&result.text) {
        for key in ["result", "output", "value", "text", "content", "message"] {
            if let Some(text) = object.get(key).and_then(Value::as_str) {
                return Some(text.to_owned());
            }
        }
    }

    Some(result.text.clone())
}

pub(super) fn source_of(result: &ToolResult) -> Result<String, Error> {
    if let Some(structured) = &result.structured
        && let Some(source) = source_field(structured)
    {
        return Ok(strip_line_numbers(&source));
    }

    if let Ok(value) = serde_json::from_str::<Value>(&result.text) {
        if let Some(source) = source_field(&value) {
            return Ok(strip_line_numbers(&source));
        }
        if let Some(error) = value.get("error").and_then(Value::as_str) {
            return Err(Error::Tool(error.to_owned()));
        }
    }

    Ok(strip_line_numbers(&strip_fence(&result.text)))
}

fn source_field(value: &Value) -> Option<String> {
    if let Value::String(text) = value {
        return Some(text.clone());
    }

    let object = value.as_object()?;
    for key in ["source", "contents", "code", "text"] {
        if let Some(text) = object.get(key).and_then(Value::as_str) {
            return Some(text.to_owned());
        }
    }

    None
}

fn strip_fence(text: &str) -> String {
    let trimmed = text.trim_start();
    let Some(rest) = trimmed.strip_prefix("```") else {
        return text.to_owned();
    };

    let body = rest.split_once('\n').map_or("", |(_, body)| body);
    body.strip_suffix("```")
        .map_or_else(|| body.to_owned(), |body| body.trim_end().to_owned())
}

/// `script_read` prefixes every line with a right-aligned line number and `→`. The
/// analyzer must see the source, not the listing.
fn strip_line_numbers(text: &str) -> String {
    if !text.contains('→') {
        return text.to_owned();
    }

    let mut out = String::with_capacity(text.len());
    for (index, line) in text.lines().enumerate() {
        if index > 0 {
            out.push('\n');
        }

        let body = line
            .split_once('→')
            .filter(|(prefix, _)| {
                prefix.len() == 6
                    && prefix.chars().any(|character| character.is_ascii_digit())
                    && prefix
                        .chars()
                        .all(|character| character == ' ' || character.is_ascii_digit())
            })
            .map_or(line, |(_, body)| body);

        out.push_str(body);
    }

    out
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::super::select;
    use super::{ScriptRef, parse_page, parse_studios, source_of, strip_fence, strip_line_numbers};
    use crate::studio::Error;
    use crate::studio::client::ToolResult;

    #[test]
    fn a_studio_list_is_read_from_an_array() {
        let value = json!({
            "studios": [
                { "studio_id": "studio-1", "name": "Shop", "place_id": "123" }
            ]
        });

        let studios = parse_studios(&value).expect("studios");
        assert_eq!(studios.len(), 1);
        assert_eq!(studios[0].id, "studio-1");
        assert_eq!(studios[0].place.as_deref(), Some("123"));
    }

    #[test]
    fn a_single_studio_is_selected() {
        let studios =
            parse_studios(&json!({ "studios": [{ "id": "a", "name": "A" }] })).expect("studios");
        let studio = select(studios, None).expect("selection");
        assert_eq!(studio.id, "a");
    }

    #[test]
    fn several_studios_need_an_explicit_id() {
        let studios = parse_studios(&json!({
            "studios": [{ "id": "a", "name": "A" }, { "id": "b", "name": "B" }]
        }))
        .expect("studios");

        assert!(matches!(
            select(studios, None),
            Err(Error::SeveralStudios(_))
        ));
    }

    #[test]
    fn no_studios_is_not_a_protocol_error() {
        let studios = parse_studios(&json!({ "studios": [] })).expect("studios");
        assert!(matches!(select(studios, None), Err(Error::NoStudio)));
    }

    #[test]
    fn a_page_starts_with_a_count_and_one_json_object_per_line() {
        let text = concat!(
            "2\n",
            "{\"path\":\"game.ServerScriptService.Shop\",\"parts\":[\"ServerScriptService\",\"Shop\"],\"class\":\"Script\",\"context\":\"Server\"}\n",
            "{\"path\":\"game.ReplicatedStorage.Util\",\"parts\":[\"ReplicatedStorage\",\"Util\"],\"class\":\"ModuleScript\"}\n",
        );

        let (total, scripts) = parse_page(text).expect("page");
        assert_eq!(total, 2);
        assert_eq!(scripts.len(), 2);
        assert_eq!(scripts[0].path, "game.ServerScriptService.Shop");
        assert_eq!(scripts[0].instance_path(), "ServerScriptService/Shop");
        assert_eq!(scripts[0].run_context.as_deref(), Some("Server"));
        assert_eq!(scripts[1].run_context, None);
    }

    #[test]
    fn a_dotted_name_keeps_its_components() {
        let text = concat!(
            "1\n",
            "{\"path\":\"ReplicatedStorage.Packages..pesde.xopoiii+hudblox.0.23.4\",\"parts\":[\"ReplicatedStorage\",\"Packages\",\".pesde\",\"xopoiii+hudblox\",\"0.23.4\"],\"class\":\"Folder\"}\n",
        );

        let (_, scripts) = parse_page(text).expect("page");
        assert_eq!(
            scripts[0].instance_path(),
            "ReplicatedStorage/Packages/.pesde/xopoiii+hudblox/0.23.4"
        );
    }

    #[test]
    fn a_json_source_wins_over_the_raw_text() {
        let result = ToolResult {
            text: "{\"source\":\"local x = 1\"}".to_owned(),
            structured: None,
            is_error: false,
        };

        assert_eq!(source_of(&result).expect("source"), "local x = 1");
    }

    #[test]
    fn a_numbered_listing_is_unwrapped() {
        assert_eq!(
            strip_line_numbers("     1→local x = 1\n     2→return x"),
            "local x = 1\nreturn x"
        );
        assert_eq!(strip_line_numbers("local x = 1"), "local x = 1");
    }

    #[test]
    fn an_arrow_inside_source_stays() {
        assert_eq!(strip_line_numbers("     1→print(\"→\")"), "print(\"→\")");
        assert_eq!(strip_line_numbers("print(\"a → b\")"), "print(\"a → b\")");
    }

    #[test]
    fn a_fenced_source_is_unwrapped() {
        assert_eq!(strip_fence("```luau\nlocal x = 1\n```"), "local x = 1");
        assert_eq!(strip_fence("local x = 1"), "local x = 1");
    }

    #[test]
    fn a_page_entry_is_a_script_reference() {
        let reference = ScriptRef {
            path: "game.ServerScriptService.Shop".to_owned(),
            parts: vec!["ServerScriptService".to_owned(), "Shop".to_owned()],
            class: "Script".to_owned(),
            run_context: Some("Server".to_owned()),
        };
        assert_eq!(reference.class, "Script");
        assert_eq!(reference.instance_path(), "ServerScriptService/Shop");
    }
}
