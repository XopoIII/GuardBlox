use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;

use plut_core::{Config, FileKind, Finding, ModelSource, Project, RunContext, SourceFile, Target};

use super::span_for;

const RULE: &str = r#"
return {
	id = "C001",
	severity = "warning",
	contexts = { "client" },
	check = function(file, api)
		local findings = {}
		for _, token in api.tokens(file) do
			if token.kind == "name" and token.text == "print" then
				table.insert(findings, {
					line = token.line,
					column = token.column,
					message = "client code must not print",
				})
			end
		end
		return findings
	end,
}
"#;

const AST_RULE: &str = r#"
return {
	id = "C100",
	severity = "error",
	requires = { "ast" },
	check = function(file, api)
		local ast = api.ast(file)
		if not ast then
			return nil
		end
		local findings = {}
		for _, call in ast:findAll(function(node)
			return node.kind == "FunctionCall" and node.name == "print"
		end) do
			table.insert(findings, {
				line = call.line,
				column = call.column,
				message = "ast found print",
			})
		end
		return findings
	end,
}
"#;

const TAINT_RULE: &str = r#"
return {
	id = "C101",
	severity = "error",
	requires = { "ast", "taint" },
	check = function(file, api)
		local ast = api.ast(file)
		if not ast then
			return nil
		end
		local findings = {}
		for _, call in ast:findAll(function(node)
			return node.kind == "FunctionCall" and node.name == "print"
		end) do
			local args = call:arguments()
			if args and args[1] and api.is_tainted(args[1]) then
				table.insert(findings, {
					line = call.line,
					column = call.column,
					message = "tainted value reaches print",
				})
			end
		end
		return findings
	end,
}
"#;

fn runtime_available() -> bool {
    Command::new("luneblox")
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success())
}

/// `luau.parse` arrived in `LuneBlox` 0.14.0; older runtimes skip rules that need it.
fn runtime_supports_ast() -> bool {
    let Ok(output) = Command::new("luneblox").arg("--version").output() else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let Some(version) = text
        .split_whitespace()
        .find(|word| word.chars().next().is_some_and(|c| c.is_ascii_digit()))
    else {
        return false;
    };
    let mut parts = version.split('.');
    let major = parts.next().and_then(|part| part.parse::<u32>().ok());
    let minor = parts.next().and_then(|part| part.parse::<u32>().ok());
    matches!((major, minor), (Some(major), Some(minor)) if major > 0 || minor >= 14)
}

fn run_custom(
    rule: &str,
    relative: &str,
    source: &str,
    context: RunContext,
    class_name: &str,
) -> Vec<Finding> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    let root =
        std::env::temp_dir().join(format!("plut-custom-test-{}-{nanos}", std::process::id()));
    let rules = root.join(".plut/rules");
    let file = root.join(relative);
    std::fs::create_dir_all(&rules).expect("rules dir");
    std::fs::create_dir_all(file.parent().expect("parent")).expect("source dir");
    std::fs::write(
        root.join("rokit.toml"),
        "[tools]\nluneblox = \"XopoIII/LuneBlox@0.14.0\"\n",
    )
    .expect("rokit manifest");
    std::fs::write(rules.join("rule.luau"), rule).expect("rule");
    std::fs::write(&file, source).expect("source");

    let config = Config::default();
    let project = Project {
        root: root.clone(),
        files: vec![SourceFile {
            path: file,
            relative: PathBuf::from(relative),
            kind: FileKind::Luau,
            instance_path: String::new(),
            class_name: class_name.to_owned(),
            run_context: context,
        }],
        generated: 0,
        dependencies: Vec::new(),
        aliases: Vec::new(),
        model: ModelSource::Suffixes,
        notes: Vec::new(),
    };

    let findings = super::check(&project, &config, &BTreeMap::new(), &[Target::Roblox]);
    std::fs::remove_dir_all(&root).ok();
    findings
}

#[test]
fn runs_a_rule_when_the_runtime_is_available() {
    if !runtime_available() {
        return;
    }

    let findings = run_custom(
        RULE,
        "src/Main.client.luau",
        "print(\"hello\")\n",
        RunContext::Client,
        "LocalScript",
    );

    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule, "C001");
    assert_eq!((findings[0].line, findings[0].column), (1, 1));
}

#[test]
fn runs_an_ast_rule_when_the_runtime_has_an_ast() {
    if !runtime_supports_ast() {
        return;
    }

    let findings = run_custom(
        AST_RULE,
        "src/Main.client.luau",
        "print(\"hello\")\n",
        RunContext::Client,
        "LocalScript",
    );

    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule, "C100");
    assert_eq!(findings[0].message, "ast found print");
}

#[test]
fn runs_a_taint_rule_when_the_runtime_has_an_ast() {
    if !runtime_supports_ast() {
        return;
    }

    let source = "Remote.OnServerEvent:Connect(function(player, value)\n\
                  \tprint(value)\n\
                  end)\n";
    let findings = run_custom(
        TAINT_RULE,
        "src/Admin.server.luau",
        source,
        RunContext::Server,
        "Script",
    );

    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule, "C101");
    assert_eq!(findings[0].message, "tainted value reaches print");
}

#[test]
fn maps_a_line_and_column_to_bytes() {
    let span = span_for("one\ntwo\n", 2, 2);
    assert_eq!((span.start, span.end), (5, 5));
}

#[test]
fn clamps_a_column_past_the_line() {
    let span = span_for("one\n", 1, 99);
    assert_eq!((span.start, span.end), (3, 3));
}

#[test]
fn clamps_a_line_past_the_file() {
    let span = span_for("one", 9, 1);
    assert_eq!((span.start, span.end), (3, 3));
}
