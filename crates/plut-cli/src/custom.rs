//! Custom rules: Luau files under `.plut/rules`, executed by `LuneBlox`.
//!
//! The analyzer does not embed a Luau runtime. A rule is a Luau file that returns a
//! table; this module writes a manifest, runs the runtime once for the project, and turns
//! the JSON findings back into [`Finding`]s. A missing runtime is a note, not a failed
//! scan: a project without custom rules never needs it.

use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use plut_core::{Confidence, Config, FileKind, Finding, Project, Severity, Span};
use plut_syntax::ParsedFile;
use serde_json::{Value, json};

const RUNNER: &str = include_str!("../assets/custom_runner.luau");
const MAX_REPORTED_ERRORS: usize = 10;

/// Run every custom rule that applies to the project.
///
/// A project without a rules directory, or without an installed runtime, shares the same
/// quiet path: nothing is reported and the built-in scan is untouched.
#[must_use]
pub fn check(
    project: &Project,
    config: &Config,
    switches: &BTreeMap<String, String>,
    targets: &[plut_core::Target],
) -> Vec<Finding> {
    let rules = discover(project, config);
    if rules.is_empty() {
        return Vec::new();
    }

    match run(project, config, switches, &rules, targets) {
        Ok(findings) => findings,
        Err(note) => {
            eprintln!("plut: {note}");
            Vec::new()
        }
    }
}

fn discover(project: &Project, config: &Config) -> Vec<PathBuf> {
    let directory = project.root.join(&config.custom.dir);
    let Ok(entries) = std::fs::read_dir(&directory) else {
        return Vec::new();
    };

    let mut rules: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.is_file() && path.extension().is_some_and(|ext| ext == "luau"))
        .collect();
    rules.sort();
    rules
}

fn run(
    project: &Project,
    config: &Config,
    switches: &BTreeMap<String, String>,
    rules: &[PathBuf],
    targets: &[plut_core::Target],
) -> Result<Vec<Finding>, String> {
    let workspace = Workspace::new()?;
    let runner = workspace.write("custom_runner.luau", RUNNER)?;
    let manifest = workspace.write(
        "manifest.json",
        &manifest(project, rules, switches, targets).to_string(),
    )?;

    let stdout = execute(config, &runner, &manifest, &project.root)?;
    parse(project, &stdout)
}

fn manifest(
    project: &Project,
    rules: &[PathBuf],
    switches: &BTreeMap<String, String>,
    targets: &[plut_core::Target],
) -> Value {
    let file_targets: Vec<&str> = targets.iter().map(|target| target.as_str()).collect();
    let files: Vec<Value> = project
        .files
        .iter()
        .filter(|file| file.kind == FileKind::Luau)
        .map(|file| {
            let taint = std::fs::read_to_string(&file.path)
                .ok()
                .and_then(|source| ParsedFile::parse(&source).ok())
                .map(|parsed| plut_rules::facts::collect(file, &parsed));

            json!({
                "path": file.path.to_string_lossy(),
                "relative": file.relative.to_string_lossy(),
                "context": file.run_context.as_str(),
                "targets": file_targets.clone(),
                "taint": taint,
            })
        })
        .collect();

    let dependencies: Vec<Value> = project
        .dependencies
        .iter()
        .map(|dependency| json!({ "name": dependency.name, "version": dependency.version }))
        .collect();

    let rules: Vec<String> = rules
        .iter()
        .map(|path| path.to_string_lossy().into_owned())
        .collect();

    json!({
        "protocol": 2,
        "tool": {
            "name": "plut",
            "version": env!("CARGO_PKG_VERSION"),
        },
        "runtime": {
            "minLuneBlox": "0.14.0",
            "astVersion": 1,
            "capabilities": ["ast", "taint"],
        },
        "model": "rojo",
        "targets": file_targets.clone(),
        "files": files,
        "rules": rules,
        "switches": switches,
        "dependencies": dependencies,
    })
}

fn execute(config: &Config, runner: &Path, manifest: &Path, root: &Path) -> Result<String, String> {
    let mut child = Command::new(&config.custom.runtime)
        .arg("run")
        .arg(runner)
        .arg(manifest)
        .current_dir(root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| {
            format!(
                "custom rules skipped: could not start `{}`: {error}",
                config.custom.runtime
            )
        })?;

    let stdout = child
        .stdout
        .take()
        .ok_or("custom rule runner has no stdout")?;
    let stderr = child
        .stderr
        .take()
        .ok_or("custom rule runner has no stderr")?;
    let out_thread = std::thread::spawn(move || read(stdout));
    let err_thread = std::thread::spawn(move || read(stderr));

    let timeout = Duration::from_secs(config.custom.timeout.max(1));
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = out_thread.join();
                    let _ = err_thread.join();
                    return Err(format!(
                        "custom rules timed out after {}s",
                        timeout.as_secs()
                    ));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = out_thread.join();
                let _ = err_thread.join();
                return Err(format!("custom rule runner failed: {error}"));
            }
        }
    };

    let stdout = out_thread.join().unwrap_or_default();
    let stderr = err_thread.join().unwrap_or_default();

    if !status.success() {
        let detail = stderr.trim();
        return Err(if detail.is_empty() {
            format!("custom rule runner exited with {status}")
        } else {
            format!("custom rule runner exited with {status}: {detail}")
        });
    }

    Ok(stdout)
}

fn read(mut stream: impl Read) -> String {
    let mut text = String::new();
    let _ = stream.read_to_string(&mut text);
    text
}

fn parse(project: &Project, stdout: &str) -> Result<Vec<Finding>, String> {
    let last = stdout
        .lines()
        .rev()
        .find(|line| !line.trim().is_empty())
        .ok_or("custom rule runner produced no output")?;
    let document: Value = serde_json::from_str(last)
        .map_err(|error| format!("custom rule output is not JSON: {error}"))?;

    let mut findings = Vec::new();
    let mut errors = Vec::new();

    for error in document
        .get("errors")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let path = error.get("path").and_then(Value::as_str).unwrap_or("-");
        let message = error
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("unknown error");
        errors.push(format!("{path}: {message}"));
    }

    let mut cache = HashMap::new();
    for value in document
        .get("findings")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        match finding_from(project, &mut cache, value) {
            Ok(finding) => findings.push(finding),
            Err(message) => errors.push(message),
        }
    }

    report(&errors);
    Ok(findings)
}

fn finding_from(
    project: &Project,
    cache: &mut HashMap<PathBuf, Option<String>>,
    value: &Value,
) -> Result<Finding, String> {
    let rule = text(value, "rule").ok_or("finding without a rule id")?;
    let relative = text(value, "path").ok_or("finding without a path")?;
    let file = project
        .files
        .iter()
        .find(|file| file.relative.to_string_lossy() == relative)
        .ok_or_else(|| format!("{relative}: unknown file"))?;
    let line =
        number(value, "line").ok_or_else(|| format!("{relative}: finding without a line"))?;
    let column = number(value, "column").unwrap_or(1);
    let message =
        text(value, "message").ok_or_else(|| format!("{relative}: finding without a message"))?;
    let help = text(value, "help").map(str::to_owned);

    let source = cache
        .entry(file.relative.clone())
        .or_insert_with(|| std::fs::read_to_string(&file.path).ok());
    let span = source
        .as_deref()
        .map_or_else(|| Span::new(0, 0), |source| span_for(source, line, column));

    Ok(Finding {
        rule: rule.to_owned(),
        severity: severity(text(value, "severity")),
        confidence: confidence(text(value, "confidence")),
        cwe: number(value, "cwe").and_then(|cwe| u32::try_from(cwe).ok()),
        path: file.relative.clone(),
        line,
        column,
        span,
        message: message.to_owned(),
        help,
        ..Default::default()
    })
}

fn text<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value.get(key).and_then(Value::as_str)
}

fn number(value: &Value, key: &str) -> Option<usize> {
    usize::try_from(value.get(key)?.as_u64()?).ok()
}

fn severity(value: Option<&str>) -> Severity {
    match value {
        Some("info") => Severity::Info,
        Some("error") => Severity::Error,
        _ => Severity::Warning,
    }
}

fn confidence(value: Option<&str>) -> Confidence {
    match value {
        Some("low") => Confidence::Low,
        Some("high") => Confidence::High,
        _ => Confidence::Medium,
    }
}

/// The byte span of a one-based line and column. A column past the end of the line is
/// clamped to it, and a line past the end of the file maps to the end of the file, so a
/// slightly wrong finding still has a stable baseline fingerprint.
fn span_for(source: &str, line: usize, column: usize) -> Span {
    let mut start = 0;
    let mut current = 1;
    for (offset, byte) in source.bytes().enumerate() {
        if current >= line {
            break;
        }
        if byte == b'\n' {
            current += 1;
            start = offset + 1;
        }
    }

    if line > current {
        return Span::new(source.len(), source.len());
    }

    let line_end = source[start..]
        .find('\n')
        .map_or(source.len(), |offset| start + offset);
    let start = (start + column.saturating_sub(1)).min(line_end);
    Span::new(start, start)
}

fn report(errors: &[String]) {
    for error in errors.iter().take(MAX_REPORTED_ERRORS) {
        eprintln!("plut: custom rule: {error}");
    }
    if errors.len() > MAX_REPORTED_ERRORS {
        eprintln!(
            "plut: custom rule: {} more errors",
            errors.len() - MAX_REPORTED_ERRORS
        );
    }
}

struct Workspace {
    path: PathBuf,
}

impl Workspace {
    fn new() -> Result<Self, String> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |duration| duration.as_nanos());
        let path = std::env::temp_dir().join(format!("plut-rules-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&path)
            .map_err(|error| format!("could not create {}: {error}", path.display()))?;
        Ok(Self { path })
    }

    fn write(&self, name: &str, contents: &str) -> Result<PathBuf, String> {
        let path = self.path.join(name);
        std::fs::write(&path, contents)
            .map_err(|error| format!("could not write {}: {error}", path.display()))?;
        Ok(path)
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::process::Command;

    use plut_core::{Config, FileKind, ModelSource, Project, RunContext, SourceFile, Target};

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

    #[test]
    fn runs_a_rule_when_the_runtime_is_available() {
        if !Command::new("luneblox")
            .arg("--version")
            .output()
            .is_ok_and(|output| output.status.success())
        {
            return;
        }

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |duration| duration.as_nanos());
        let root =
            std::env::temp_dir().join(format!("plut-custom-test-{}-{nanos}", std::process::id()));
        let rules = root.join(".plut/rules");
        let file = root.join("src/Main.client.luau");
        std::fs::create_dir_all(&rules).expect("rules dir");
        std::fs::create_dir_all(file.parent().expect("parent")).expect("src dir");
        std::fs::write(
            root.join("rokit.toml"),
            "[tools]\nluneblox = \"XopoIII/LuneBlox@0.13.0\"\n",
        )
        .expect("rokit manifest");
        std::fs::write(rules.join("no_print.luau"), RULE).expect("rule");
        std::fs::write(&file, "print(\"hello\")\n").expect("source");

        let config = Config::default();
        let project = Project {
            root: root.clone(),
            files: vec![SourceFile {
                path: file,
                relative: PathBuf::from("src/Main.client.luau"),
                kind: FileKind::Luau,
                instance_path: String::new(),
                class_name: "LocalScript".to_owned(),
                run_context: RunContext::Client,
            }],
            generated: 0,
            dependencies: Vec::new(),
            aliases: Vec::new(),
            model: ModelSource::Suffixes,
            notes: Vec::new(),
        };

        let findings = super::check(&project, &config, &BTreeMap::new(), &[Target::Roblox]);
        std::fs::remove_dir_all(&root).ok();

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule, "C001");
        assert_eq!((findings[0].line, findings[0].column), (1, 1));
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
}
