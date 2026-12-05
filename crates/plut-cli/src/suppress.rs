//! Inline suppression comments.
//!
//! Supported forms:
//!
//! - `-- nosec` and `-- plut-ignore` on the finding's line;
//! - `-- nosec GB101,GB201` and the same with `plut-ignore`;
//! - `-- plut-ignore-next-line [ids]` on the preceding line;
//! - `-- plut-ignore-file [ids]` anywhere in the file.
//!
//! `GB000` (a file that could not be read or parsed) is never suppressible.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use plut_core::Finding;
use plut_syntax::full_moon::LuaVersion;
use plut_syntax::full_moon::tokenizer::{Lexer, LexerResult, TokenKind};

#[derive(Debug, Clone, Default)]
struct Filter {
    rules: Option<BTreeSet<String>>,
}

impl Filter {
    fn matches(&self, rule: &str) -> bool {
        self.rules.as_ref().is_none_or(|rules| rules.contains(rule))
    }
}

#[derive(Debug, Default)]
struct Suppressions {
    file: Vec<Filter>,
    lines: BTreeMap<usize, Vec<Filter>>,
    next_lines: BTreeMap<usize, Vec<Filter>>,
}

/// Remove findings suppressed by a comment in their file. Returns the suppressed findings so
/// `--show-suppressed` can print them.
#[must_use]
pub fn apply(root: &Path, findings: &mut Vec<Finding>) -> Vec<Finding> {
    if findings.is_empty() {
        return Vec::new();
    }

    let mut sources: BTreeMap<PathBuf, Option<String>> = BTreeMap::new();
    let mut suppressions: BTreeMap<PathBuf, Suppressions> = BTreeMap::new();
    let mut suppressed = Vec::new();

    findings.retain(|finding| {
        if finding.rule == "GB000" {
            return true;
        }

        let key = finding.path.clone();
        let source = sources
            .entry(key.clone())
            .or_insert_with(|| std::fs::read_to_string(root.join(&finding.path)).ok());
        let Some(source) = source else {
            return true;
        };
        let rules = suppressions.entry(key).or_insert_with(|| parse(source));

        if is_suppressed(rules, finding.line, &finding.rule) {
            suppressed.push(finding.clone());
            false
        } else {
            true
        }
    });

    suppressed
}

fn is_suppressed(suppressions: &Suppressions, line: usize, rule: &str) -> bool {
    suppressions.file.iter().any(|filter| filter.matches(rule))
        || suppressions
            .lines
            .get(&line)
            .is_some_and(|filters| filters.iter().any(|filter| filter.matches(rule)))
        || suppressions
            .next_lines
            .get(&line)
            .is_some_and(|filters| filters.iter().any(|filter| filter.matches(rule)))
}

fn parse(source: &str) -> Suppressions {
    let mut out = Suppressions::default();
    let tokens = match Lexer::new(source, LuaVersion::luau()).collect() {
        LexerResult::Ok(tokens) | LexerResult::Recovered(tokens, _) => tokens,
        LexerResult::Fatal(_) => return out,
    };

    for token in tokens {
        if token.token_kind() != TokenKind::SingleLineComment {
            continue;
        }
        let start = token.start_position().bytes();
        let end = token.end_position().bytes();
        let Some(text) = source.get(start..end) else {
            continue;
        };
        let Some((kind, filter)) = directive(text) else {
            continue;
        };
        let line = token.start_position().line();

        match kind {
            Directive::File => out.file.push(filter),
            Directive::NextLine => out.next_lines.entry(line + 1).or_default().push(filter),
            Directive::SameLine => out.lines.entry(line).or_default().push(filter),
        }
    }

    out
}

#[derive(Debug, Clone, Copy)]
enum Directive {
    SameLine,
    NextLine,
    File,
}

fn directive(comment: &str) -> Option<(Directive, Filter)> {
    let text = comment.trim_start_matches('-').trim();
    let lower = text.to_ascii_lowercase();
    let (kind, rest) = if let Some(rest) = lower.strip_prefix("plut-ignore-file") {
        (Directive::File, &text[text.len() - rest.len()..])
    } else if let Some(rest) = lower.strip_prefix("plut-ignore-next-line") {
        (Directive::NextLine, &text[text.len() - rest.len()..])
    } else if let Some(rest) = lower.strip_prefix("plut-ignore") {
        (Directive::SameLine, &text[text.len() - rest.len()..])
    } else {
        let rest = lower.strip_prefix("nosec")?;
        (Directive::SameLine, &text[text.len() - rest.len()..])
    };

    let rules: BTreeSet<String> = rest
        .split(|character: char| character.is_whitespace() || character == ',')
        .filter(|token| !token.is_empty())
        .map(str::to_ascii_uppercase)
        .collect();

    Some((
        kind,
        Filter {
            rules: (!rules.is_empty()).then_some(rules),
        },
    ))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use plut_core::{Finding, Severity, Span};

    use super::apply;

    fn finding(rule: &str, line: usize) -> Finding {
        Finding {
            rule: rule.to_owned(),
            severity: Severity::Warning,
            path: "src/Shop.server.luau".into(),
            line,
            column: 1,
            span: Span::new(0, 0),
            message: "test".to_owned(),
            ..Default::default()
        }
    }

    fn project(source: &str, findings: Vec<Finding>) -> Vec<Finding> {
        let root = std::env::temp_dir().join(format!(
            "plut-suppress-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |value| value.as_nanos())
        ));
        std::fs::create_dir_all(root.join("src")).expect("project");
        std::fs::write(root.join("src/Shop.server.luau"), source).expect("source");
        let mut findings = findings;
        let _suppressed = apply(&root, &mut findings);
        std::fs::remove_dir_all(root).ok();
        findings
    }

    #[test]
    fn same_line_all() {
        assert!(project("print(1) -- nosec\n", vec![finding("GB201", 1)]).is_empty());
    }

    #[test]
    fn same_line_specific_rule() {
        assert_eq!(
            project("print(1) -- nosec GB201\n", vec![finding("GB201", 1)]).len(),
            0
        );
        assert_eq!(
            project("print(1) -- nosec GB101\n", vec![finding("GB201", 1)]).len(),
            1
        );
    }

    #[test]
    fn next_line() {
        assert!(
            project(
                "-- plut-ignore-next-line GB201\nprint(1)\n",
                vec![finding("GB201", 2)]
            )
            .is_empty()
        );
    }

    #[test]
    fn file_level() {
        assert!(project("-- plut-ignore-file\nprint(1)\n", vec![finding("GB201", 2)]).is_empty());
    }

    #[test]
    fn gb000_is_never_suppressed() {
        assert_eq!(project("-- nosec\n", vec![finding("GB000", 1)]).len(), 1);
    }

    #[test]
    fn strings_do_not_contain_directives() {
        assert_eq!(
            project(
                "local s = \"-- nosec\"\nprint(s)\n",
                vec![finding("GB201", 2)]
            )
            .len(),
            1
        );
    }

    #[test]
    fn a_missing_file_is_not_suppressed() {
        let mut findings = vec![Finding {
            path: Path::new("missing.luau").into(),
            ..finding("GB201", 1)
        }];
        assert!(apply(Path::new("."), &mut findings).is_empty());
        assert_eq!(findings.len(), 1);
    }
}
