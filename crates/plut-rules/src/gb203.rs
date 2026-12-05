//! `GB203`: a `loadstring` argument written as an escaped literal.
//!
//! A literal is normally the safe form of `loadstring`, because it can be read. A literal
//! made of `\x` or `\ddd` escapes is written to hide its text from a reader and from every
//! search tool. That is the signature of a free-model backdoor.

use plut_core::{Finding, Severity};
use plut_syntax::full_moon::tokenizer::Symbol;

use crate::tokens::Significant;
use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding};

static META: RuleMeta = RuleMeta {
    id: "GB203",
    name: "obfuscated-loadstring",
    severity: Severity::Error,
    confidence: plut_core::Confidence::High,
    cwe: Some(94),
    targets: crate::TargetMask::ANY,
    contexts: ContextMask::ALL,
    summary: "loadstring is handed an escaped literal written to hide its text",
    default_enabled: false,
};

/// Reports a `loadstring` whose only argument is an escape-heavy string literal.
pub struct Gb203;

impl Rule for Gb203 {
    fn meta(&self) -> &'static RuleMeta {
        &META
    }

    fn check(&self, ctx: &FileCtx<'_>) -> Vec<Finding> {
        if !META.contexts.contains(ctx.file.run_context) {
            return Vec::new();
        }

        let tokens = Significant::new(ctx.parsed);
        let mut out = Vec::new();

        for index in 0..tokens.len() {
            if !tokens.identifier(index, "loadstring")
                || !tokens.symbol(index + 1, Symbol::LeftParen)
            {
                continue;
            }
            let Some(close) = tokens.closing_paren(index + 1) else {
                continue;
            };

            let argument = index + 2;
            if argument + 1 != close {
                continue;
            }
            let Some(text) = tokens.string_literal_text(argument) else {
                continue;
            };
            if escapes(text) < 2 {
                continue;
            }

            let Some(span) = tokens.span(index, close) else {
                continue;
            };

            out.push(finding(
                &META,
                ctx,
                span,
                "this loadstring argument is hidden in escape sequences".to_owned(),
                Some(
                    "Decode the string and read it. Code that is written to be unreadable \
                     does not belong in a project."
                        .to_owned(),
                ),
            ));
        }

        out
    }
}

/// The number of hex and decimal escape sequences in a literal.
fn escapes(text: &str) -> usize {
    let bytes = text.as_bytes();
    let mut count = 0usize;
    let mut index = 0;

    while index < bytes.len() {
        if bytes[index] != b'\\' {
            index += 1;
            continue;
        }
        if bytes.get(index + 1) == Some(&b'x')
            || bytes.get(index + 1).is_some_and(u8::is_ascii_digit)
        {
            count += 1;
            index += 4;
        } else {
            index += 2;
        }
    }

    count
}

#[cfg(test)]
mod tests {
    use plut_core::{FileKind, RunContext, SourceFile};
    use plut_syntax::ParsedFile;

    use super::Gb203;
    use crate::{FileCtx, Rule};

    fn check(source: &str) -> usize {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let file = SourceFile {
            path: "Main.server.luau".into(),
            kind: FileKind::Luau,
            relative: "Main.server.luau".into(),
            instance_path: "ServerScriptService/Main".to_owned(),
            class_name: "Script".to_owned(),
            run_context: RunContext::Server,
        };
        let ctx = FileCtx {
            file: &file,
            parsed: &parsed,
            dependencies: &[],
        };
        Gb203.check(&ctx).len()
    }

    #[test]
    fn fires_on_a_hex_escaped_payload() {
        assert_eq!(check("loadstring(\"\\x48\\x65\\x6c\\x6c\\x6f\")()"), 1);
    }

    #[test]
    fn fires_on_a_decimal_escaped_payload() {
        assert_eq!(check("loadstring(\"\\72\\101\\108\\108\\111\")"), 1);
    }

    #[test]
    fn ignores_a_readable_literal() {
        assert_eq!(check("loadstring(\"print('hello')\")"), 0);
    }

    #[test]
    fn leaves_a_computed_argument_to_gb201() {
        assert_eq!(check("loadstring(code)"), 0);
    }
}
