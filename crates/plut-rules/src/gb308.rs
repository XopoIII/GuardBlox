//! `GB308`: a string grows inside an unbounded loop.
//!
//! `while true do s = s .. piece end` builds a new string every iteration and keeps every
//! old copy reachable. On a server this is a memory leak; on a client it is a stutter that
//! gets worse the longer the player stays. The same line in a bounded `for` is fine and is
//! not reported.

use plut_core::{Finding, Severity};
use plut_syntax::full_moon::tokenizer::Symbol;

use crate::tokens::Significant;
use crate::{ContextMask, FileCtx, Rule, RuleMeta, finding};

static META: RuleMeta = RuleMeta {
    id: "GB308",
    name: "string-growth-in-unbounded-loop",
    severity: Severity::Warning,
    confidence: plut_core::Confidence::Medium,
    cwe: None,
    targets: crate::TargetMask::ANY,
    contexts: ContextMask::ALL,
    summary: "a string is concatenated onto itself inside an unbounded loop",
    default_enabled: false,
};

/// Reports `name = name .. value` and `name ..= value` inside `while true` and `repeat`.
pub struct Gb308;

impl Rule for Gb308 {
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
            if !tokens.symbol(index, Symbol::While)
                || !tokens.symbol(index + 1, Symbol::True)
                || !tokens.symbol(index + 2, Symbol::Do)
            {
                continue;
            }

            let body = index + 3;
            let Some(end) = tokens.block_end(index) else {
                continue;
            };

            // `while true do ... if done then break end ... end` is a bounded loop that
            // happens to spell its condition inside the body. A return is an exit too.
            if has_exit(&tokens, body, end) {
                continue;
            }

            let mut token = body;
            while token < end {
                if is_nested_block(&tokens, token) {
                    // A nested loop or callback has its own bound and its own lifetime.
                    token = skip_block(&tokens, token, end);
                    continue;
                }

                if let Some(span) = growth(&tokens, token) {
                    out.push(finding(
                        &META,
                        ctx,
                        span,
                        "this string grows on every iteration of an unbounded loop".to_owned(),
                        Some(
                            "Collect the pieces in a table and concatenate once, or reset the \
                             string each iteration. A growing string keeps every old copy."
                                .to_owned(),
                        ),
                    ));
                }

                token += 1;
            }
        }

        out
    }
}

/// Whether the loop body exits with `break` or `return`, outside nested blocks.
fn has_exit(tokens: &Significant<'_>, body: usize, end: usize) -> bool {
    let mut token = body;

    while token < end {
        if is_nested_block(tokens, token) {
            token = skip_block(tokens, token, end);
            continue;
        }

        if tokens.symbol(token, Symbol::Break) || tokens.symbol(token, Symbol::Return) {
            return true;
        }

        token += 1;
    }

    false
}

/// Whether the token opens a nested loop or function, whose body has its own bound.
fn is_nested_block(tokens: &Significant<'_>, index: usize) -> bool {
    tokens.token(index).is_some_and(|token| {
        matches!(
            token.token_type(),
            plut_syntax::full_moon::tokenizer::TokenType::Symbol { symbol }
                if matches!(symbol, Symbol::For | Symbol::While | Symbol::Repeat | Symbol::Function)
        )
    })
}

/// Skip a nested block, or one token when its end cannot be found.
fn skip_block(tokens: &Significant<'_>, index: usize, end: usize) -> usize {
    if tokens.symbol(index, Symbol::Function) {
        (index + 1..end)
            .find(|at| tokens.symbol(*at, Symbol::LeftParen))
            .and_then(|open| tokens.closing_paren(open))
            .and_then(|close| tokens.block_end(close))
            .map_or(index + 1, |stop| stop + 1)
    } else {
        tokens.block_end(index).map_or(index + 1, |stop| stop + 1)
    }
}

/// The span of a self-concatenation at `index`, if the token starts one.
fn growth(tokens: &Significant<'_>, index: usize) -> Option<plut_core::Span> {
    let name = tokens.identifier_at(index)?;

    if tokens.symbol(index + 1, Symbol::TwoDotsEqual) {
        let end = tokens.statement_end(index);
        return tokens.span(index, end);
    }

    if tokens.symbol(index + 1, Symbol::Equal)
        && tokens.identifier_at(index + 2) == Some(name)
        && tokens.symbol(index + 3, Symbol::TwoDots)
    {
        let end = tokens.statement_end(index);
        return tokens.span(index, end);
    }

    None
}

#[cfg(test)]
mod tests {
    use plut_core::{FileKind, RunContext, SourceFile};
    use plut_syntax::ParsedFile;

    use super::Gb308;
    use crate::{FileCtx, Rule};

    fn check(source: &str) -> usize {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        let file = SourceFile {
            path: "Loop.server.luau".into(),
            kind: FileKind::Luau,
            relative: "Loop.server.luau".into(),
            instance_path: "ServerScriptService/Loop".to_owned(),
            class_name: "Script".to_owned(),
            run_context: RunContext::Server,
        };
        let ctx = FileCtx {
            file: &file,
            parsed: &parsed,
            dependencies: &[],
        };
        Gb308.check(&ctx).len()
    }

    #[test]
    fn fires_on_growth_in_a_while_true_loop() {
        assert_eq!(
            check("local text = \"\"\nwhile true do\n\ttext = text .. \"x\"\nend"),
            1
        );
    }

    #[test]
    fn fires_on_an_augmented_concatenation() {
        assert_eq!(
            check("local text = \"\"\nwhile true do\n\ttext ..= \"x\"\nend"),
            1
        );
    }

    #[test]
    fn ignores_a_loop_with_a_break() {
        assert_eq!(
            check(
                "while true do\n\
                 \ttext = text .. \"x\"\n\
                 \tif #text > 100 then break end\n\
                 end"
            ),
            0
        );
    }

    #[test]
    fn ignores_a_repeat_loop() {
        assert_eq!(
            check("local text = \"\"\nrepeat\n\ttext = text .. \"x\"\nuntil done"),
            0
        );
    }

    #[test]
    fn ignores_a_bounded_loop() {
        assert_eq!(
            check("local text = \"\"\nfor _ = 1, 10 do\n\ttext = text .. \"x\"\nend"),
            0
        );
    }

    #[test]
    fn ignores_a_callback_defined_in_the_loop() {
        assert_eq!(
            check(
                "while true do\n\
                 \tlocal callback = function()\n\
                 \t\ttext = text .. \"x\"\n\
                 \tend\n\
                 \tcallback()\n\
                 end"
            ),
            0
        );
    }
}
