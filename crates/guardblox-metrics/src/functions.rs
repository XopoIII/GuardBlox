//! Function boundaries and cyclomatic complexity.

use guardblox_rules::tokens::Significant;
use guardblox_syntax::full_moon::tokenizer::Symbol;
use guardblox_syntax::ParsedFile;

/// One measured function.
pub(crate) struct Function {
    pub name: String,
    pub line: usize,
    pub complexity: usize,
    pub start: usize,
    pub end: usize,
}

/// Every function in the file, including nested callbacks.
pub(crate) fn collect(parsed: &ParsedFile) -> Vec<Function> {
    let tokens = Significant::new(parsed);
    let mut out = Vec::new();

    for index in 0..tokens.len() {
        if !tokens.symbol(index, Symbol::Function) {
            continue;
        }
        let Some((_, close, end)) = body_range(&tokens, index) else {
            continue;
        };
        let (name, line) = name(&tokens, index);

        out.push(Function {
            name,
            line,
            complexity: complexity(&tokens, close + 1, end),
            start: close + 1,
            end,
        });
    }

    out
}

/// The parameters' parentheses and the closing `end` of a function at `index`.
pub(crate) fn body_range(tokens: &Significant<'_>, index: usize) -> Option<(usize, usize, usize)> {
    let open = (index + 1..tokens.len()).find(|token| tokens.symbol(*token, Symbol::LeftParen))?;
    let close = tokens.closing_paren(open)?;
    // `Significant::block_end` scans from `open + 1`, so passing the closing parenthesis
    // makes the first body token part of the scan. An empty body (`end` right after `)`)
    // is then found too.
    let end = tokens.block_end(close)?;
    Some((open, close, end))
}

/// The name a reader would use, and the line the `function` keyword is on.
fn name(tokens: &Significant<'_>, index: usize) -> (String, usize) {
    let line = tokens.line(index).unwrap_or(0);

    if let Some(first) = tokens.identifier_at(index + 1) {
        let mut path = vec![first.to_owned()];
        let mut cursor = index + 2;

        while tokens.symbol(cursor, Symbol::Dot) || tokens.symbol(cursor, Symbol::Colon) {
            let Some(next) = tokens.identifier_at(cursor + 1) else {
                break;
            };
            path.push(next.to_owned());
            cursor += 2;
        }

        if tokens.symbol(cursor, Symbol::LeftParen) {
            return (path.join("."), line);
        }
    }

    // `local f = function(...)` and `T.f = function(...)`.
    if index > 0 && tokens.symbol(index - 1, Symbol::Equal) {
        if let Some(target) = assignment_target(tokens, index - 1) {
            return (target, line);
        }
    }

    (format!("<anonymous@{line}>"), line)
}

/// The target of an assignment whose `=` is at `equal`.
fn assignment_target(tokens: &Significant<'_>, equal: usize) -> Option<String> {
    let start = tokens.statement_start(equal);

    if let Some(local) = (start..equal).find(|token| tokens.symbol(*token, Symbol::Local)) {
        if let Some(name) = tokens.identifier_at(local + 1) {
            return Some(name.to_owned());
        }
    }

    let mut parts = vec![tokens.identifier_at(equal.checked_sub(1)?)?.to_owned()];
    let mut cursor = equal.checked_sub(1)?;

    while cursor >= 2
        && (tokens.symbol(cursor - 1, Symbol::Dot) || tokens.symbol(cursor - 1, Symbol::Colon))
    {
        let Some(name) = tokens.identifier_at(cursor - 2) else {
            break;
        };
        parts.push(name.to_owned());
        cursor -= 2;
    }

    parts.reverse();
    Some(parts.join("."))
}

/// Cyclomatic complexity of the body, excluding nested functions.
fn complexity(tokens: &Significant<'_>, start: usize, end: usize) -> usize {
    let mut complexity = 1;
    let mut index = start;

    while index < end {
        if tokens.symbol(index, Symbol::Function) {
            if let Some((_, _, stop)) = body_range(tokens, index) {
                index = stop + 1;
                continue;
            }
        }

        let decision = tokens.symbol(index, Symbol::If)
            || tokens.symbol(index, Symbol::ElseIf)
            || tokens.symbol(index, Symbol::While)
            || tokens.symbol(index, Symbol::For)
            || tokens.symbol(index, Symbol::Repeat)
            || tokens.symbol(index, Symbol::And)
            || tokens.symbol(index, Symbol::Or)
            || (tokens.identifier(index, "assert") && tokens.symbol(index + 1, Symbol::LeftParen));

        if decision {
            complexity += 1;
        }

        index += 1;
    }

    complexity
}

#[cfg(test)]
mod tests {
    use guardblox_syntax::ParsedFile;

    use super::collect;

    fn measured(source: &str) -> Vec<(String, usize)> {
        let parsed = ParsedFile::parse(source).expect("fixture must parse");
        collect(&parsed)
            .into_iter()
            .map(|function| (function.name, function.complexity))
            .collect()
    }

    #[test]
    fn counts_branches_loops_and_boolean_operators() {
        let found = measured(
            "local function f(a, b)\n\
             \tif a and b then\n\
             \t\treturn 1\n\
             \telseif a or b then\n\
             \t\treturn 2\n\
             \telse\n\
             \t\tfor index = 1, 10 do\n\
             \t\t\tprint(index)\n\
             \t\tend\n\
             \tend\n\
             end",
        );
        assert_eq!(found[0].0, "f");
        // 1 + if + and + elseif + or + for
        assert_eq!(found[0].1, 6);
    }

    #[test]
    fn counts_an_if_expression() {
        let found = measured(
            "local f = function(value)\n\
             \tlocal amount = if value then 1 elseif value == 2 then 2 else 3\n\
             \treturn amount\n\
             end",
        );
        assert_eq!(found[0].0, "f");
        // 1 + if + elseif
        assert_eq!(found[0].1, 3);
    }

    #[test]
    fn does_not_count_a_nested_function_in_its_parent() {
        let found = measured(
            "local function outer(value)\n\
             \tlocal inner = function()\n\
             \t\tif value then return 1 end\n\
             \tend\n\
             \treturn inner\n\
             end",
        );
        let outer = found
            .iter()
            .find(|(name, _)| name == "outer")
            .expect("outer");
        assert_eq!(outer.1, 1);
    }

    #[test]
    fn names_methods_and_callbacks() {
        let found = measured(
            "local Shop = {}\n\
             function Shop:buy(player)\n\
             end\n\
             local function helper() end\n\
             local callback = function() end",
        );
        let names: Vec<&str> = found.iter().map(|(name, _)| name.as_str()).collect();
        assert!(names.contains(&"Shop.buy"));
        assert!(names.contains(&"helper"));
        assert!(names.contains(&"callback"));
    }
}
