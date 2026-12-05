use plut_core::{FileKind, RunContext, SourceFile};
use plut_syntax::ParsedFile;

use super::{Lnb001, Lnb002, Lnb003, Lnb004, Lnb005};
use crate::Rule;

fn ctx(source: &str) -> (SourceFile, ParsedFile) {
    let parsed = ParsedFile::parse(source).expect("parse");
    let file = SourceFile {
        path: "main.luau".into(),
        relative: "main.luau".into(),
        kind: FileKind::Luau,
        instance_path: String::new(),
        class_name: String::new(),
        run_context: RunContext::Unknown,
    };
    (file, parsed)
}

fn check(rule: &dyn Rule, source: &str) -> usize {
    let (file, parsed) = ctx(source);
    let ctx = crate::FileCtx {
        file: &file,
        parsed: &parsed,
        dependencies: &[],
    };
    rule.check(&ctx).len()
}

#[test]
fn command_injection() {
    let source = "local args = process.args\nprocess.exec(args[1])\n";
    assert_eq!(check(&Lnb001, source), 1);
    let built = "local flag = process.args[1] .. \" -la\"\n\
                     process.exec(\"sh\", { flag })\n";
    assert_eq!(check(&Lnb001, built), 1);
    assert_eq!(
        check(
            &Lnb001,
            "local flag = \"-la\" .. \" -lh\"\nprocess.exec(\"ls\", { flag })\n"
        ),
        0
    );
}

#[test]
fn path_traversal() {
    let source = "local args = process.args\nfs.writeFile(args[1], \"x\")\n";
    assert_eq!(check(&Lnb002, source), 1);
}

#[test]
fn ssrf() {
    let source = "local args = process.args\nnet.request(args[1])\n";
    assert_eq!(check(&Lnb003, source), 1);
}

#[test]
fn plaintext_transport() {
    assert_eq!(check(&Lnb004, "net.request(\"http://example.com\")\n"), 1);
    assert_eq!(check(&Lnb004, "net.request(\"https://example.com\")\n"), 0);
}

#[test]
fn safe_commands_are_quiet() {
    assert_eq!(check(&Lnb001, "process.exec(\"echo\", { \"ok\" })\n"), 0);
    assert_eq!(check(&Lnb002, "fs.writeFile(\"out.txt\", \"ok\")\n"), 0);
    assert_eq!(check(&Lnb003, "net.request(\"https://example.com\")\n"), 0);
}

#[test]
fn require_aliases_resolve_to_the_real_module() {
    let source = "local f = require(\"@lune/fs\")\n\
                      local p = require(\"@lune/process\")\n\
                      local args = p.args\n\
                      f.writeFile(args[1], \"x\")\n";
    assert_eq!(check(&Lnb002, source), 1);
    assert_eq!(
        check(
            &Lnb001,
            "local p = require(\"@lune/process\")\np.exec(p.args[1])\n"
        ),
        1
    );
}

#[test]
fn a_served_request_is_a_source() {
    let source = "local n = require(\"@lune/net\")\n\
                      n.serve(8080, function(request)\n\
                      \tn.request(request.url)\n\
                      end)\n";
    assert_eq!(check(&Lnb003, source), 1);
}

#[test]
fn secret_logging() {
    assert_eq!(check(&Lnb005, "print(\"secret token\", token)\n"), 1);
    assert_eq!(check(&Lnb005, "print(\"hello\")\n"), 0);
}
