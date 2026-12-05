use plut_core::{FileKind, RunContext, SemanticsConfig, SourceFile};
use plut_syntax::ParsedFile;

use super::{Lt001, Lt002, Lt003, Lt004, Lt005};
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

fn check_with(rule: &dyn Rule, source: &str, semantics: &SemanticsConfig) -> usize {
    let (file, parsed) = ctx(source);
    let ctx = crate::FileCtx {
        file: &file,
        parsed: &parsed,
        dependencies: &[],
    };
    rule.check_with(&ctx, semantics).len()
}

#[test]
fn config_adds_sources_sinks_and_sanitizers() {
    let mut semantics = SemanticsConfig::default();
    semantics.lute.sources.push("request.query".to_owned());
    semantics.lute.path_sinks.push("myfs.read".to_owned());
    semantics.lute.sanitizers.push("safePath".to_owned());

    assert_eq!(
        check_with(&Lt003, "net.request(request.query)\n", &semantics),
        1
    );
    assert_eq!(
        check_with(&Lt002, "myfs.read(process.args[1])\n", &semantics),
        1
    );
    assert_eq!(
        check_with(
            &Lt002,
            "fs.readFileToString(safePath(process.args[1]))\n",
            &semantics
        ),
        0
    );
    assert_eq!(
        check(&Lt002, "fs.readFileToString(safePath(process.args[1]))\n"),
        1
    );
}

#[test]
fn command_injection() {
    let source = "local args = process.args\nprocess.run({ \"sh\", args[1] })\n";
    assert_eq!(check(&Lt001, source), 1);
    assert_eq!(
        check(
            &Lt001,
            "local cmd = process.args[1] .. \" -la\"\nprocess.system(cmd)\n"
        ),
        1
    );
    assert_eq!(
        check(
            &Lt001,
            "local flag = \"-la\" .. \" -lh\"\nprocess.run({ \"ls\", flag })\n"
        ),
        0
    );
}

#[test]
fn path_traversal() {
    assert_eq!(
        check(
            &Lt002,
            "local args = process.args\nfs.writeStringToFile(args[1], \"x\")\n"
        ),
        1
    );
    assert_eq!(
        check(
            &Lt002,
            "local args = process.args\nfs.copy(args[1], \"out.txt\")\n"
        ),
        1
    );
}

#[test]
fn ssrf() {
    let source = "local args = process.args\nnet.request(args[1])\n";
    assert_eq!(check(&Lt003, source), 1);
}

#[test]
fn plaintext_transport() {
    assert_eq!(check(&Lt004, "net.request(\"http://example.com\")\n"), 1);
    assert_eq!(check(&Lt004, "net.request(\"https://example.com\")\n"), 0);
}

#[test]
fn safe_commands_are_quiet() {
    assert_eq!(check(&Lt001, "process.run({ \"echo\", \"ok\" })\n"), 0);
    assert_eq!(
        check(&Lt002, "fs.writeStringToFile(\"out.txt\", \"ok\")\n"),
        0
    );
    assert_eq!(check(&Lt003, "net.request(\"https://example.com\")\n"), 0);
}

#[test]
fn require_aliases_resolve_to_the_real_module() {
    let source = "local f = require(\"@std/fs\")\n\
                  local p = require(\"@lute/process\")\n\
                  local args = p.args\n\
                  f.readFileToString(args[1])\n";
    assert_eq!(check(&Lt002, source), 1);
    assert_eq!(
        check(
            &Lt001,
            "local p = require(\"@lute/process\")\np.system(p.args[1])\n"
        ),
        1
    );
    assert_eq!(
        check(
            &Lt003,
            "local client = require(\"@lute/net/client\")\nclient.request(process.args[1])\n"
        ),
        1
    );
}

#[test]
fn stdin_is_a_source() {
    let source = "local io = require(\"@std/io\")\n\
                  local net = require(\"@std/net\")\n\
                  net.request(io.input())\n";
    assert_eq!(check(&Lt003, source), 1);
}

#[test]
fn secret_logging() {
    assert_eq!(check(&Lt005, "print(\"secret token\", token)\n"), 1);
    assert_eq!(check(&Lt005, "io.write(\"secret token\", token)\n"), 1);
    assert_eq!(check(&Lt005, "print(\"hello\")\n"), 0);
}
