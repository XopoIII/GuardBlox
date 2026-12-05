//! Shared fixture for the cross-module rule tests.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use plut_core::{FileKind, ModelSource, Project, RunContext, SourceFile};
use plut_syntax::{LexedFile, ParsedFile};

static NEXT: AtomicUsize = AtomicUsize::new(0);

pub struct Fixture {
    root: PathBuf,
    pub project: Project,
    pub sources: Vec<(SourceFile, LexedFile)>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

pub fn fixture(handler: &str, module: &str) -> Fixture {
    let number = NEXT.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("plut-cross-{}-{number}", std::process::id()));
    fs::create_dir_all(&root).expect("temp root");

    let shop_path = root.join("Shop.server.luau");
    let module_path = root.join("Handlers.luau");
    fs::write(&shop_path, handler).expect("handler");
    fs::write(&module_path, module).expect("module");

    let shop = SourceFile {
        path: shop_path,
        relative: PathBuf::from("ServerScriptService/Shop.luau"),
        kind: FileKind::Luau,
        instance_path: "ServerScriptService/Shop".to_owned(),
        class_name: "Script".to_owned(),
        run_context: RunContext::Server,
    };
    let handlers = SourceFile {
        path: module_path,
        relative: PathBuf::from("ServerScriptService/Handlers.luau"),
        kind: FileKind::Luau,
        instance_path: "ServerScriptService/Handlers".to_owned(),
        class_name: "ModuleScript".to_owned(),
        run_context: RunContext::Server,
    };

    let sources = vec![
        (
            shop.clone(),
            ParsedFile::parse(handler).expect("handler parses").lexed(),
        ),
        (
            handlers.clone(),
            ParsedFile::parse(module).expect("module parses").lexed(),
        ),
    ];

    let project = Project {
        root: root.clone(),
        files: vec![shop, handlers],
        generated: 0,
        dependencies: Vec::new(),
        aliases: Vec::new(),
        model: ModelSource::Suffixes,
        notes: Vec::new(),
    };

    Fixture {
        root,
        project,
        sources,
    }
}
