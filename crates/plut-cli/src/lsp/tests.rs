use super::{hex, percent_decode};

#[test]
fn percent_decodes_a_space() {
    assert_eq!(percent_decode("src/My%20File.luau"), "src/My File.luau");
}

#[test]
fn hex_is_case_insensitive() {
    assert_eq!(hex(b'a'), hex(b'A'));
}
#[test]
fn a_document_reports_a_server_finding() {
    let document = super::Document {
        uri: "file:///tmp/Shop.server.luau".to_owned(),
        path: std::path::PathBuf::from("/tmp/Shop.server.luau"),
        text: "Remote.OnServerEvent:Connect(function(player, amount)\n\
                   \tplayer.leaderstats.Coins.Value += amount\n\
                   end)"
            .to_owned(),
    };
    let diagnostics = document.diagnostics();
    assert!(diagnostics.iter().any(|item| item["code"] == "GB101"));
}

#[test]
fn a_content_length_message_round_trips() {
    let message = serde_json::json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" });
    let mut bytes = Vec::new();
    super::write_message(&mut bytes, &message).expect("write");
    let mut reader = std::io::BufReader::new(bytes.as_slice());
    let decoded = super::read_message(&mut reader)
        .expect("read")
        .expect("one");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&decoded).expect("json"),
        message
    );
}
#[test]
fn a_workspace_scan_reports_a_server_file() {
    let root = std::env::temp_dir().join(format!(
        "plut-lsp-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    std::fs::create_dir_all(&root).expect("root");
    std::fs::write(
        root.join("plut.toml"),
        "[project]\ntargets = [\"roblox\"]\n",
    )
    .expect("config");
    std::fs::write(
        root.join("Shop.server.luau"),
        "Remote.OnServerEvent:Connect(function(player, amount)\n\
             \tplayer.leaderstats.Coins.Value += amount\n\
             end)\n",
    )
    .expect("file");

    let diagnostics = super::workspace_diagnostics(&root);
    assert!(diagnostics.iter().any(|(path, items)| {
        path.ends_with("Shop.server.luau") && items.iter().any(|item| item["code"] == "GB101")
    }));

    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_uri_encodes_a_space() {
    assert_eq!(
        super::uri_from_path(std::path::Path::new("/tmp/My File.luau")),
        "file:///tmp/My%20File.luau"
    );
}
