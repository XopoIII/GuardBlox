use super::{Data, parse};

const SAMPLE: &str = r"
option WriteValidations = true
option MaxPacketSize = 128

event Intent {
    From: Client,
    Type: Reliable,
    Call: SingleSync,
    Rate: 30,
    Burst: 40,
    Data: struct { action: u8(1..64), choice: u8(0..255), sequence: u32 }
}

event Snapshot {
    From: Server,
    Type: Unreliable,
    Data: struct { id: u32 }
}
";

#[test]
fn reads_options() {
    let idl = parse(SAMPLE);
    assert_eq!(idl.option("WriteValidations"), Some("true"));
    assert_eq!(idl.option("MaxPacketSize"), Some("128"));
}

#[test]
fn reads_events_and_directions() {
    let idl = parse(SAMPLE);
    assert_eq!(idl.events.len(), 2);
    assert_eq!(idl.events[0].name, "Intent");
    assert_eq!(idl.events[0].from(), Some("Client"));
    assert_eq!(idl.events[1].from(), Some("Server"));
}

#[test]
fn reads_rate_and_fields() {
    let idl = parse(SAMPLE);
    assert_eq!(idl.events[0].field("Rate"), Some("30"));
    let fields = idl.events[0].data.fields();
    assert_eq!(fields.len(), 3);
    assert_eq!(fields[0].name.as_deref(), Some("action"));
    assert_eq!(fields[0].ty, "u8(1..64)");
}

#[test]
fn ignores_comments() {
    let idl = parse("-- event Nope {\nevent Real {\n From: Client,\n Rate: 5,\n}\n");
    assert_eq!(idl.events.len(), 1);
    assert_eq!(idl.events[0].name, "Real");
}

#[test]
fn reads_a_type_pack_with_names() {
    let idl = parse(
        "event Hit {\n From: Client,\n Data: (Target: Instance(Model), Damage: u8(..100))\n}\n",
    );
    let Data::Pack(fields) = &idl.events[0].data else {
        panic!("expected a pack");
    };
    assert_eq!(fields.len(), 2);
    assert_eq!(fields[0].name.as_deref(), Some("Target"));
    assert_eq!(fields[1].name.as_deref(), Some("Damage"));
    assert_eq!(fields[1].ty, "u8(..100)");
}

#[test]
fn reads_an_unnamed_type_pack() {
    let idl = parse("event Move {\n From: Client,\n Data: (u8, vector)\n}\n");
    let Data::Pack(fields) = &idl.events[0].data else {
        panic!("expected a pack");
    };
    assert_eq!(fields.len(), 2);
    assert_eq!(fields[0].name, None);
    assert_eq!(fields[1].ty, "vector");
}

#[test]
fn reads_a_named_struct_and_resolves_it() {
    let idl = parse(
        "struct Hit {\n Target: Instance(Player),\n Damage: u16(0..500)\n}\n\
         event Damage {\n From: Client,\n Data: Hit\n}\n",
    );
    let Data::Named(name) = &idl.events[0].data else {
        panic!("expected a named type");
    };
    assert_eq!(name, "Hit");
    let fields = idl
        .resolve_struct(name)
        .expect("struct is declared")
        .fields
        .as_slice();
    assert_eq!(fields.len(), 2);
    assert_eq!(fields[0].name.as_deref(), Some("Target"));
}

#[test]
fn reads_a_multiline_struct_body() {
    let idl = parse(
        "struct Probe {\n A: u8,\n B: struct {\n  C: u16,\n },\n}\n\
         event Ping {\n From: Client,\n Data: Probe\n}\n",
    );
    let fields = idl.resolve_struct("Probe").expect("struct is declared");
    assert_eq!(fields.fields.len(), 2);
    assert_eq!(fields.fields[1].name.as_deref(), Some("B"));
}

#[test]
fn reads_a_multiline_type_pack() {
    let idl =
        parse("event Move {\n From: Client,\n Data: (\n  Move: vector,\n  Jump: boolean,\n )\n}\n");
    let fields = idl.events[0].data.fields();
    assert_eq!(fields.len(), 2);
    assert_eq!(fields[0].name.as_deref(), Some("Move"));
    assert_eq!(fields[1].ty, "boolean");
}

#[test]
fn reads_an_inline_event() {
    let idl = parse(
        "event Chat { From: Client, Type: Reliable, Call: ManySync, Rate: 5, Data: string(0..200) }\n",
    );
    assert_eq!(idl.events.len(), 1);
    assert_eq!(idl.events[0].from(), Some("Client"));
    assert_eq!(idl.events[0].field("Rate"), Some("5"));
    assert_eq!(idl.events[0].data.fields().len(), 0);
}

#[test]
fn reads_an_inline_struct() {
    let idl = parse(
        "struct Flags { A: boolean, B: boolean?, C: u8 }\n\
         event Packed { From: Client, Rate: 1, Data: Flags }\n",
    );
    let fields = idl.resolve_struct("Flags").expect("struct is declared");
    assert_eq!(fields.fields.len(), 3);
    assert_eq!(fields.fields[1].name.as_deref(), Some("B"));
}

#[test]
fn resolves_a_generic_struct_by_its_base_name() {
    let idl = parse(
        "struct Fragment<T> { Data: T }\n\
         event E { From: Client, Data: Fragment<u8> }\n",
    );
    assert!(idl.resolve_struct("Fragment<u8>").is_some());
}

#[test]
fn keeps_events_inside_scopes() {
    let idl =
        parse("scope Shop {\n event Buy {\n  From: Client,\n  Rate: 1,\n  Data: u16\n }\n}\n");
    assert_eq!(idl.events.len(), 1);
    assert_eq!(idl.events[0].path(), "Shop.Buy");
}
