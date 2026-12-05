use plut_core::{FileKind, RunContext, SourceFile};
use plut_syntax::ParsedFile;

use super::Gb118;
use crate::{FileCtx, Rule};

fn check(source: &str) -> usize {
    let parsed = ParsedFile::parse(source).expect("fixture must parse");
    let file = SourceFile {
        path: "Items.server.luau".into(),
        kind: FileKind::Luau,
        relative: "Items.server.luau".into(),
        instance_path: "ServerScriptService/Items".to_owned(),
        class_name: "Script".to_owned(),
        run_context: RunContext::Server,
    };
    let ctx = FileCtx {
        file: &file,
        parsed: &parsed,
        dependencies: &[],
    };
    Gb118.check(&ctx).len()
}

#[test]
fn fires_on_a_client_selected_server_item() {
    assert_eq!(
        check(
            "Remote.OnServerEvent:Connect(function(player, id)\n\
             \tlocal item = ServerStorage.Items:FindFirstChild(id)\n\
             \titem:Destroy()\n\
             end)"
        ),
        1
    );
}

#[test]
fn fires_on_an_inline_lookup_chain() {
    assert_eq!(
        check(
            "Remote.OnServerEvent:Connect(function(player, id)\n\
             \tServerStorage.Items:FindFirstChild(id):Destroy()\n\
             end)"
        ),
        1
    );
}

#[test]
fn fires_on_a_client_key_into_a_server_table() {
    assert_eq!(
        check(
            "Remote.OnServerEvent:Connect(function(player, id)\n\
             \tlocal item = Items.itemsLUT[id]\n\
             \titem:Destroy()\n\
             end)"
        ),
        1
    );
}

#[test]
fn stays_quiet_on_a_constant_table_key() {
    assert_eq!(
        check(
            "Remote.OnServerEvent:Connect(function(player)\n\
             \tlocal item = Items.itemsLUT[1]\n\
             \titem:Destroy()\n\
             end)"
        ),
        0
    );
}

#[test]
fn stays_quiet_on_the_player_backpack() {
    assert_eq!(
        check(
            "Remote.OnServerEvent:Connect(function(player, name)\n\
             \tlocal item = player.Backpack:FindFirstChild(name)\n\
             \titem:Destroy()\n\
             end)"
        ),
        0
    );
}

#[test]
fn stays_quiet_on_a_client_index_into_a_player_collection() {
    assert_eq!(
        check(
            "Remote.OnServerEvent:Connect(function(player, slot)\n\
             \tlocal items = player.Backpack:GetChildren()\n\
             \titems[slot]:Destroy()\n\
             end)"
        ),
        0
    );
}

#[test]
fn stays_quiet_on_the_player_key_into_a_server_table() {
    assert_eq!(
        check(
            "Remote.OnServerEvent:Connect(function(player, other)\n\
             \tlocal car = playerCars[player.UserId]\n\
             \tcar:Destroy()\n\
             end)"
        ),
        0
    );
}

#[test]
fn fires_on_another_player_key_into_a_server_table() {
    assert_eq!(
        check(
            "Remote.OnServerEvent:Connect(function(player, other)\n\
             \tlocal car = playerCars[other]\n\
             \tcar:Destroy()\n\
             end)"
        ),
        1
    );
}

#[test]
fn stays_quiet_on_a_player_scoped_plot() {
    assert_eq!(
        check(
            "Remote.OnServerEvent:Connect(function(player, id)\n\
             \tlocal plot = Plots.get(player)\n\
             \tplot.Items[id]:Destroy()\n\
             end)"
        ),
        0
    );
}

#[test]
fn stays_quiet_on_a_player_scoped_vehicle() {
    assert_eq!(
        check(
            "Remote.OnServerEvent:Connect(function(player, id)\n\
             \tlocal vehicle = Vehicles.getVehicle(player)\n\
             \tvehicle.Parts[id]:Destroy()\n\
             end)"
        ),
        0
    );
}

#[test]
fn fires_on_another_plot_selected_by_a_client_key() {
    assert_eq!(
        check(
            "Remote.OnServerEvent:Connect(function(player, plotId, id)\n\
             \tlocal plot = Plots.getById(plotId)\n\
             \tplot.Items[id]:Destroy()\n\
             end)"
        ),
        1
    );
}

#[test]
fn fires_when_the_owner_check_is_after_the_destroy() {
    assert_eq!(
        check(
            "Remote.OnServerEvent:Connect(function(player, id)\n\
             \tlocal item = ServerStorage.Items:FindFirstChild(id)\n\
             \titem:Destroy()\n\
             \tif item.Owner.Value ~= player then return end\n\
             end)"
        ),
        1
    );
}

#[test]
fn stays_quiet_when_the_owner_check_guards_the_destroy() {
    assert_eq!(
        check(
            "Remote.OnServerEvent:Connect(function(player, id)\n\
             \tlocal item = ServerStorage.Items:FindFirstChild(id)\n\
             \tif item.Owner.Value == player then\n\
             \t\titem:Destroy()\n\
             \tend\n\
             end)"
        ),
        0
    );
}

#[test]
fn fires_when_the_owner_check_is_for_another_object() {
    assert_eq!(
        check(
            "Remote.OnServerEvent:Connect(function(player, id)\n\
             \tlocal item = ServerStorage.Items:FindFirstChild(id)\n\
             \tlocal other = ServerStorage.Items:FindFirstChild(id)\n\
             \tif other.Owner.Value ~= player then return end\n\
             \titem:Destroy()\n\
             end)"
        ),
        1
    );
}

#[test]
fn fires_on_wait_for_child() {
    assert_eq!(
        check(
            "Remote.OnServerEvent:Connect(function(player, id)\n\
             \tlocal item = ServerStorage.Items:WaitForChild(id)\n\
             \titem:Destroy()\n\
             end)"
        ),
        1
    );
}

#[test]
fn fires_on_get_children_indexed_by_a_client_key() {
    assert_eq!(
        check(
            "Remote.OnServerEvent:Connect(function(player, id)\n\
             \tlocal items = ServerStorage.Items:GetChildren()\n\
             \titems[tonumber(id)]:Destroy()\n\
             end)"
        ),
        1
    );
}

#[test]
fn stays_quiet_on_get_children_indexed_by_a_constant() {
    assert_eq!(
        check(
            "Remote.OnServerEvent:Connect(function(player)\n\
             \tlocal items = ServerStorage.Items:GetChildren()\n\
             \titems[1]:Destroy()\n\
             end)"
        ),
        0
    );
}

#[test]
fn fires_on_unparenting() {
    assert_eq!(
        check(
            "Remote.OnServerEvent:Connect(function(player, id)\n\
             \tlocal item = ServerStorage.Items:FindFirstChild(id)\n\
             \titem.Parent = nil\n\
             end)"
        ),
        1
    );
}

#[test]
fn fires_on_inline_unparenting() {
    assert_eq!(
        check(
            "Remote.OnServerEvent:Connect(function(player, id)\n\
             \tItems.itemsLUT[id].Parent = nil\n\
             end)"
        ),
        1
    );
}

#[test]
fn stays_quiet_on_inline_unparenting_a_constant() {
    assert_eq!(
        check(
            "Remote.OnServerEvent:Connect(function(player)\n\
             \tItems.itemsLUT[1].Parent = nil\n\
             end)"
        ),
        0
    );
}

#[test]
fn stays_quiet_when_unparenting_an_owned_item() {
    assert_eq!(
        check(
            "Remote.OnServerEvent:Connect(function(player, id)\n\
             \tlocal item = ServerStorage.Items:FindFirstChild(id)\n\
             \tif item.Owner.Value ~= player then return end\n\
             \titem.Parent = nil\n\
             end)"
        ),
        0
    );
}

#[test]
fn stays_quiet_when_the_item_is_owned() {
    assert_eq!(
        check(
            "Remote.OnServerEvent:Connect(function(player, id)\n\
             \tlocal item = ServerStorage.Items:FindFirstChild(id)\n\
             \tif item.Owner.Value ~= player then return end\n\
             \titem:Destroy()\n\
             end)"
        ),
        0
    );
}

#[test]
fn stays_quiet_on_a_client_owned_instance() {
    assert_eq!(
        check(
            "Remote.OnServerEvent:Connect(function(player, item)\n\
             \titem:Destroy()\n\
             end)"
        ),
        0
    );
}

#[test]
fn stays_quiet_on_a_constant_lookup() {
    assert_eq!(
        check(
            "Remote.OnServerEvent:Connect(function(player)\n\
             \tlocal item = ServerStorage.Items:FindFirstChild(\"Sword\")\n\
             \titem:Destroy()\n\
             end)"
        ),
        0
    );
}

#[test]
fn fires_when_only_one_branch_is_self_owned() {
    assert_eq!(
        check(
            "Remote.OnServerEvent:Connect(function(player, id, cond)\n\
             \tlocal container\n\
             \tif cond then\n\
             \t\tcontainer = player.Backpack\n\
             \telse\n\
             \t\tcontainer = ServerStorage.Items\n\
             \tend\n\
             \tlocal item = container[id]\n\
             \titem:Destroy()\n\
             end)"
        ),
        1
    );
}

#[test]
fn stays_quiet_when_a_selected_property_is_copied_to_a_new_instance() {
    assert_eq!(
        check(
            "Remote.OnServerEvent:Connect(function(player, id)\n\
             \tlocal template = ServerStorage.Items:FindFirstChild(id)\n\
             \tlocal part = Instance.new(\"Part\")\n\
             \tpart.CFrame = template.CFrame\n\
             \tpart:Destroy()\n\
             end)"
        ),
        0
    );
}

#[test]
fn stays_quiet_on_a_client_owned_table_index() {
    assert_eq!(
        check(
            "Remote.OnServerEvent:Connect(function(player, clientTable, id)\n\
             \tlocal item = clientTable[id]\n\
             \titem:Destroy()\n\
             end)"
        ),
        0
    );
}

#[test]
fn stays_quiet_on_a_nested_lookup_keyed_by_the_player_name() {
    assert_eq!(
        check(
            "Remote.OnServerEvent:Connect(function(player, petName)\n\
             \tlocal pets = workspace.PlayerPets\n\
             \tpets:FindFirstChild(player.Name):FindFirstChild(petName):Destroy()\n\
             end)"
        ),
        0
    );
}
