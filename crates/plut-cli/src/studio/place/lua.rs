//! The Luau programs run through `execute_luau`.

pub(super) const PAGE: &str = r#"
local HttpService = game:GetService("HttpService")
local skip = {
    Chat = true,
    CoreGui = true,
    CorePackages = true,
    NetworkClient = true,
    NetworkServer = true,
    RobloxPluginGuiService = true,
    RobloxReplicatedStorage = true,
    Studio = true,
    VirtualInputManager = true,
    VirtualUser = true,
}
local items = {}

for _, item in ipairs(game:GetDescendants()) do
    if item:IsA("LuaSourceContainer") then
        local parts = {}
        local node = item
        while node and node ~= game do
            table.insert(parts, 1, node.Name)
            node = node.Parent
        end

        if not skip[parts[1]] then
            local ok, context = pcall(function()
                return item.RunContext.Name
            end)
            table.insert(items, {
                path = item:GetFullName(),
                parts = parts,
                class = item.ClassName,
                context = if ok then context else nil,
            })
        end
    end
end

table.sort(items, function(left, right)
    return left.path < right.path
end)

local offset = __OFFSET__
local limit = __LIMIT__
local lines = {}
for index = offset + 1, math.min(offset + limit, #items) do
    table.insert(lines, HttpService:JSONEncode(items[index]))
end

return #items .. "\n" .. table.concat(lines, "\n")
"#;

/// Fallback source read for a name that dot notation cannot address. Returns the line
/// count on the first line and one chunk of source after it.
pub(super) const READ_PAGE: &str = r#"
local HttpService = game:GetService("HttpService")
local parts = HttpService:JSONDecode(__PARTS__)
local node = game

for index = 1, #parts do
    node = node:FindFirstChild(parts[index], false)
    if not node then return "0\n" end
end

local lines = string.split(node.Source, "\n")
local first = __FIRST__
local last = math.min(first + __LIMIT__ - 1, #lines)
return #lines .. "\n" .. table.concat(lines, "\n", first, last)
"#;
