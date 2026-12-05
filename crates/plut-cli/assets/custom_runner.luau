--!nocheck
-- The custom-rule runner. Plut writes this file and a manifest beside it, then
-- invokes `luneblox run`. Exactly one JSON document goes to stdout; anything a rule
-- prints is ignored by the caller.

local fs = require("@lune/fs")
local luau = require("@lune/luau")
local process = require("@lune/process")
local serde = require("@lune/serde")

local KEYWORDS = {
	["and"] = true,
	["break"] = true,
	["continue"] = true,
	["do"] = true,
	["else"] = true,
	["elseif"] = true,
	["end"] = true,
	["export"] = true,
	["false"] = true,
	["for"] = true,
	["function"] = true,
	["if"] = true,
	["in"] = true,
	["local"] = true,
	["nil"] = true,
	["not"] = true,
	["or"] = true,
	["repeat"] = true,
	["return"] = true,
	["then"] = true,
	["true"] = true,
	["type"] = true,
	["until"] = true,
	["while"] = true,
}

local SYMBOLS = {
	"...",
	"..=",
	"//=",
	"->",
	"::",
	"==",
	"~=",
	"<=",
	">=",
	"+=",
	"-=",
	"*=",
	"/=",
	"%=",
	"^=",
	"..",
	"//",
}

local CONTEXTS = {
	server = true,
	client = true,
	shared = true,
	unknown = true,
}

local TARGETS = {
	roblox = true,
	lute = true,
	lune = true,
	bare = true,
}

local REQUIREMENTS = {
	ast = true,
	taint = true,
}

local function lex(source)
	local tokens = {}
	local length = #source
	local index = 1
	local line = 1
	local column = 1

	local function advance(count)
		local last = math.min(index + count - 1, length)
		while index <= last do
			if string.byte(source, index) == 10 then
				line += 1
				column = 1
			else
				column += 1
			end
			index += 1
		end
	end

	local function add(kind, from, stop, start_line, start_column)
		table.insert(tokens, {
			kind = kind,
			text = string.sub(source, from, stop),
			line = start_line,
			column = start_column,
		})
	end

	while index <= length do
		local byte = string.byte(source, index)

		if byte == 32 or byte == 9 or byte == 13 or byte == 10 then
			advance(1)
		elseif byte == 45 and string.byte(source, index + 1) == 45 then
			-- A line comment, or a long comment when the dashes are followed by `[=*[`.
			if string.byte(source, index + 2) == 91 then
				local equals = string.match(source, "^%[(=*)%[", index + 2)
				if equals then
					local opening = "[" .. equals .. "["
					local closing = "]" .. equals .. "]"
					local _, stop = string.find(source, closing, index + 2 + #opening, true)
					advance((stop or length) - index + 1)
				else
					while index <= length and string.byte(source, index) ~= 10 do
						advance(1)
					end
				end
			else
				while index <= length and string.byte(source, index) ~= 10 do
					advance(1)
				end
			end
		elseif byte == 34 or byte == 39 or byte == 96 then
			local start_line, start_column = line, column
			local from = index
			advance(1)
			while index <= length do
				local current = string.byte(source, index)
				if current == 92 then
					advance(2)
				elseif current == byte then
					advance(1)
					break
				else
					advance(1)
				end
			end
			add("string", from, index - 1, start_line, start_column)
		elseif byte == 91 and (string.byte(source, index + 1) == 91 or string.byte(source, index + 1) == 61) then
			local equals = string.match(source, "^%[(=*)%[", index)
			local start_line, start_column = line, column
			local from = index
			if equals then
				local opening = "[" .. equals .. "["
				local closing = "]" .. equals .. "]"
				local _, stop = string.find(source, closing, index + #opening, true)
				advance((stop or length) - index + 1)
				add("string", from, index - 1, start_line, start_column)
			else
				add("symbol", from, from, start_line, start_column)
				advance(1)
			end
		elseif string.match(string.char(byte), "%d")
			or (byte == 46 and string.match(string.char(string.byte(source, index + 1) or 0), "%d"))
		then
			local start_line, start_column = line, column
			local from = index
			if byte == 46 then
				advance(1)
			end
			while index <= length do
				local current = string.byte(source, index)
				local character = string.char(current)
				if string.match(character, "[%w_.]") then
					if character == "." and string.byte(source, index + 1) == 46 then
						break
					end
					advance(1)
				elseif
					(character == "+" or character == "-")
					and string.match(string.char(string.byte(source, index - 1) or 0), "[eEpP]")
				then
					advance(1)
				else
					break
				end
			end
			add("number", from, index - 1, start_line, start_column)
		elseif string.match(string.char(byte), "[%a_]") then
			local start_line, start_column = line, column
			local from = index
			while index <= length and string.match(string.char(string.byte(source, index)), "[%w_]") do
				advance(1)
			end
			local text = string.sub(source, from, index - 1)
			add(KEYWORDS[text] and "keyword" or "name", from, index - 1, start_line, start_column)
		else
			local start_line, start_column = line, column
			local from = index
			local size = 1
			for _, symbol in SYMBOLS do
				if string.sub(source, index, index + #symbol - 1) == symbol then
					size = #symbol
					break
				end
			end
			advance(size)
			add("symbol", from, index - 1, start_line, start_column)
		end
	end

	return tokens
end

local api = {}

function api.tokens(file)
	if not file._tokens then
		file._tokens = lex(file.source)
	end
	return file._tokens
end

function api.lines(file)
	if not file._lines then
		local lines = {}
		for line in string.gmatch(file.source .. "\n", "(.-)\n") do
			table.insert(lines, line)
		end
		file._lines = lines
	end
	return file._lines
end

local has_ast = type(luau.parse) == "function"
api.capabilities = {
	ast = has_ast,
	taint = true,
	astVersion = has_ast and (luau.astVersion or 0) or 0,
}
api._file = nil

function api.ast(file)
	if not has_ast then
		return nil
	end
	if file._ast ~= nil then
		return file._ast
	end
	if file._ast_error ~= nil then
		return nil
	end

	local ok, parsed = pcall(luau.parse, file.source, {
		maxDepth = 256,
		maxNodes = 1000000,
	})
	if not ok then
		file._ast_error = tostring(parsed)
		return nil
	end

	file._ast = parsed
	return parsed
end

function api.taint(file)
	return file.taint or { handlers = {}, bindings = {} }
end

local function node_matches_fact(node, fact)
	if node.name ~= nil and node.name == fact.name then
		return true
	end
	if node:text() == fact.name then
		return true
	end
	if node.span ~= nil and fact.span ~= nil then
		return fact.span.start <= node.span.start and node.span.start <= fact.span.finish
	end
	return false
end

function api.is_tainted(value)
	local file = api._file
	if file == nil then
		return false, nil
	end

	local facts = api.taint(file)
	if type(value) == "string" then
		for _, fact in facts.bindings do
			if fact.name == value then
				return true, fact
			end
		end
		return false, nil
	end

	for _, fact in facts.bindings do
		if node_matches_fact(value, fact) then
			return true, fact
		end
	end
	return false, nil
end

function api.call_name(node)
	return node.name
end

function api.offset(file, line, column)
	if not has_ast then
		return nil
	end
	local ast = api.ast(file)
	if ast == nil then
		return nil
	end
	return ast:offset(line, column)
end

local function load_rule(path)
	local source = fs.readFile(path)
	local chunk = luau.load(source, { debugName = path })
	return chunk()
end

local function validate(rule, path)
	if type(rule) ~= "table" then
		return nil, "the file must return a table"
	end
	if type(rule.id) ~= "string" or not string.match(rule.id, "^[A-Za-z][A-Za-z0-9_]*$") then
		return nil, "id must match ^[A-Za-z][A-Za-z0-9_]*$"
	end
	if string.match(rule.id, "^GB%d+$") then
		return nil, "id must not reuse a built-in GB number"
	end
	if type(rule.check) ~= "function" then
		return nil, "check must be a function"
	end

	local severity = rule.severity or "warning"
	if severity ~= "info" and severity ~= "warning" and severity ~= "error" then
		return nil, "severity must be info, warning or error"
	end

	local confidence = rule.confidence or "medium"
	if confidence ~= "low" and confidence ~= "medium" and confidence ~= "high" then
		return nil, "confidence must be low, medium or high"
	end

	local cwe = rule.cwe
	if cwe ~= nil and (type(cwe) ~= "number" or cwe < 1 or cwe % 1 ~= 0) then
		return nil, "cwe must be a positive integer"
	end

	local contexts = rule.contexts or { "server", "client", "shared", "unknown" }
	if type(contexts) ~= "table" then
		return nil, "contexts must be a list"
	end
	for _, context in contexts do
		if not CONTEXTS[context] then
			return nil, "unknown context: " .. tostring(context)
		end
	end

	local targets = rule.targets or { "roblox", "lute", "lune", "bare" }
	if type(targets) ~= "table" then
		return nil, "targets must be a list"
	end
	for _, target in targets do
		if not TARGETS[target] then
			return nil, "unknown target: " .. tostring(target)
		end
	end

	local requires = rule.requires or {}
	if type(requires) ~= "table" then
		return nil, "requires must be a list"
	end
	for _, requirement in requires do
		if not REQUIREMENTS[requirement] then
			return nil, "unknown requirement: " .. tostring(requirement)
		end
	end

	return {
		id = rule.id,
		name = type(rule.name) == "string" and rule.name or nil,
		severity = severity,
		confidence = confidence,
		cwe = cwe,
		contexts = contexts,
		targets = targets,
		requires = requires,
		check = rule.check,
		path = path,
	}
end

local function applies(rule, context)
	for _, candidate in rule.contexts do
		if candidate == context then
			return true
		end
	end
	return false
end

local function applies_target(rule, project_targets)
	for _, target in rule.targets do
		for _, project_target in project_targets do
			if target == project_target then
				return true
			end
		end
	end
	return false
end

local function supports(rule)
	for _, requirement in rule.requires do
		if requirement == "ast" and not api.capabilities.ast then
			return false, "requires the AST API; install a newer LuneBlox"
		end
		if requirement == "taint" and not api.capabilities.taint then
			return false, "requires taint facts"
		end
	end
	return true
end

local function normalize(item, file, rule)
	if type(item) ~= "table" then
		return nil, "a finding must be a table"
	end
	if type(item.message) ~= "string" or item.message == "" then
		return nil, "a finding needs a message"
	end
	if type(item.line) ~= "number" or item.line < 1 or item.line % 1 ~= 0 then
		return nil, "line must be a positive integer"
	end

	local column = item.column or 1
	if type(column) ~= "number" or column < 1 or column % 1 ~= 0 then
		return nil, "column must be a positive integer"
	end
	if item.help ~= nil and type(item.help) ~= "string" then
		return nil, "help must be a string"
	end

	return {
		rule = rule.id,
		severity = rule.severity,
		confidence = rule.confidence,
		cwe = rule.cwe,
		path = file.relative,
		line = item.line,
		column = column,
		message = item.message,
		help = item.help,
	}
end

local manifest = serde.decode("json", fs.readFile(process.args[1]))
local findings = {}
local errors = {}
local skipped = {}
local rules = {}
local seen = {}
local project_targets = manifest.targets or { "roblox" }

for _, path in manifest.rules do
	local loaded, value = pcall(load_rule, path)
	if not loaded then
		table.insert(errors, { path = path, message = "could not load: " .. tostring(value) })
	else
		local rule, message = validate(value, path)
		if not rule then
			table.insert(errors, { path = path, message = message })
		elseif seen[rule.id] then
			table.insert(errors, {
				path = path,
				message = "duplicate rule id " .. rule.id .. " (already defined by " .. seen[rule.id] .. ")",
			})
		else
			seen[rule.id] = path
			local supported, reason = supports(rule)
			if manifest.switches[rule.id] == "off" then
				table.insert(skipped, { rule = rule.id, reason = "disabled" })
			elseif not supported then
				table.insert(skipped, { rule = rule.id, reason = reason })
			elseif not applies_target(rule, project_targets) then
				table.insert(skipped, { rule = rule.id, reason = "target" })
			else
				table.insert(rules, rule)
			end
		end
	end
end

for _, file in manifest.files do
	local read, source = pcall(fs.readFile, file.path)
	if not read then
		table.insert(errors, { path = file.relative, message = "could not read: " .. tostring(source) })
	else
		file.source = source
		api._file = file
		for _, rule in rules do
			if applies(rule, file.context) then
				local called, result = pcall(rule.check, file, api)
				if not called then
					table.insert(errors, {
						rule = rule.id,
						path = file.relative,
						message = tostring(result),
					})
				elseif result ~= nil and type(result) ~= "table" then
					table.insert(errors, {
						rule = rule.id,
						path = file.relative,
						message = "check must return a list of findings or nil",
					})
				elseif result then
					for _, item in result do
						local finding, message = normalize(item, file, rule)
						if finding then
							table.insert(findings, finding)
						else
							table.insert(errors, {
								rule = rule.id,
								path = file.relative,
								message = message,
							})
						end
					end
				end
			end
		end
	end
end

api._file = nil

print(serde.encode("json", {
	findings = findings,
	errors = errors,
	capabilities = api.capabilities,
	skipped = skipped,
}))
