-- kekkai.lua: Kekkai sandboxes in Rex's command palette. Save it beside Rex's init.lua
-- (~/.config/rex/kekkai.lua) and set it up there:
--
--   require("kekkai").setup{
--     -- how this machine runs `kekkai mcp ... call TOOL`: Kekkai's host, over ssh
--     call = { "ssh", "HOST", "/home/me/.local/bin/kekkai", "-dir", "DIR", "mcp", "-policy", "POLICY" },
--   }
--
-- Then `rex config reload`, and in the palette:
--   Kekkai: Attach…   a tab at a sandbox's agent session (ssh -t kk-NAME session attach)
--   Kekkai: Shell…    a tab with a shell in a sandbox (ssh kk-NAME)
--   Kekkai: New…      make a sandbox, start its agent on a prompt, and sit down at it
--   Kekkai: Stop…     shut sandboxes down, disks kept (Attach or Shell starts one again)
--   Kekkai: Sleep…    save their memory and free it (Attach or Shell wakes one where it was)
--   Kekkai: Destroy…  remove sandboxes and their disks, after asking
--   Kekkai: Add to Rex…  install Rex in a sandbox and add it as the Rex host kk-NAME (rex -S kk-NAME)
-- With setup{ rex_hosts = true }, New… does that for every sandbox it makes, and Destroy… removes the host.
-- Each also runs from the CLI with the sandbox named, and then asks nothing:
-- rex do kekkai_attach name=NAME, rex do kekkai_destroy name="a b"
--
-- Tabs reach a sandbox as `kk-NAME`, which needs `kekkai mcp ssh-config` once (Kekkai's README).
local M = {}

local options = {
  call = nil,       -- required: the words before `call TOOL`
  alias = "kk-",    -- what ssh-config names a sandbox: kk-NAME
  timeout = 120,    -- seconds for one tool; create waits for the sandbox to boot
  rex_hosts = false, -- true: New… makes each sandbox a Rex host kk-NAME, Destroy… removes it
  rex = nil,        -- the rex command, when actions cannot find it (their PATH may leave it out)
}

-- rex_command(): the rex CLI. An action's PATH is the server's, which may not have it.
local rex_found
local function rex_command()
  if options.rex then return options.rex end
  if rex_found then return rex_found end
  local home = os.getenv("HOME") or ""
  for _, candidate in ipairs({
    "rex",
    home .. "/Library/Application Support/com.superlogical.rex/RexServer/Versions/Current/Rex Server.app/Contents/MacOS/rex",
    home .. "/.local/bin/rex", "/opt/homebrew/bin/rex", "/usr/local/bin/rex", "/usr/bin/rex",
  }) do
    local r = rex.exec({ candidate, "version" }, { timeout = 10 })
    if r and r.ok then rex_found = candidate; return candidate end
  end
  error('kekkai: the rex command was not found: setup{ rex = "/path/to/rex" }', 0)
end

-- tool(name, input): one of kekkai mcp's tools, its answer decoded. An error says what went wrong.
local function tool(name, input)
  if options.call == nil then
    error('kekkai.lua is not set up: require("kekkai").setup{ call = { ... } } in init.lua', 0)
  end
  local argv = {}
  for _, word in ipairs(options.call) do argv[#argv + 1] = word end
  argv[#argv + 1] = "call"
  argv[#argv + 1] = name
  local result, err = rex.exec(argv, { stdin = rex.json.encode(input or {}), timeout = options.timeout })
  if result == nil then error("kekkai " .. name .. ": " .. tostring(err), 0) end
  local answer = rex.json.decode(result.stdout)
  if not result.ok then
    -- kekkai mcp says what it refused as {"error": ...}; anything else (ssh) on standard error.
    local said = (type(answer) == "table" and answer.error) or result.stderr
    if said == nil or said == "" then said = result.timed_out and "timed out" or ("exit " .. result.code) end
    error("kekkai " .. name .. ": " .. said, 0)
  end
  return answer
end

-- tab(ctx, name, words): a new tab running `ssh kk-NAME words...`, labelled with the sandbox.
local function tab(ctx, name, words)
  local command = { "ssh" }
  if #words > 0 then command[#command + 1] = "-t" end
  command[#command + 1] = options.alias .. name
  for _, word in ipairs(words) do command[#command + 1] = word end
  local window = {
    window_label = name,
    layout = rex.layout.block{
      flavor = "com.superlogical.terminal.shell",
      -- No `shell`: Rex then runs the command itself, in its own environment. shell = "none"
      -- goes through login(1), whose bare PATH and login shell run ssh's ProxyCommand.
      options = { command = command },
    },
  }
  if ctx.session_id then window.session_id = ctx.session_id end
  local made, err = rex.session.new_window(window)
  if made == nil then error("kekkai: could not open a tab: " .. tostring(err), 0) end
end

-- picker(title, multiple): the person's choice among the sandboxes there are: a name, or with
-- multiple a list of names; nil when they cancel.
local function picker(title, multiple)
  local items = {}
  for _, sandbox in ipairs(tool("sandboxes")) do
    items[#items + 1] = {
      id = sandbox.name,
      icon = "server",
      subtitle = sandbox.image .. " · " .. sandbox.vcpus .. " vCPU · " .. sandbox.mem_mib .. " MiB",
      detail = sandbox.phase,
    }
  end
  if #items == 0 then error("kekkai: there are no sandboxes (Kekkai: New… makes one)", 0) end
  return rex.ui.pick{ title = title, placeholder = "Sandbox", items = items, multiple = multiple,
    confirm = multiple and "Next" or nil }
end

-- chosen(args, title): the sandbox named in args, else one picked.
local function chosen(args, title)
  if args and args.name and args.name ~= "" then return args.name end
  return picker(title, false)
end

-- several(args, title): the sandboxes named in args (name = "a b"), else those ticked.
local function several(args, title)
  if args and args.name and args.name ~= "" then
    local names = {}
    for name in args.name:gmatch("%S+") do names[#names + 1] = name end
    return names
  end
  local names = picker(title, true)
  if names == nil or #names == 0 then return nil end
  return names
end

-- rex_host(name): Rex installed in the sandbox, and the sandbox a Rex host kk-NAME.
local function rex_host(name)
  local host = options.alias .. name
  -- It installs Rex, then fails for want of systemd, which a sandbox has not: rex -S starts the
  -- server when it connects. So what counts is whether rex is there afterwards.
  local install, why = rex.exec({ rex_command(), "server", "install", "--yes", "ssh://" .. host }, { timeout = 300 })
  local there = rex.exec({ "ssh", host, "test -x .local/bin/rex" }, { timeout = 60 })
  if not (there and there.ok) then
    local said = install and (install.stderr ~= "" and install.stderr or install.stdout) or tostring(why)
    error("kekkai: Rex did not install in " .. name .. ": " .. said:sub(-400), 0)
  end
  rex.exec({ rex_command(), "hosts", "add", host, "ssh://" .. host })
end

-- each(names, toolname): the tool on every sandbox, all tried; one error naming those that failed.
local function each(names, toolname)
  local failed = {}
  for _, name in ipairs(names) do
    local ok, err = pcall(tool, toolname, { name = name })
    if not ok then failed[#failed + 1] = tostring(err)
    elseif toolname == "destroy" and options.rex_hosts then
      rex.exec({ rex_command(), "hosts", "remove", options.alias .. name })
    end
  end
  if #failed > 0 then error(table.concat(failed, "\n"), 0) end
end

-- lifecycle(name, title, toolname, description, ask): an action running toolname on sandboxes; with ask,
-- after the person confirms it.
local function lifecycle(name, title, toolname, description, ask)
  rex.action{
    name = name,
    title = title,
    description = description,
    category = "Kekkai",
    keywords = "sandbox " .. toolname,
    args = { name = "string?" },
    run = function(ctx, args)
      local names = several(args, (title:gsub("…$", "")))
      if names == nil then return end
      if ask and not (args and args.name) then
        local what = #names == 1 and names[1] or (#names .. " sandboxes: " .. table.concat(names, ", "))
        local answer = rex.ui.pick{ title = ask .. " " .. what .. "?", items = {
          { id = "yes", title = ask .. " " .. what, icon = "server" },
          { id = "no", title = "Keep " .. (#names == 1 and "it" or "them") },
        } }
        if answer ~= "yes" then return end
      end
      each(names, toolname)
    end,
  }
end

function M.setup(given)
  given = given or {}
  if type(given.call) ~= "table" or #given.call == 0 then
    error('kekkai.lua: setup{ call = { "ssh", "HOST", ... } } names how to reach kekkai mcp', 0)
  end
  for key, value in pairs(given) do
    if options[key] == nil and key ~= "call" then error("kekkai.lua: setup has no option " .. key, 0) end
    options[key] = value
  end

  rex.action{
    name = "kekkai_attach",
    title = "Kekkai: Attach…",
    description = "A tab at a sandbox's agent session, started if none runs",
    category = "Kekkai",
    keywords = "sandbox agent claude session",
    args = { name = "string?" },
    run = function(ctx, args)
      local name = chosen(args, "Attach to a sandbox's agent")
      if name then tab(ctx, name, { "session", "attach" }) end
    end,
  }

  rex.action{
    name = "kekkai_shell",
    title = "Kekkai: Shell…",
    description = "A tab with a shell in a sandbox",
    category = "Kekkai",
    keywords = "sandbox ssh terminal",
    args = { name = "string?" },
    run = function(ctx, args)
      local name = chosen(args, "A shell in a sandbox")
      if name then tab(ctx, name, {}) end
    end,
  }

  lifecycle("kekkai_stop", "Kekkai: Stop…", "stop",
    "Shut sandboxes down; their disks stay, and Attach or Shell starts them again")
  lifecycle("kekkai_sleep", "Kekkai: Sleep…", "sleep",
    "Save sandboxes' memory to disk and free it; Attach or Shell wakes them where they were")
  lifecycle("kekkai_destroy", "Kekkai: Destroy…", "destroy",
    "Remove sandboxes and their disks, for good", "Destroy")

  rex.action{
    name = "kekkai_rex",
    title = "Kekkai: Add to Rex…",
    description = "Install Rex in a sandbox and add it as a Rex host kk-NAME, for rex -S",
    category = "Kekkai",
    keywords = "sandbox rex host server install",
    args = { name = "string?" },
    run = function(ctx, args)
      local name = chosen(args, "Make a sandbox a Rex host")
      if name then rex_host(name) end
    end,
  }

  rex.action{
    name = "kekkai_new",
    title = "Kekkai: New…",
    description = "Make a sandbox, start its agent on a prompt, and attach to it",
    category = "Kekkai",
    keywords = "sandbox create agent claude",
    args = { name = "string?", prompt = "string?" },
    run = function(ctx, args)
      args = args or {}
      local name = args.name
      if name == nil then
        name = rex.ui.input{ title = "New sandbox", placeholder = "a-z, 0-9 and -", confirm = "Next" }
        if name == nil or name == "" then return end
      end
      local prompt = args.prompt
      if prompt == nil and args.name == nil then
        prompt = rex.ui.input{ title = "Its agent's task (empty: none)", placeholder = "Fix the failing login test in …", confirm = "Make it" }
        if prompt == nil then return end
      end
      tool("create", { name = name })
      if prompt and prompt ~= "" then tool("session_start", { name = name, prompt = prompt }) end
      if options.rex_hosts then rex_host(name) end
      tab(ctx, name, { "session", "attach" })
    end,
  }
end

return M
