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
--   Kekkai: Open repo… the sandbox of the focused tab's git repository at its branch (the same one
--                      T3 Code and agents over MCP get), cloned, and a tab at its agent there
--   Kekkai: New…      make a sandbox, start its agent on a prompt, and sit down at it
--   Kekkai: Stop…     shut sandboxes down, disks kept (Attach or Shell starts one again)
--   Kekkai: Sleep…    save their memory and free it (Attach or Shell wakes one where it was)
--   Kekkai: Destroy…  remove sandboxes and their disks, after asking
--   Kekkai: Add to Rex…  install Rex in a sandbox and add it as the Rex host kk-NAME (rex -S kk-NAME)
-- With setup{ rex_hosts = true }, New… does that for every sandbox it makes, and Destroy… removes the host.
-- Each also runs from the CLI with the sandbox named, and then asks nothing:
-- rex do kekkai_attach name=NAME, rex do kekkai_destroy name="a b", rex do kekkai_open dir=~/code/app image=opencode
-- When the policy offers several images (each its own agent), Open and New ask which. Open gives
-- each sandbox it makes setup{ secrets = {...} }, or secrets=A,B from the CLI, besides the image's own.
--
-- Tabs reach a sandbox as `kk-NAME`, which needs `kekkai mcp ssh-config` once (Kekkai's README).
--
-- Another Kekkai host beside it: its ssh-config with a prefix of its own (ssh-config -alias nas- HOST),
-- and setup again with that prefix: setup{ call = { "ssh", "nas", ... }, alias = "nas-" }. Its actions
-- are Kekkai (nas): Attach… and so on, kekkai_nas_attach from the CLI.

local M = {}

local defaults = {
  call = nil,       -- required: the words before `call TOOL`
  alias = "kk-",    -- what ssh-config names a sandbox: kk-NAME
  timeout = 120,    -- seconds for one tool; create waits for the sandbox to boot
  rex_hosts = false, -- true: New… makes each sandbox a Rex host ALIASNAME, Destroy… removes it
  rex = nil,        -- the rex command, when actions cannot find it (their PATH may leave it out)
  secrets = {},     -- what Open repo… asks for as well as the image's own, such as { "GH_TOKEN" } for private repositories
}

-- setup_done: the action prefixes set up, so a host set up twice is a mistake said, not actions replaced.
local setup_done = {}

-- rex_command(given): the rex CLI, given or found. An action's PATH is the server's, which may not have it.
local rex_found
local function rex_command(given)
  if given then return given end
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

-- folder(ctx, args): the folder the action is for: args.dir, else the focused tab's, on this machine.
local function folder(ctx, args)
  if args and args.dir and args.dir ~= "" then
    return (args.dir:gsub("^~", os.getenv("HOME") or "~"))
  end
  if not ctx.block_id then error("kekkai: no tab is focused: rex do kekkai_open dir=FOLDER", 0) end
  local answer = rex.call("block.method", { session_id = ctx.session_id, block_id = ctx.block_id, method = "pwd", params = {} })
  local url = answer and answer.pwd
  if type(url) ~= "string" or url == "" then error("kekkai: the focused tab says nothing of its folder", 0) end
  local host, path = url:match("^file://([^/]*)(/.*)$")
  if path == nil then error("kekkai: the focused tab's folder is " .. url, 0) end
  local here = rex.exec({ "hostname" }, { timeout = 10 })
  local local_names = { [""] = true, localhost = true }
  if here and here.ok then
    local name = here.stdout:gsub("%s+$", "")
    local_names[name] = true
    local_names[(name:gsub("%..*$", ""))] = true
  end
  if not local_names[host] and not local_names[(host:gsub("%..*$", ""))] then
    error("kekkai: the focused tab is on " .. host .. ", not this machine", 0)
  end
  return (path:gsub("%%(%x%x)", function(hex) return string.char(tonumber(hex, 16)) end))
end

-- git(dir, ...): a git command's output in dir, or nil.
local function git(dir, ...)
  local result = rex.exec({ "git", "-C", dir, ... }, { timeout = 30 })
  if result == nil or not result.ok then return nil end
  return (result.stdout:gsub("%s+$", ""))
end

-- setup(given): one Kekkai host's actions, its options in given. Again with another alias for another host.
function M.setup(given)
  given = given or {}
  if type(given.call) ~= "table" or #given.call == 0 then
    error('kekkai.lua: setup{ call = { "ssh", "HOST", ... } } names how to reach kekkai mcp', 0)
  end
  local options = {}
  for key, value in pairs(defaults) do options[key] = value end
  for key, value in pairs(given) do
    if defaults[key] == nil and key ~= "call" then error("kekkai.lua: setup has no option " .. key, 0) end
    options[key] = value
  end
  -- As ssh-config's -alias: so no two hosts' aliases start one another.
  local word = type(options.alias) == "string" and options.alias:match("^([a-z0-9]+)%-$")
  if not word then error('kekkai.lua: alias is lowercase letters and digits, then a -, such as "nas-"', 0) end
  local id, label = "kekkai_", "Kekkai: " -- kk-, the first host, keeps the names it always had
  if options.alias ~= "kk-" then id, label = "kekkai_" .. word .. "_", "Kekkai (" .. word .. "): " end
  if setup_done[id] then error("kekkai.lua: a host with the alias " .. options.alias .. " is set up already", 0) end

  -- tool(name, input): one of kekkai mcp's tools, its answer decoded. An error says what went wrong.
  local function tool(name, input, timeout)
    local argv = {}
    for _, word in ipairs(options.call) do argv[#argv + 1] = word end
    argv[#argv + 1] = "call"
    argv[#argv + 1] = name
    local result, err = rex.exec(argv, { stdin = rex.json.encode(input or {}), timeout = timeout or options.timeout })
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

  -- tab(ctx, name, words): a new tab running `ssh ALIASNAME words...`, labelled with the sandbox.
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
    if #items == 0 then error("kekkai: there are no sandboxes (" .. label .. "New… makes one)", 0) end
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

  -- rex_host(name): Rex installed in the sandbox, and the sandbox a Rex host ALIASNAME.
  local function rex_host(name)
    local host = options.alias .. name
    -- It installs Rex, then fails for want of systemd, which a sandbox has not: rex -S starts the
    -- server when it connects. So what counts is whether rex is there afterwards.
    local install, why = rex.exec({ rex_command(options.rex), "server", "install", "--yes", "ssh://" .. host }, { timeout = 300 })
    local there = rex.exec({ "ssh", host, "test -x .local/bin/rex" }, { timeout = 60 })
    if not (there and there.ok) then
      local said = install and (install.stderr ~= "" and install.stderr or install.stdout) or tostring(why)
      error("kekkai: Rex did not install in " .. name .. ": " .. said:sub(-400), 0)
    end
    rex.exec({ rex_command(options.rex), "hosts", "add", host, "ssh://" .. host })
  end

  -- rex_host_once(name): as rex_host, unless Rex is in the sandbox already.
  local function rex_host_once(name)
    local host = options.alias .. name
    local there = rex.exec({ "ssh", host, "test -x .local/bin/rex" }, { timeout = 60 })
    if there and there.ok then rex.exec({ rex_command(options.rex), "hosts", "add", host, "ssh://" .. host }) else rex_host(name) end
  end

  -- agent(args, title): the image, and so the agent, a new sandbox gets: args.image, else the only
  -- one with an agent session, else the person's pick (the default first); nil when they cancel.
  local function agent(args, title)
    if args and args.image and args.image ~= "" then return args.image end
    local offer = tool("offer")
    local items = {}
    for image, about in pairs(offer.images) do
      if about.session then
        local item = { id = image, icon = "server", subtitle = about.about }
        if image == offer.default_image then table.insert(items, 1, item) else items[#items + 1] = item end
      end
    end
    if #items <= 1 then return items[1] and items[1].id or offer.default_image end
    return rex.ui.pick{ title = title, placeholder = "Agent", items = items }
  end

  -- each(names, toolname): the tool on every sandbox, all tried; one error naming those that failed.
  local function each(names, toolname)
    local failed = {}
    for _, name in ipairs(names) do
      local ok, err = pcall(tool, toolname, { name = name })
      if not ok then failed[#failed + 1] = tostring(err)
      elseif toolname == "destroy" and options.rex_hosts then
        rex.exec({ rex_command(options.rex), "hosts", "remove", options.alias .. name })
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

  rex.action{
    name = id .. "attach",
    title = label .. "Attach…",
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
    name = id .. "shell",
    title = label .. "Shell…",
    description = "A tab with a shell in a sandbox",
    category = "Kekkai",
    keywords = "sandbox ssh terminal",
    args = { name = "string?" },
    run = function(ctx, args)
      local name = chosen(args, "A shell in a sandbox")
      if name then tab(ctx, name, {}) end
    end,
  }

  lifecycle(id .. "stop", label .. "Stop…", "stop",
    "Shut sandboxes down; their disks stay, and Attach or Shell starts them again")
  lifecycle(id .. "sleep", label .. "Sleep…", "sleep",
    "Save sandboxes' memory to disk and free it; Attach or Shell wakes them where they were")
  lifecycle(id .. "destroy", label .. "Destroy…", "destroy",
    "Remove sandboxes and their disks, for good", "Destroy")

  rex.action{
    name = id .. "rex",
    title = label .. "Add to Rex…",
    description = "Install Rex in a sandbox and add it as a Rex host " .. options.alias .. "NAME, for rex -S",
    category = "Kekkai",
    keywords = "sandbox rex host server install",
    args = { name = "string?" },
    run = function(ctx, args)
      local name = chosen(args, "Make a sandbox a Rex host")
      if name then rex_host(name) end
    end,
  }

  rex.action{
    name = id .. "open",
    title = label .. "Open repo…",
    description = "The sandbox of the focused tab's git repository at its branch, cloned, and a tab at its agent there",
    category = "Kekkai",
    keywords = "sandbox open project repository git clone branch agent",
    args = { dir = "string?", image = "string?", secrets = "string?" },
    run = function(ctx, args)
      local dir = folder(ctx, args)
      local remote = git(dir, "remote", "get-url", "origin")
      if remote == nil or remote == "" then
        error("kekkai: " .. dir .. " is no git repository with a remote origin: a sandbox gets a project by cloning it", 0)
      end
      local image = agent(args, "Which agent works on it")
      if image == nil then return end
      local input = { remote = remote, branch = git(dir, "branch", "--show-current") or "", image = image }
      local secrets = {}
      for name in (args and args.secrets or table.concat(options.secrets, ",")):gmatch("[^,%s]+") do secrets[#secrets + 1] = name end
      if #secrets > 0 then input.secrets = secrets end -- an empty table would go as {}, not []
      local opened = tool("open", input, 900)
      if options.rex_hosts then rex_host_once(opened.name) end
      tab(ctx, opened.name, { "session", "attach", opened.dir })
    end,
  }

  rex.action{
    name = id .. "new",
    title = label .. "New…",
    description = "Make a sandbox, start its agent on a prompt, and attach to it",
    category = "Kekkai",
    keywords = "sandbox create agent claude",
    args = { name = "string?", prompt = "string?", image = "string?" },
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
      local image = agent(args, "Its agent")
      if image == nil then return end
      tool("create", { name = name, image = image })
      if prompt and prompt ~= "" then tool("session_start", { name = name, prompt = prompt }) end
      if options.rex_hosts then rex_host(name) end
      tab(ctx, name, { "session", "attach" })
    end,
  }
  setup_done[id] = true
end

return M
