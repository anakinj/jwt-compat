local cjson = require "cjson.safe"
local jwt = require "resty.jwt"
local jwk = require "resty.jwt.jwk"
local validators = require "resty.jwt-validators"

local mode, work = arg[1], arg[2]

local function read(name)
  local file = assert(io.open(work .. "/" .. name))
  local data = cjson.decode(file:read("*a"))
  file:close()
  return data
end

local input = read("input.json")
local supported = { HS256 = true, RS256 = true, PS256 = true, ES256 = true, ES384 = true, ES512 = true, EdDSA = true, Ed25519 = true }

local function key(alg, signing)
  local family = input.key_for_algorithm[alg]
  local entry = input.keys[family]
  if family == "hmac" then return entry.secret end
  return signing and entry.private_pem or entry.public_pem
end

local function message(err)
  local text = type(err) == "table" and (err.reason or cjson.encode(err)) or tostring(err)
  return string.sub(text, 1, 200)
end

local function attempt(action)
  local ok, err = pcall(action)
  if ok then return { ok = true } end
  return { ok = false, error = message(err) }
end

local function check(obj)
  if not obj.verified then error(obj.reason or "not verified", 0) end
end

local entry = { name = "lua-resty-jwt", version = os.getenv("LIBRARY_VERSION") or "unknown" }
local directory

if mode == "produce" then
  local tokens, errors, unsupported = {}, {}, {}
  for _, alg in ipairs(input.algorithms) do
    if not supported[alg] then
      unsupported[#unsupported + 1] = alg
    else
      local list = {}
      local ok, err = pcall(function()
        for _, payload in ipairs(input.payloads) do
          list[#list + 1] = jwt:sign(key(alg, true), { header = { typ = "JWT", alg = alg }, payload = payload })
        end
      end)
      if ok then tokens[alg] = list else errors[alg] = message(err) end
    end
  end
  entry.tokens = next(tokens) and tokens or cjson.empty_table
  entry.errors = next(errors) and errors or cjson.empty_table
  entry.unsupported = unsupported
  directory = "produced"
elseif mode == "verify" then
  local results = {}
  for _, item in ipairs(read("verify.json").tokens) do
    if not supported[item.alg] then
      results[item.id] = { ok = false, unsupported = true }
    else
      results[item.id] = attempt(function()
        check(jwt:verify_with(key(item.alg, false), item.token, { algorithms = { item.alg } }))
      end)
    end
  end
  entry.results = results
  directory = "verified"
elseif mode == "keys" then
  local github = read("github-token.json")
  if github.error then
    entry.github = { ok = false, error = github.error }
  else
    entry.github = attempt(function()
      jwt:set_alg_whitelist({ RS256 = 1 })
      local spec = { iss = validators.equals(github.issuer), aud = validators.equals(github.audience), exp = validators.is_not_expired() }
      check(jwt:verify(cjson.encode(github.jwks), github.token, spec))
      jwt:set_alg_whitelist(nil)
    end)
  end
  local sets = {}
  for _, provider in ipairs(read("keysets.json").providers) do
    local keys = {}
    for index, item in ipairs(provider.jwks.keys) do
      keys[index] = attempt(function()
        local loaded, err = jwk.load(item)
        if not loaded then error(err or "not loaded", 0) end
        if not loaded.keys or not loaded.keys[1] then error("no key in the result", 0) end
        local pkey, pkey_err = jwk.get_pkey(loaded.keys[1])
        if not pkey then error(pkey_err or "no public key", 0) end
      end)
    end
    local set = attempt(function()
      local loaded, err = jwk.to_keyset(provider.jwks)
      if not loaded then error(err or "not loaded", 0) end
    end)
    set.keys = keys
    sets[provider.provider] = set
  end
  entry.jwks = sets
  directory = "loaded"
else
  error("Unknown mode " .. tostring(mode))
end

os.execute("mkdir -p '" .. work .. "/" .. directory .. "'")
local file = assert(io.open(work .. "/" .. directory .. "/lua.json", "w"))
file:write(cjson.encode({ language = "lua", libraries = { entry } }))
file:close()
