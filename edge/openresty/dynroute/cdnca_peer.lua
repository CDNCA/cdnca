-- Node peer cache (ADR 0035, PEER_CACHE v1). Loaded by
-- cdnca_dynroute.configure only when the skeleton renders peer_cache (some
-- website on this node is on a line group with peer cache on); without it no
-- module, variable or hook runs.
--
-- L1 (the node a visitor reached): a cacheable request whose key's owner in
-- the site's ring is another member goes to that member first (a pass-through
-- pool, as an L2_ROUTING v2 hop: visitor's protocol, port, Host and SNI, the
-- site's own certificate verified); the route the request would have taken
-- (L2 or origin, with its fallback) follows when the owner fails. The L1
-- stores the answer as from any origin.
-- Owner: a request marked p1.<ts>.<epoch>.<sig> in X-Cdnca-L2-Hop from a
-- member's address, signed with the ring key, is a peer hop: served like an
-- L1's trusted L2 hop ($cdnca_l2_trusted, no security, limits or visitor
-- log), never sent to another peer, refused (503, X-Cdnca-Peer-Refuse) when
-- the signature or the cache epoch does not match (the L1 then takes its
-- own route; not counted as a failure).
-- Breaker (ADR 0035 §8): per member and per node, in the shared dictionary
-- cdnca_peer_state (every worker sees it): 2 failures within 10 seconds mark
-- the member failed for 10 seconds, its keys take their own route without
-- trying it; after that one failed attempt marks it failed again, one
-- answer clears it. Only the peer attempts touch the dictionary.
local cjson = require "cjson.safe"

local ngx_var = ngx.var
local crc32 = ngx.crc32_long
local hmac_sha1, encode_base64, decode_base64 = ngx.hmac_sha1, ngx.encode_base64, ngx.decode_base64
local byte, sub, find, match, format, gsub = string.byte, string.sub, string.find, string.match, string.format, string.gsub
local floor, min, max, abs = math.floor, math.min, math.max, math.abs
local tonumber, tostring, ipairs = tonumber, tostring, ipairs

local _M = { version = "1" }

-- ring points per unit of weight, capped so a ring has at most MAX_POINTS
-- (deterministic: every member computes the same ring from the same list)
local POINTS_PER_WEIGHT, MAX_POINTS = 40, 65536
local WINDOW = 120                    -- signature time window, seconds
local MAX_FAILS, FAIL_TIMEOUT = 2, 10 -- breaker: 2 failures, 10 seconds
local STATE_DICTIONARY = "cdnca_peer_state" -- edgeskeleton.PeerStateDictionary
local REFUSE_HEADER = "X-Cdnca-Peer-Refuse"
local REFUSALS = { sig = true, epoch = true }
local URL_SAFE = { ["+"] = "-", ["/"] = "_", ["="] = "" }

local self_id = ""
local site_rings = {} -- site_id -> ring
local compile_pool    -- cdnca_origin's
local state           -- ngx.shared.cdnca_peer_state: f:<node> failures, d:<node> failed

local function build_points(ring)
    local total = 0
    for _, member in ipairs(ring.members) do
        total = total + member.weight
    end
    local scale = min(POINTS_PER_WEIGHT, MAX_POINTS / total)
    local points = {}
    for index, member in ipairs(ring.members) do
        for point = 1, max(1, floor(member.weight * scale)) do
            points[#points + 1] = { crc32(member.node_id .. "#" .. point), index }
        end
    end
    table.sort(points, function(left, right)
        if left[1] ~= right[1] then
            return left[1] < right[1]
        end
        return left[2] < right[2]
    end)
    ring.hashes, ring.owners = {}, {}
    for index, point in ipairs(points) do
        ring.hashes[index], ring.owners[index] = point[1], point[2]
    end
end

-- owner_of(ring, hash): the member of the first point at or after hash
-- (the first point past the last).
local function owner_of(ring, hash)
    local hashes = ring.hashes
    local low, high = 1, #hashes
    if hash > hashes[high] then
        return ring.owners[1]
    end
    while low < high do
        local middle = floor((low + high) / 2)
        if hashes[middle] < hash then
            low = middle + 1
        else
            high = middle
        end
    end
    return ring.owners[low]
end
_M._owner_of = owner_of

local function canonical(address)
    if address and sub(address, 1, 7) == "::ffff:" and find(address, ".", 8, true) then
        return sub(address, 8)
    end
    return address
end

-- configure(text, origin, cache): init_by_lua; text is configure's
-- peer_cache (edgeskeleton peerCacheConfigure). Hooks itself into the
-- origin and cache modules.
function _M.configure(text, origin, cache)
    local document = assert(cjson.decode(text), "cdnca_peer: peer_cache")
    state = assert(ngx.shared[STATE_DICTIONARY], "cdnca_peer: lua_shared_dict " .. STATE_DICTIONARY .. " missing")
    self_id = document.node_id or ""
    site_rings = {}
    for _, entry in ipairs(document.rings or {}) do
        local ring = { id = entry.id, key = decode_base64(entry.key or ""), timeout = entry.connect_timeout_ms,
            members = {}, sources = {} }
        for index, member in ipairs(entry.members) do
            ring.members[index] = { node_id = member.node_id, address = member.address, weight = member.weight }
            if member.node_id == self_id then
                ring.self = index
            end
            ring.sources[member.address] = true
            for _, source in ipairs(member.sources or {}) do
                ring.sources[source] = true
            end
        end
        if ring.self and ring.key and ring.key ~= "" and #ring.members > 1 then
            build_points(ring)
            for _, site_id in ipairs(entry.site_ids or {}) do
                site_rings[site_id] = ring
            end
        end
    end
    compile_pool = origin._compile_pool
    origin.peer_hook(_M)
    if cache then
        cache.peer_hook(_M)
    end
    return _M
end

local function sign(key, ts, host, epoch)
    return (gsub(encode_base64(hmac_sha1(key, ts .. "|" .. host .. "|" .. epoch)), "[+/=]", URL_SAFE))
end

-- split(key): $cdnca_cache_key is <key_prefix>|<generation>|<purge gen>|
-- <host or domain>|<port>|<policy key> (cdnca_cache.access; the prefix and
-- the generations hold no "|"). The epoch is the crc32 of the first three
-- fields; the owner hashes the prefix and the rest (a purge keeps owners).
local function split(key)
    local first = find(key, "|", 1, true)
    local second = first and find(key, "|", first + 1, true)
    local third = second and find(key, "|", second + 1, true)
    if not third then
        return nil
    end
    return format("%08x", crc32(sub(key, 1, third - 1))), sub(key, 1, first) .. sub(key, third + 1)
end

local function refuse(reason)
    ngx.header[REFUSE_HEADER] = reason
    return ngx.exit(ngx.HTTP_SERVICE_UNAVAILABLE)
end

-- hop(site): server_rewrite, before cdnca_dynroute's l2_hop (which removes
-- the mark afterwards). A member's marked request is a peer hop or refused;
-- anyone else's mark is left to l2_hop (removed, an ordinary request).
function _M.hop(site)
    local mark = ngx_var.http_x_cdnca_l2_hop
    if mark == nil or byte(mark, 1) ~= 112 then -- "p"
        return
    end
    local ring = site_rings[site.site_id]
    if not ring or not ring.sources[canonical(ngx_var.remote_addr)] then
        return
    end
    -- from here on the request is a member's: never logged as a visitor's
    ngx_var.cdnca_l2_trusted = "1"
    local ts, epoch, signature = match(mark, "^p1%.(%d+)%.(%x+)%.([%w_-]+)$")
    if not ts or abs(ngx.time() - tonumber(ts)) > WINDOW or signature ~= sign(ring.key, ts, ngx_var.host or "", epoch) then
        return refuse("sig")
    end
    ngx_var.cdnca_peer_hop = epoch
end

-- check_epoch(key): cdnca_cache.access on a cacheable request; a peer hop
-- whose cache epoch is not this node's (a purge or a cache change not yet
-- applied on one side) is refused.
function _M.check_epoch(key)
    local hop = ngx_var.cdnca_peer_hop
    if hop == nil or hop == "" then
        return
    end
    local epoch = split(key)
    if epoch ~= hop then
        return refuse("epoch")
    end
end

-- peer_pool(plan, ring, index): the pass-through pool of one member, built
-- once per site plan (plans are cached by site digest).
local function peer_pool(plan, ring, index)
    local pools = plan.peer_pools
    if not pools then
        pools = {}
        plan.peer_pools = pools
    end
    local pool = pools[index]
    if pool then
        return pool
    end
    local member, base = ring.members[index], plan.default_pool
    pool = compile_pool(plan.site, {
        id = "peer:" .. member.node_id, kind = "peer", algorithm = "round_robin",
        endpoints = { { id = member.node_id, scheme = "http", host = member.address, port = 80, weight = 1,
            node_id = member.node_id } },
        retry = { methods = { "GET", "HEAD" }, max_attempts = 1, connect_timeout_ms = ring.timeout,
            read_timeout_ms = floor(base.read_timeout * 1000), total_budget_ms = floor(base.budget * 1000) },
        keepalive_idle_timeout_ms = base.raw.keepalive_idle_timeout_ms,
    })
    -- the member's breaker is the node's (settle, route), not the worker's
    pool.peer, pool.peer_node, pool.max_fails = true, member.node_id, 0
    pools[index] = pool
    return pool
end

-- route(plan): the peer pool of a visitor's cacheable request whose owner
-- is another member; nil otherwise (the request takes its own route).
function _M.route(plan)
    local ring = site_rings[plan.site_id]
    if not ring or ngx_var.cdnca_l2_trusted == "1" then
        return nil
    end
    local zone = ngx_var.cdnca_cache_zone
    if not zone or zone == "" then
        return nil
    end
    local ctx = ngx.ctx
    local chosen = ctx.cdnca_peer
    if chosen == nil then
        chosen = false
        local key = ngx_var.cdnca_cache_key
        local epoch, stable
        if key and key ~= "" then
            epoch, stable = split(key)
        end
        local owner = epoch and owner_of(ring, crc32(stable))
        -- a failed owner (breaker): the request takes its own route
        if owner and owner ~= ring.self and not state:get("d:" .. ring.members[owner].node_id) then
            local ts = tostring(ngx.time())
            chosen = { owner = owner, mark = "p1." .. ts .. "." .. epoch .. "." .. sign(ring.key, ts, ngx_var.host or "", epoch) }
        end
        ctx.cdnca_peer = chosen
    end
    if not chosen then
        return nil
    end
    return peer_pool(plan, ring, chosen.owner)
end

-- refused(): the failed peer attempt was the owner's refusal (503 with
-- X-Cdnca-Peer-Refuse sig or epoch): neither a failure nor an answer. Read in
-- the balancer before the next attempt, when nginx still holds the refused
-- response's headers (proxy_next_upstream http_503 never passes them on).
function _M.refused()
    return REFUSALS[ngx_var.upstream_http_x_cdnca_peer_refuse or ""] == true
end

-- settle(pool, failed): the outcome of a peer attempt (cdnca_origin
-- free_peer). A failure counts in a 10 second window; the second marks the
-- member failed for FAIL_TIMEOUT and leaves one more failure to mark it
-- again once that ends; an answer clears the count.
function _M.settle(pool, failed)
    local node = pool.peer_node
    if not failed then
        if state:get("f:" .. node) then
            state:delete("f:" .. node)
        end
        return
    end
    local count = state:incr("f:" .. node, 1, 0, FAIL_TIMEOUT)
    if count and count >= MAX_FAILS then
        state:set("d:" .. node, true, FAIL_TIMEOUT)
        state:set("f:" .. node, MAX_FAILS - 1, 2 * FAIL_TIMEOUT)
        ngx.log(ngx.WARN, "cdnca peer: member ", node, " failed ", count, " times, its keys take their own route for ",
            FAIL_TIMEOUT, "s")
    end
end

-- mark(): the X-Cdnca-L2-Hop value of a peer attempt.
function _M.mark()
    local chosen = ngx.ctx.cdnca_peer
    return chosen and chosen.mark or ""
end

return _M
