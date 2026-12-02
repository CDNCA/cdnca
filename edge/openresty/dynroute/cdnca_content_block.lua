-- 内容封禁: the site object's content_block (edgesite.ContentBlock).
-- A request whose URL or path an active item blocks is answered with the
-- fixed blocked page, status 451, and logged as a security event
-- (security_type content_block, rule_id the item ID, matched the match and
-- path). Only sites whose object carries content_block call this module.
--
--   access(site)        the client pass (cdnca_dynroute.access): exact URL /
--                       path by hash, prefixes by one lookup per distinct
--                       prefix length. An item without a resource type, or
--                       whose type the path's extension names, ends the
--                       request here. An item whose type the extension does
--                       not name waits for the response: ngx.ctx keeps it,
--                       and $cdnca_content_block_wait (declared when a site
--                       has content_block: configure(true)) carries it
--                       across ngx.exec (cache variant, origin follow,
--                       unbuffered location), which clears ngx.ctx.
--   waiting()           header filter gate: an item waits for this response.
--   header_filter()     the response's Content-Type major type (image /
--                       video / audio) matches a waiting item: the response
--                       becomes the blocked page (cdnca_filters.body_filter
--                       sends ngx.ctx.cdnca_error_page).
local cdnca_filters = require "cdnca_filters"

local ngx = ngx
local ngx_var = ngx.var
local ngx_header = ngx.header
local pairs, ipairs, pcall, type, sort = pairs, ipairs, pcall, type, table.sort
local byte, sub, lower, find = string.byte, string.sub, string.lower, string.find
local concat, gmatch, match = table.concat, string.gmatch, string.match

local _M = { _VERSION = "1" }

local STATUS = 451
local PAGE = [[<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>451 内容不可用</title>
<style>body{margin:0;font-family:system-ui,-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;background:#f6f7f9;color:#1f2329}
main{max-width:560px;margin:18vh auto 0;padding:0 24px;text-align:center}h1{font-size:28px;margin:0 0 12px}p{margin:6px 0;color:#646a73;line-height:1.6}</style>
</head><body><main><h1>451</h1><p>该内容已依法依规停止访问。</p><p>This content is unavailable for legal reasons.</p></main></body></html>
]]

-- extension (lower case) -> resource type
local EXTENSIONS = {}
for kind, list in pairs({
    image = { "jpg", "jpeg", "jpe", "png", "gif", "webp", "bmp", "svg", "svgz", "ico", "avif", "tif", "tiff", "heic", "heif", "apng", "jxl" },
    video = { "mp4", "m4v", "webm", "mov", "avi", "mkv", "flv", "f4v", "wmv", "mpg", "mpeg", "3gp", "ts", "m3u8", "mpd", "ogv", "rm", "rmvb" },
    audio = { "mp3", "m4a", "aac", "wav", "ogg", "oga", "opus", "flac", "wma", "amr", "mid", "midi", "ape" },
}) do
    for _, extension in ipairs(list) do
        EXTENSIONS[extension] = kind
    end
end

local SLASH, DOT = byte("/"), byte(".")

-- WAIT: the waiting items, one "type\tid\tmatch\thost\tpath" line each (no
-- field holds a tab or newline: edgesite.ValidContentBlockPath and the
-- host name refuse control characters).
local WAIT = "cdnca_content_block_wait"
local wait_declared = false

-- configure(declared): ContentBlockVariables are declared (init_by_lua).
function _M.configure(declared)
    wait_declared = declared == true
end

-- extension_type(uri): the resource type of the last segment's extension.
local function extension_type(uri)
    for index = #uri, 1, -1 do
        local character = byte(uri, index)
        if character == DOT then
            return EXTENSIONS[lower(sub(uri, index + 1))]
        elseif character == SLASH then
            return nil
        end
    end
    return nil
end

-- compiled per site object (weak keys: a replaced object drops its index)
local indexes = setmetatable({}, { __mode = "k" })

local function add(map, key, rule)
    local list = map[key]
    if not list then
        list = {}
        map[key] = list
    end
    list[#list + 1] = rule
end

-- compile(block): exact[path], exact_url[host .. path] (host has no "/",
-- so the concatenation is unambiguous), prefix[path] / prefix_url[host ..
-- path] with the distinct prefix lengths of each, ascending.
local function compile(block)
    local index = { exact = {}, exact_url = {}, prefix = {}, prefix_url = {}, lengths = {}, url_lengths = {} }
    local seen, url_seen = {}, {}
    for _, rule in ipairs(block.rules or {}) do
        local match, path = rule.match, rule.path
        if match == "path" then
            add(index.exact, path, rule)
        elseif match == "url" then
            add(index.exact_url, rule.host .. path, rule)
        elseif match == "path_prefix" then
            add(index.prefix, path, rule)
            if not seen[#path] then
                seen[#path] = true
                index.lengths[#index.lengths + 1] = #path
            end
        elseif match == "url_prefix" then
            local key = rule.host .. path
            add(index.prefix_url, key, rule)
            if not url_seen[#key] then
                url_seen[#key] = true
                index.url_lengths[#index.url_lengths + 1] = #key
            end
        end
    end
    sort(index.lengths)
    sort(index.url_lengths)
    return index
end

local function set_var(name, value)
    pcall(function() ngx_var[name] = value end)
end

-- mark(rule): the security event of the hit (the telemetry line's fields)
local function mark(rule)
    set_var("cdnca_security_emit", "1")
    set_var("cdnca_security_type", "content_block")
    set_var("cdnca_security_action", "block")
    set_var("cdnca_security_severity", "high")
    set_var("cdnca_security_rule_id", rule.id)
    set_var("cdnca_security_matched", rule.match .. ":" .. (rule.host or "") .. rule.path)
    set_var("cdnca_security_block_page", "1")
end

-- consider(list, kind, pending): the first rule that blocks now, else the
-- waiting rules by type in pending (created on first use).
local function consider(list, kind, pending)
    if not list then
        return nil, pending
    end
    for _, rule in ipairs(list) do
        local wanted = rule.type
        if not wanted or wanted == "" or wanted == kind then
            return rule, pending
        end
        pending = pending or {}
        if not pending[wanted] then
            pending[wanted] = rule
        end
    end
    return nil, pending
end

local function scan_prefixes(map, lengths, value, kind, pending)
    local size = #value
    for _, length in ipairs(lengths) do
        if length > size then
            break
        end
        local rule
        rule, pending = consider(map[sub(value, 1, length)], kind, pending)
        if rule then
            return rule, pending
        end
    end
    return nil, pending
end

local function send_page()
    cdnca_filters.own_page("content_block")
    ngx.status = STATUS
    ngx_header["Content-Type"] = "text/html; charset=utf-8"
    ngx_header["Cache-Control"] = "no-store"
    ngx_header["Content-Length"] = #PAGE
    if ngx_var.request_method ~= "HEAD" then
        ngx.print(PAGE)
    end
    return ngx.exit(STATUS)
end

function _M.access(site)
    local block = site.content_block
    local index = indexes[block]
    if index == nil then
        index = compile(block)
        indexes[block] = index
    end
    local uri = ngx_var.uri
    local host = ngx_var.host
    local kind = extension_type(uri)
    local rule, pending = consider(index.exact[uri], kind, nil)
    if not rule then
        rule, pending = consider(index.exact_url[host .. uri], kind, pending)
    end
    if not rule and #index.lengths > 0 then
        rule, pending = scan_prefixes(index.prefix, index.lengths, uri, kind, pending)
    end
    if not rule and #index.url_lengths > 0 then
        rule, pending = scan_prefixes(index.prefix_url, index.url_lengths, host .. uri, kind, pending)
    end
    if rule then
        mark(rule)
        return send_page()
    end
    if pending then
        ngx.ctx.cdnca_content_block = pending
        if wait_declared then
            local lines = {}
            for wanted, waiting in pairs(pending) do
                lines[#lines + 1] = concat({ wanted, waiting.id, waiting.match, waiting.host or "", waiting.path }, "\t")
            end
            set_var(WAIT, concat(lines, "\n"))
        end
    end
end

-- restore(): the waiting items of an internal pass after ngx.exec.
local function restore()
    if not wait_declared or ngx.is_subrequest then
        return nil
    end
    local raw = ngx_var[WAIT]
    if not raw or raw == "" then
        return nil
    end
    local pending
    for line in gmatch(raw, "[^\n]+") do
        local wanted, id, kind, host, path = match(line, "^([^\t]+)\t([^\t]+)\t([^\t]+)\t([^\t]*)\t(.+)$")
        if wanted then
            pending = pending or {}
            pending[wanted] = { id = id, match = kind, host = host ~= "" and host or nil, path = path }
        end
    end
    return pending
end

function _M.waiting()
    if ngx.ctx.cdnca_content_block then
        return true
    end
    if not wait_declared or ngx.is_subrequest then
        return false
    end
    local raw = ngx_var[WAIT]
    return raw ~= nil and raw ~= ""
end

-- header_filter: a waiting item whose type the response's Content-Type
-- names turns the response into the blocked page.
function _M.header_filter()
    local ctx = ngx.ctx
    local pending = ctx.cdnca_content_block or restore()
    if not pending or ctx.cdnca_error_page then
        return
    end
    local content_type = ngx_header["Content-Type"]
    if type(content_type) == "table" then
        content_type = content_type[1]
    end
    if type(content_type) ~= "string" then
        return
    end
    local slash = find(content_type, "/", 1, true)
    local rule = slash and pending[lower(sub(content_type, 1, slash - 1))]
    if not rule then
        return
    end
    ctx.cdnca_content_block = nil
    if wait_declared then
        set_var(WAIT, "")
    end
    mark(rule)
    -- nothing of the origin's (or the cache's) response survives
    for name in pairs(ngx.resp.get_headers(0, true)) do
        ngx_header[name] = nil
    end
    ngx.status = STATUS
    ngx_header["Content-Type"] = "text/html; charset=utf-8"
    ngx_header["Cache-Control"] = "no-store"
    ngx_header["Content-Length"] = #PAGE
    ctx.cdnca_own_page = "content_block"
    ctx.cdnca_error_page = ngx_var.request_method == "HEAD" and "" or PAGE
end

return _M
