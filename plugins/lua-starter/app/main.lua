-- ZTEPlus 社区轻量插件模板（基于 zteplus-box v2.5.0+ / zteplus-runtime）
-- 零 Go 编译，单包约 6 KiB，独立进程与 cgroup 隔离。

local last_count = 0

local function refresh_summary()
  local devs, err = zte.host.devices()
  if not err and type(devs) == "table" then
    last_count = #devs
    local note = zte.kv.get("note") or "运行中"
    zte.host.summary(string.format("在线设备 %d 台 · %s", last_count, note))
  end
end

refresh_summary()
zte.timer.every(60000, refresh_summary)

zte.http.serve_admin({
  web_dir = "web",
  handler = function(req)
    if req.path == "/api/state" and req.method == "GET" then
      return {
        status = 200,
        json = {
          runtime_version = zte.version,
          device_count = last_count,
          note = zte.kv.get("note") or "",
          lan_ip = zte.env.RPKG_LAN_IP or "",
        },
      }
    end
    if req.path == "/api/note" and req.method == "POST" then
      local body, err = zte.json.decode(req.body)
      if err or type(body) ~= "table" then
        return { status = 400, json = { error = "无效的 JSON 请求" } }
      end
      local note = tostring(body.note or "")
      local ok, serr = zte.kv.set("note", note)
      if not ok then
        return { status = 500, json = { error = serr or "保存失败" } }
      end
      refresh_summary()
      return { status = 200, json = { ok = true, note = note } }
    end
    return { status = 404, json = { error = "not found" } }
  end,
})
