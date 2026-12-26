# `lua-starter` — 零编译 6 KiB 社区插件模板

演示如何基于 **`zteplus-box v2.5.0+`** 或 **`zteplus-runtime v1.0.0+`** 开发免 Go 编译的社区插件：

- `manifest.json`：声明 `arch: "any"` 与 `requires_pkg`（可指向 `zteplus-box >= 2.5.0` 获得现有面板一键自动联动安装，或改为 `zteplus-runtime >= 1.0.0`）。
- `bin/run.sh`：自动通过 `$RPKG_DEP_BIN` 拉起底座内置的 `lua` 安全沙箱。
- `app/main.lua`：使用内置 `zte.http.serve_admin`、`zte.kv`、`zte.host`、`zte.timer` 提供完整后端逻辑。
- `web/`：使用 `/api/v1/rpkg-sdk/` 原生亮暗色主题与桥接（零外链，遵守 CSP）。

## 打包命令

```bash
chmod +x bin/run.sh
tar czf lua-starter-1.0.0-any.rpkg manifest.json bin/run.sh app/main.lua web/index.html web/app.js
```
