# ZTEPlus 密码体系拓扑与防混淆引导规范

> **文档状态**：设计规范与评审基线（面向社区贡献者、前端/工具箱/后端维护者）。
> **目标**：厘清 ZTEPlus 完整版、ZTEPlus-Lite (Beta) 与 `ZTEPlus 工具箱`（`ZTEPlus-Tool`）涉及的全部密码、令牌与密钥边界，统一术语、防止浏览器跨端口串填、消除按钮与引导歧义，确保「忘记密码可自救、最小权限不耦合、敏感凭据零泄漏」。
>
> **合规与脱敏说明**：本文所有示例均使用文档保留局域网地址 `192.168.5.1` 与占位符，不含任何真实设备信息、真实配置或密钥。对外中文统一称呼 **`ZTEPlus 工具箱`**（英文产物名 **`ZTEPlus-Tool`**，CLI **`zteplus-tool`**）。

---

## 一、修订后的密码与凭证拓扑图

```mermaid
flowchart LR
    subgraph CLIENT ["用户端 (宿主机 / 局域网客户端)"]
        TOOL["ZTEPlus 工具箱 (ZTEPlus-Tool) - 本机加密 profile.json / Ed25519 私钥 / ai-profile.json"]
        BROWSER["浏览器 - 密码管理器按账号隔离 (zteplus-admin / zteplus-lite-admin)"]
        EXT["AI / Home Assistant / 外部客户端 - 仅持独立 Bearer 令牌"]
    end

    subgraph ROUTER ["路由器端 (局域网 LAN)"]
        STOCK80["原厂后台 (:80) - 原厂管理员密码 (/usercfg)"]
        SSH22["Dropbear SSH (:22) - 仅 Ed25519 公钥 (authorized_keys)"]
        TELNET23["临时 Telnet (:23) - 默认关闭 / 24位随机一次性密码"]

        subgraph PANEL ["ZTEPlus 控制台 (:9099)"]
            WEBUI["Web 控制台与 API - Session Cookie + CSRF"]
            CFG["config.json - PBKDF2 面板密码哈希 / session_secret / AI 与 HA 令牌 (Lite 无令牌)"]
            CRED["stock-web.cred (仅完整版 0600 隔离文件 - 不进快照/备份/诊断包)"]
            PORTABLE[".zteplus 便携备份 (ZTEP0 明文 / ZTEP1 加密 - 永不含任何口令与令牌)"]
        end
    end

    TOOL -->|"路由器原厂密码 (体检 / 导出与导入 config.bin)"| STOCK80
    TOOL -->|"Ed25519 私钥 + 主机指纹固定"| SSH22
    TOOL -.->|"仅首次引导或手动开启: 一次性随机密码"| TELNET23
    SSH22 -.->|"完整版免配置热重置面板密码 (0600 ctl.sock)"| WEBUI

    BROWSER -->|"路由器原厂密码 (:80)"| STOCK80
    BROWSER -->|"ZTEPlus 面板密码 (:9099)"| WEBUI
    BROWSER -.->|"导出/导入时临时输入: 备份口令 (不落盘)"| PORTABLE

    EXT -->|"AI MCP / HA 独立 Bearer 令牌"| WEBUI

    WEBUI --- CFG
    WEBUI -.->|"管理员按需验证/清除"| CRED
    CRED -.->|"仅本机 127.0.0.1:80 (设备备注同步或已授权 AI 原厂接口)"| STOCK80
```

**核心隔离边界**：
1. **互不联动**：修改 **ZTEPlus 面板密码**、轮换 **访问令牌** 或输入 **备份口令**，均**绝不修改**路由器原厂 `:80` 管理员密码、Wi-Fi 密码或宽带拨号凭据。
2. **凭据不进可移植数据**：路由器内置快照、`.zteplus` 便携备份、脱敏诊断包与日志均采用白名单导出和全链路脱敏（`Redact`），绝不携带面板密码哈希、会话密钥、AI/HA 令牌、`stock-web.cred` 或 SSH 私钥。
3. **本机回环严格收口**：完整版隔离存储的 `stock-web.cred` 仅向路由器本机 `127.0.0.1:80` 发起按需登录、执行白名单操作后立即注销，且默认不对 AI 开放。
4. **救援入口独立**：Dropbear SSH（`:22`）仅允许 Ed25519 公钥登录且独立于 `:9099` 控制面，忘记完整版面板密码或主程序异常时仍可通过工具箱救援。

---

## 二、4 套独立密码与 3 类令牌/密钥边界表

### 2.1 四套独立密码

| 密码名称（标准术语） | 核心用途 | 存放位置与保护方式 | 是否进备份 / 诊断包 | 忘记或失效后的恢复方式（区分完整版 / Lite 版） |
| :--- | :--- | :--- | :--- | :--- |
| **路由器原厂密码**（原厂 `:80` 后台管理员密码） | 登录原厂 Web 后台；供 `ZTEPlus-Tool` 体检、冷备/导入 `config.bin`、开临时 Telnet 与恢复；完整版可选验证保存用于设备备注同步或已授权的 AI 原厂网页接口 | ① 路由器原厂配置分区 `/usercfg`（ZTEPlus 永不修改）<br>② 工具箱可选保存于 `ProfileDir/profile.json`（Windows DPAPI / 其余平台 `0600` AES-256-GCM）<br>③ 完整版可选独立保存于 `/Plugin/zteplus/config/stock-web.cred`（`0600`，独立于 `config.json`；Lite 版不支持） | `.zteplus` 便携备份：**否**<br>路由器内置快照：**否**<br>脱敏诊断包 / 日志：**否**<br>原厂 `config.bin` 冷备：含原厂加密配置，切勿分享 | **完整版 & Lite 版相同**：ZTEPlus 无法查看或重置原厂密码，须通过路由器物理 Reset 或原厂流程重置；若在工具箱或面板保存过旧密码，修改后重新验证/清除即可 |
| **ZTEPlus 面板密码**（`:9099` 控制台登录密码） | 登录局域网 `:9099` ZTEPlus / ZTEPlus-Lite 控制台（最小长度 8 字符，与原厂密码和 Wi-Fi 密码完全独立） | 仅存不可逆加盐哈希，绝不存明文：<br>① **完整版**：`/Plugin/zteplus/config/config.json`（`auth.password_hash`，`PBKDF2-HMAC-SHA256`、`210,000` 次迭代、16B 随机盐）<br>② **Lite 版**：`/status/zteplus-lite/config.json`（`password_salt` + `password_hash`，`PBKDF2-HMAC-SHA256`、`32,768` 次迭代、16B 随机盐，兼容旧版校验） | `.zteplus` 便携备份：**否**<br>路由器内置快照：**否**<br>脱敏诊断包 / 日志：**否** | **完整版**：在 `ZTEPlus-Tool` 使用 **「重置面板密码」**（CLI：`--cli reset-panel-password`），经 SSH 优先走本机 `0600` `ctl.sock` 零中断热重设或清空密码并吊销旧会话（保留业务配置）；守护停机时自动回退安全改写 `config.json` 的 `auth` 段<br>**Lite 版**：不支持免配置热重置（`CanResetPanelPassword=false`）；在 `ZTEPlus-Tool` 重新安装/修复 Lite 并勾选 **「重置为默认配置」**，清空配置后重新设密（不破坏已固化 SSH） |
| **备份口令**（`.zteplus` 可选加密口令） | 在完整版面板导出/导入 `.zteplus` 便携备份时的临时加解密口令（留空导出明文校验 `ZTEP0`；填写则以 `PBKDF2-HMAC-SHA256` 600,000 轮 + `AES-256-GCM` 导出 `ZTEP1`） | **不在路由器或工具箱持久化**；仅在导出/导入当次请求内存中派生密钥，请求结束即释放 | `.zteplus` 便携备份：**否**（`ZTEP1` 文件头仅含魔数与 16B 随机盐）<br>脱敏诊断包 / 日志：**否** | **完整版**：强加密不可找回，遗忘口令的 `ZTEP1` 文件无法解密；直接登录当前路由器 `:9099` 重新导出新备份（或留空导出 `ZTEP0`）即可<br>**Lite 版**：暂不提供 `.zteplus` 便携加密备份 |
| **临时 Telnet 密码**（`:23` 引导/调试密码） | 仅用于首次无 SSH 引导，或用户手动在工具箱开启 LAN Telnet 时的临时登录（SSH 固化验通后默认自动关闭） | 走 `config.bin` 路径开启时由工具箱生成 **24 位随机密码** 写入原厂 `TelnetCfg`（`TS_UPwd`）；走已有 SSH `sendcmd` 路径沿用原厂表原值；**不写入工具箱档案、日志或事件流** | `.zteplus` 便携备份：**否**<br>脱敏诊断包 / 日志：**否**（`Redact` 抹除 `TS_UPwd`；冷备库仅留存开启前的纯净 `config.bin`） | **完整版 & Lite 版相同**：不作为长期凭证，日常应保持关闭并统一使用公钥 SSH；若遗忘或不再使用，直接在 `ZTEPlus-Tool` 关闭 Telnet，或按需重新走开启流程生成新的一次性随机密码 |

### 2.2 三类令牌与密钥

| 凭证类别 | 核心用途 | 存放位置与保护方式 | 是否进备份 / 诊断包 | 丢失、泄露或失效后的恢复方式（区分完整版 / Lite 版） |
| :--- | :--- | :--- | :--- | :--- |
| **SSH Ed25519 密钥对与主机指纹** | `ZTEPlus-Tool` 与终端管理员登录 Dropbear `:22` 的唯一认证方式（每用户独立生成、禁口令登录），用于安装、升级、救援、完整版重置面板密码与两档复原 | ① **私钥**：宿主机 `WorkDir/keys/zteplus_ed25519`（`0600`）<br>② **公钥**：完整版 `/Plugin/ssh32/dbd/authorized_keys`（`0600`）；Lite 版 `/status/zteplus-lite/ssh/authorized_keys`（`0600`）<br>③ **主机指纹（TOFU）**：宿主机 `ProfileDir/profile.json` 按 host 隔离的 `ssh_host_keys` | `.zteplus` / `config.bin` / 诊断包 / 日志：**否**<br>（仅用户主动导出的「迁移包 `.zip`」显式打包本机私钥，界面标注切勿公开分享） | **完整版 & Lite 版相同**：① 换机/丢私钥但仍有原厂密码时，用 `ZTEPlus-Tool` 走标准 SSH 流程生成新密钥并追加公钥，或用旧设备迁移包 `.zip` 迁移；② 误选带密码短语的加密私钥时，按中文报错提示改用免短语专用密钥或 `ssh-keygen -p` 去短语；③ 主机指纹变更时安全拦截，须人工核验路由器身份后再更新信任 |
| **访问令牌（AI MCP / Home Assistant Bearer Token）** | 供局域网外部客户端经 `Authorization: Bearer <token>` 分别调用 `/api/v1/mcp` 或 `/api/v1/ha/*`；两者相互独立，均**不能**登录 `:9099` 网页、修改密码或读取原厂密码 | ① **路由器端（仅完整版）**：`/Plugin/zteplus/config/config.json`（`ai.token` 与 `auth.ha_token`，32B 随机熵 URL-safe 编码；拒绝 URL Query `?token=` 传参）<br>② **宿主机 CLI**：`ProfileDir/ai-profile.json`（`0600`）或外部客户端自身配置 | `.zteplus` 便携备份：**否**<br>路由器内置快照：**否**<br>脱敏诊断包 / 日志：**否** | **完整版**：登录 `:9099` 在「管理 → AI 与 MCP」或「实用工具 → Home Assistant」一键**轮换新令牌**或**吊销/停用**，旧令牌即时失效；本机 CLI 用 `ZTEPlus-Tool ctl logout` 清理后重新 `ctl login`<br>**Lite 版**：不适用（不含 AI MCP 与 HA 桥接） |
| **会话凭证与工具箱回环令牌**（Cookie / CSRF / `X-ZTEPlus-Token`） | 维持 `:9099` 浏览器登录态与防跨站变更；保护 `ZTEPlus-Tool` `127.0.0.1` 本地接口防跨站调用 | ① **完整版**：`config.json` 存 `auth.session_secret` 与 `session_epoch`，浏览器持 `HttpOnly; SameSite=Strict` 的 `zteplus_session` + `X-CSRF-Token`（`session` 模式令牌仅驻留内存）<br>② **Lite 版**：纯内存 24h `zteplus_lite_sid` Cookie<br>③ **工具箱**：进程内随机一次性 `X-ZTEPlus-Token`（`HttpOnly; SameSite=Strict`） | `.zteplus` 便携备份：**否**<br>脱敏诊断包 / 日志：**否** | **完整版**：面板点击「退出全部设备」（`POST /api/v1/auth/logout-all`）、改密或工具箱重置面板密码，立即递增 `session_epoch` 吊销全部会话<br>**Lite 版**：退出登录、改密或重启 `zteplus-lite` 清空全部内存会话<br>**工具箱**：重启 `ZTEPlus-Tool` 自动轮换回环令牌 |

---

## 三、关键易混淆点与本提议的修订项

以下 7 项修订作为 Web 控制台、Lite 控制面、`ZTEPlus-Tool` 与社区文档的共同约束基线，评审与后续改动须保持四端一致：

### 1. 术语全站统一

禁止在界面文案、按钮、报错或用户文档中混用“控制台口令”“已存密码”“管理密码”等容易指代不明的简称，统一使用以下 4 组规范称呼：

| 规范术语 | 明确指代对象 | 淘汰 / 避免的模糊表述 |
| :--- | :--- | :--- |
| **路由器原厂密码**（或 **原厂后台密码**） | 中兴原厂 `:80` Web 后台管理员密码 | 裸写“管理密码”“路由器密码”“已存密码” |
| **ZTEPlus 面板密码** | ZTEPlus / ZTEPlus-Lite `:9099` 控制台登录密码 | “控制台口令”“面板口令”“网页密码” |
| **备份口令** | `.zteplus` 便携配置备份导出/导入时的可选加解密口令 | “备份密码”（避免与登录密码混淆） |
| **访问令牌**（按场景注明 **AI 访问令牌** / **HA 访问令牌**） | `/api/v1/mcp` 与 `/api/v1/ha/*` 的独立 Bearer Token | “接口密码”“API 密钥/密码” |

同时延续仓库命名规范：对外中文统一使用 **`ZTEPlus 工具箱`**（产物名 `ZTEPlus-Tool`，CLI `zteplus-tool`），不引入其他旧称或别名。

### 2. 首次安装完成卡 → `:9099` 首次设密 → 登录页忘记密码的衔接微引导

打通新用户从安装完成到日常登录、再到忘记密码的三段式闭环提示：

1. **工具箱安装完成卡**：展示 `http://<网关IP>:9099` 入口的同时，用一行微提示明确告知「首次打开需**新建一个 ZTEPlus 面板密码**，与路由器原厂密码独立，不会修改原厂后台与 Wi-Fi 密码」。
2. **`:9099` 首次设密页**：标题与说明直白强调「请新建 **ZTEPlus 面板密码**（至少 8 位）」，提醒与路由器原厂密码相互独立，避免用户误以为此处必须填原厂密码。
3. **`:9099` 登录页与错误/锁定提示**：提供常驻「忘记面板密码？」折叠/轻提示：
   - **完整版**：指引使用 `ZTEPlus-Tool` → 「重置面板密码」（经已固化 SSH 热重置，保留业务配置）；
   - **Lite 版**：指引使用 `ZTEPlus-Tool` 重新安装/修复 Lite 并勾选「重置为默认配置」（清空 Lite 配置后重设，不破坏已固化 SSH）。

### 3. 浏览器密码管理器同域名（`192.168.5.1`）跨端口防串填规范

**根因**：主流浏览器与第三方密码管理器默认按主机名（`192.168.5.1`）而非端口（`:80` vs `:9099`）索引凭据；若 `:9099` 表单缺少独立用户名锚点或原厂验证框未禁止自动填充，浏览器极易把 `:80` 的路由器原厂密码串填到 `:9099` 登录框，或在「AI 与 MCP」验证原厂密码时误填/覆写面板密码条目。

**统一规范**：
- **完整版 `:9099` 设密 / 登录 / 改密表单**：内嵌视觉隐藏（`aria-hidden` / 只读固定值）的账号标识字段 `username="zteplus-admin"`，配合规范的 `autocomplete="username"`、`autocomplete="current-password"` 与 `autocomplete="new-password"`，强制密码管理器将 `:9099` 面板密码归入 `zteplus-admin` 独立条目。
- **Lite 版 `:9099` 设密 / 登录 / 改密表单**：同理内嵌只读隐藏账号字段 `username="zteplus-lite-admin"`，既与 `:80` 原厂后台隔离，也避免同一局域网切换完整版与 Lite 版时条目互相覆盖。
- **完整版「AI 与 MCP」原厂后台密码验证框**：必须显式设置 `autocomplete="off"`（不关联 `zteplus-admin` 账号表单），防止浏览器把面板密码误填进原厂验证框，或弹出「更新 `zteplus-admin` 密码」提示导致面板密码记录被原厂密码覆写。

### 4. 工具箱与控制台按钮命名消歧

凡涉及「清除」或「重置」密码的操作按钮，必须**自带明确宾语**并配简要影响范围说明：

| 所在位置 | 规范按钮文案 | 实际作用对象与边界 |
| :--- | :--- | :--- |
| `ZTEPlus-Tool` 连接页 | **清除已存原厂密码** | 仅删除本机 `ProfileDir/profile.json` 中加密保存的路由器原厂密码，不影响路由器端任何设置 |
| 完整版控制台「AI 与 MCP」页 | **清除原厂后台密码** | 调用 `DELETE /api/v1/ai/stock-web/credential`，仅删除路由器侧隔离文件 `stock-web.cred` 并关闭 `allow_stock_web`，不影响原厂 `:80` 密码、`:9099` 面板密码或 AI 访问令牌 |
| `ZTEPlus-Tool` 高级工具 | **重置面板密码** | 仅经 SSH 修改或清空完整版 `:9099` 面板密码并吊销旧会话，不影响路由器原厂密码与 Wi-Fi 密码 |

### 5. 原厂后台密码的「仅保存凭证（供设备备注同步，不开放给 AI）」解耦路径

**痛点**：完整版控制台「设备列表」支持将用户修改的设备备注同步回原厂 `:80` 后台（`PATCH /api/v1/devices/{mac}` 的 `sync_stock: true`），该能力仅由已登录面板的管理员触发，并不依赖 AI MCP。若验证原厂后台密码的入口仅提供「验证并开启 AI 原厂网页接口」，会迫使只需要同步设备备注的用户错误扩大 AI 权限。

**解耦规范**：
- 后端 `POST /api/v1/ai/stock-web/verify` 显式区分 `enable: false` 与 `enable: true`：传 `enable: false` 时仅向本机 `127.0.0.1:80` 验证密码并原子写入 `0600` `/Plugin/zteplus/config/stock-web.cred`，**保持 `ai.allow_stock_web = false`**，也不要求启用 `ai.enabled`；
- 前端在「AI 与 MCP」原厂后台密码验证卡片提供清晰的 **「仅保存密码（不开 AI 接口）」** 动作与状态标签（如「已保存原厂后台密码（仅本地备注同步，未向 AI 开放）」），实现「本地管理员设备备注同步」与「AI 远程调用 `stock_web_*`」的彻底解耦。

### 6. Lite 版首次设密/改密双框确认防锁死与重装重置指引

**痛点**：`ZTEPlus-Lite (Beta)` 面向无 `/Plugin` 紧凑机型，不支持工具箱免配置热重置面板密码（`CanResetPanelPassword=false`）。若首次设密或改密仅有单输入框，一次误输即会导致管理员锁死在门外。

**防锁死与恢复规范**：
- **前端硬性双框确认**：Lite 版 `:9099` 首次设密与修改密码表单均必须提供 **「新密码」+「确认新密码」** 双输入框，提交前校验长度（≥ 8 位）与两次输入完全一致，不一致时拦截提交并给出明确中文提示；
- **清晰重置路径**：在 Lite 版登录页、`ZTEPlus-Tool` 工具箱界面与文档中统一说明：Lite 版忘记密码时，只需在 `ZTEPlus-Tool` 重新安装/修复 `ZTEPlus-Lite` 并勾选 **「重置为默认配置」**，重置 `/status/zteplus-lite/config.json` 后再次访问 `:9099` 重新设密即可，过程中不删除已固化的 Lite SSH，也不改动路由器原厂密码。

### 7. 工具箱手动开启 Telnet 一次性密码展示与加密 SSH 私钥友好报错

1. **手动开启 Telnet 走 `config.bin` 路径的一次性密码展示（零日志落地）**：
   - 当无可用 SSH（或 SSH 命令失败回退原厂 Web 路径）、工具箱通过导出 → 补丁 → 导入 `config.bin` 开启 LAN Telnet 时，工作流会生成 24 位随机密码并通过返回值 `SetTelnetResult.TelnetPassword` 交付调用方；
   - 工具箱 GUI 完成卡与 CLI 结果输出必须**一次性清晰展示**该临时密码（附复制按钮与「关闭窗口后不再显示，建议固化 SSH 后关闭 Telnet」提示），同时严格遵守零密钥泄漏红线——**不写入 `profile.json`、不写入事件流/运行日志、不进入脱敏排障报告**。
2. **加密 SSH 私钥的中文友好报错**：
   - `ZTEPlus-Tool` 纯 Go SSH 客户端（`companion/core/sshclient`）默认生成与加载免密码短语的本机专用 Ed25519 私钥（`WorkDir/keys/zteplus_ed25519`）；
   - 当用户手动导入了带密码短语（Passphrase）保护的 OpenSSH/PEM 私钥时，`ssh.ParsePrivateKey` 会返回 `ssh.PassphraseMissingError`；工具箱须识别该错误并输出清晰中文指引（说明当前工具箱暂不支持带密码短语的加密私钥，请改用工具箱生成的专用私钥，或先在终端执行 `ssh-keygen -p -f <私钥路径>` 去除短语后再选择），避免把英文底层错误直接暴露给用户。

---

## 四、关联文档

- [`docs/FAQ.md`](../FAQ.md) — 面向普通用户的密码区别、串填排查与忘记密码速查
- [`docs/INSTALL-AND-RESTORE.md`](../INSTALL-AND-RESTORE.md) — 首次安装建密、原厂后台密码仅保存模式与两档恢复步骤
- [`companion/README.md`](../../companion/README.md) — `ZTEPlus-Tool` 重置面板密码与临时 Telnet 能力边界说明
- [`docs/design/API-CONTRACT.md`](API-CONTRACT.md) — 鉴权、会话、便携备份与 AI/原厂接口契约
- [`docs/design/COMPANION-ARCHITECTURE.md`](COMPANION-ARCHITECTURE.md) — 五端工具箱安全红线与本机档案加密架构
