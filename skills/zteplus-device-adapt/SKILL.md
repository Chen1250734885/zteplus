---
name: zteplus-device-adapt
description: Guide step-by-step adaptation of a new ZTE stock-firmware router model for ZTEPlus-Tool (Tier 1) and full ZTEPlus (Tier 2), from sanitized hardware probing and triage to isolated DeviceProfile/hwprofile changes, offline synthetic tests, and live verification.
---

# ZTEPlus New-Device Adaptation Workflow

Use this skill when a user wants to adapt another ZTE stock-firmware router to **ZTEPlus 工具箱（`ZTEPlus-Tool`）** (Tier 1) or the full **ZTEPlus** control plane (Tier 2).

> **Mandatory baseline**: Always obey [`AGENTS.md`](../../AGENTS.md) red lines — zero flashing, `/Plugin ≥ 2.5 MiB` (or `/status ≥ 2.5 MiB` on Lite) free floor, zero third-party deps in `src/zteplus/go.mod`, 100% offline automated tests, no BE5100 regressions, and **never** commit or request real `config.bin`, raw XML, firmware images, passwords, SSH private keys, real MACs, or device SNs.

---

## Step 1: Read Reference Files First

Before touching any file, read:
1. `docs/DEVICE-ADAPTATION.md` — Tier 1 / Tier 2 criteria and BusyBox-safe read-only probe commands.
2. `docs/devices/README.md` & `docs/devices/CASE-STUDY-SR7410.md` — Hardware matrix across 12 registered ZTE models (MTK Wi-Fi 7 `BE5100`/`BE5100 Pro+`/`BE6800 Pro+`/`BE3600 Pro`, Qualcomm Wi-Fi 7 `BE7200 Pro+`/`BE7200 Max`, wired-only 5×2.5G + USB 3.0 `星云 MAX`, no-`/Plugin` `ZTEPlus-Lite Beta` models `AX3000`/`AX3000 Pro+`/`AX5400 Pro+`, and `tier1_config` boundary references `AX1500`/`AX3000T`).
3. `companion/core/ztecfg/profile.go` & `keys.go` — Registered `DeviceProfile` entries, `Aliases`, `NoPluginPlatform`, `LitePlatform`, `StaticDropbearARM64`, `AutostartMode`, boundary-aware longest-token matching, `AcceptsKey`, and key discovery order; plus `companion/core/workflow/device.go` (`ResolveContainerProfile`) for shared-key sibling isolation via XML `DevInfo`.
4. `src/zteplus/internal/hwprofile/hwprofile.go` — Only if Tier 2 needs hardware-tier or board overrides.

---

## Cross-Vendor Platform Adapter Layer (`src/zteplus/internal/platform`)

For non-ZTE Linux/OpenWrt targets or downstream brand forks, ZTEPlus provides a zero-overhead `Adapter` registry in `src/zteplus/internal/platform` so vendor conditionals stay isolated from core packages:

- **Registry & priority**: `platform.Register(priority, factory)` (`PriorityZTE = 100`, `PriorityGeneric = 10`), `platform.Resolve(ctx, fs)`, `platform.ResolveByName(name)`, and `platform.RegisteredNames()`.
- **Built-in adapters**:
  - `ZTEAdapter` (`zte.go`): `Name() == "zte"`, `SupportsStockTuning() == true`, `DefaultDataDir() == "/Plugin/zteplus"`, `DefaultLANBridge() == "br0"`, detects `/proc/capability/boardtype`.
  - `GenericAdapter` (`generic.go`): `Name() == "generic"`, `SupportsStockTuning() == false`, `DefaultDataDir() == "/data/zteplus"`, `DefaultLANBridge() == "br-lan"`, detects `/etc/openwrt_release`, `/etc/os-release`, or `/proc/version`, and counts non-root-hub USB devices in `/sys/bus/usb/devices` when `/proc/capability/portinfo` is absent.
- **Vendor-neutral probing**: Plugins and UI read `RPKG_LAN_BRIDGE` / `GET /api/v1/rpkg-sdk/context` rather than hardcoding `br0`, and `StockTuningSupported()` automatically locks all Level-3 `stock_tuning` MCP tools on non-ZTE adapters.

---

## Step 2: Confirm Target Tier & Collect Sanitized Read-Only Facts

Ask the user to confirm the adaptation tier:
- **Tier 1 (`full` Stage 1 / `tier1_config`)**: Stock `config.bin` backup + round-trip verification, LAN Telnet toggle, and factory restore; on `/Plugin` devices with root SSH capability, also persistent key-based Dropbear SSH and silent-upgrade lock. On resource-constrained or non-root-Telnet models lacking plugin autostart (e.g. `SR6001T` / `E2631T`), stop cleanly at `tier1_config` with fail-closed guards on `SetupSSH` / `InstallZTEPlus` (never attempt privilege escalation).
- **`ZTEPlus-Lite (Beta)` (`lite_beta`)**: For `256 MiB` routers without `/Plugin` / `PluginInfo` (`E2631`, `SR6110`, `SR6211`), adding isolated `/status/zteplus-lite` static Dropbear SSH (`arm5`/`arm64`), lightweight `:9099` panel, and single-slot `.rpkg` support (strictly enforcing `/status ≥ 2.50 MiB` free; no AI MCP or stock Wi-Fi/FFE tuning).
- **Tier 2 (`full`)**: Everything in Tier 1 + `:9099` Web Console, encrypted DNS (DoT/DoH), local domain filtering, utilities, `.rpkg` plugins, and AI MCP.

Have the user run the BusyBox-safe read-only probe commands in `docs/DEVICE-ADAPTATION.md` §2 (covering `uname`, `id`, `boardtype`, `versionstates`, `cpuinfo`, `mtd`/`bad_blocks`, `df -Pk`, `/lib/ld-*`, missing BusyBox applets, `PluginInfo`/`QDCfg`/upgrade tables, `cgroups`, `ieee80211`, `usb`, and Wi-Fi CLI tools; older BusyBox v1.17 lacks `head`, `tail`, and `sed -E`, so use `sed -n '1,20p'`). **Explicitly remind the user to redact SN, MAC, public IP, PPPoE username/password, and Wi-Fi passwords before pasting, and keep any local investigation strictly local — only clean sanitized facts, isolated code, synthetic tests, and live closure records enter the repo/PR.**

Use the quick triage rules in `docs/DEVICE-ADAPTATION.md` §2 to pick the target tier before touching code:
- `id` is non-root (`uid != 0`), or no autostart daemon/table exists, or writable partition `< 4.5 MiB` → `tier1_config` (never attempt privilege escalation).
- No `/Plugin` / `PluginInfo`, but `/status ≥ 4.5 MiB` + `/owdptsplugin/bin` + `QDCfg.OwdptsplugindEnable` → `lite_beta` (`arm64` or soft-float `arm5` per `uname -m` / `cpuinfo`).
- `aarch64` + `/Plugin ≥ 15 MiB` + `PluginInfo` → `full` (`plugininfo`), or `QDCfg.QdUUplugindEnable` → `full` (`qduu`, with `DirectFlashELF: true` on 256 MiB RAM).

**Offline-first tip**: Keep WAN unplugged during initial cold backup and baseline testing so stock cloud silent updates do not mutate the router before a verified virgin `config.bin` backup is secured.

**Never guess**:
- Type-4 container Key / IV (start with `python3 tools/zte_cfg.py inspect --in config.bin`, check public community references such as `mkst/zte-config-utility`, and confirm via live `byte_identical = true` round-trip)
- Telnet / PortControl / silent-upgrade table names
- Minimum verified firmware string

---

## Step 3: Triage Effort Using the 3-Layer Multi-Device Architecture

Classify the target router before writing code — most CSP-family ZTE routers fall into Level A:

| Level | When it applies | Typical code surface |
| :--- | :--- | :--- |
| **Level A · Profile-only (smallest)** | Same ARM64 ZTE CSP family, standard `/Plugin` + `PluginInfo`, standard `TelnetCfg`/`PortControl`, `iw` or Qualcomm `wlanconfig` already supported | Append 1 `DeviceProfile` in `companion/core/ztecfg/profile.go` + required updates to `tools/zte_cfg.py` and `docs/devices/profiles-contract.json` + synthetic tests + `docs/COMPATIBILITY.md` |
| **Level B · Hardware tier / quirks** | Different RAM/flash tier, custom `boardtype` quirks, different tmpfs budget, or minor `PluginInfo` / upgrade-table differences | Level A + board entry / detection rule in `src/zteplus/internal/hwprofile/hwprofile.go` (driven by runtime probe or `DeviceProfile` fields, never breaking `be5100`) |
| **Level C · New runtime adapter / `tier1_config` boundary** | New Wi-Fi CLI stack, new firewall / NAT table schema, or resource-/permission-bounded platform lacking `/Plugin` or root autostart | Level B + isolated adapter behind existing interfaces; OR register a `NoPluginPlatform: true` (`tier1_config`, `AutostartMode: none`) `DeviceProfile` with fail-closed guards on `SetupSSH` / `InstallZTEPlus` and document the boundary in `docs/devices/<BOARD>.md` |

---

## Step 4: Implement Minimal, Isolated Changes

1. **Register `DeviceProfile` & Complete `ZTEPlus-Tool` (`companion/`) Parity**:
   - Append to `defaultProfiles` in `companion/core/ztecfg/profile.go` (**keep `be5100` first**). If `/proc/capability/boardtype` uses an internal board code (such as `E3710P` on `ZXSLC SR7110`), declare `Aliases` so both board codes and model names match cleanly without shorter sibling prefixes (`BE5100`) shadowing longer ones (`BE5100 Pro+`). When sharing a Type-4 key across sibling models, verify `DeviceProfile.AcceptsKey`, `workflow.ResolveContainerProfile`, and `tools/zte_cfg.py` (`profile_hint_from_xml`) isolate all siblings cleanly.
   - **Required for every profile PR**: update `tools/zte_cfg.py` and `docs/devices/profiles-contract.json` together. CI runs `tools/test_profile_contract.py` to check IDs, boards, aliases, minimum firmware versions, tiers, and autostart modes against Go. Keep keys and IVs out of the public JSON.
   - **Check `ZTEPlus-Tool` surfaces**: `companion/core/localui/ui/index.html` (`#gateProfile`), `companion/core/localui/ui/app.js`, `companion/scripts/package-macos-app.sh`, `companion/README.md`, `companion/core/localui/backups_test.go`, and `companion/cmd/zteplus-tool/cli_test.go`.
   - **Check router-side model display**: if `/proc/capability/boardtype` differs from `SR7100`, update `src/zteplus/internal/app/app.go` (`displayModelName`) and `src/zteplus/internal/server/server.go` (`firmware_baseline`) + `hwprofile_test.go`.
2. **Preserve all safety gates**: Never bypass backup-before-write (`ErrBackupRequired`), `byte_identical` round-trip verification, SSH-before-closing-Telnet, `/Plugin` or `/status ≥ 2.5 MiB` free floor, or stock `uu`/`wanchen` protection.
3. **Add synthetic offline unit tests**:
   - In `companion/core/ztecfg/` (and `workflow/` / `localui/` when sharing keys): test `ProfileByID`, `ProfileByBoardOrModel`, `AcceptsKey`, `FirmwareSupported`, `ResolveContainerProfile`, and `Encode → Decode → EnableLANTelnet` round-trip using a minimal synthetic XML snippet (never real router exports).
   - Extend `tools/test_zte_cfg.py` for every profile, and add offline tests for any `hwprofile` / `wifi` / `stocktune` edits.
4. **Update docs honestly**:
   - Add the model to `docs/COMPATIBILITY.md` and `docs/devices/<BOARD>.md` (mark as `🟡 待真机验收` until live closure is complete).

---

## Step 5: Run Offline CI Gate

Run every check matching modified areas before handing off for live testing:

```bash
(cd companion && test -z "$(gofmt -l .)" && go vet ./... && CGO_ENABLED=1 go test -race -count=1 ./...)
(cd src/zteplus && test -z "$(gofmt -l .)" && go vet ./... && CGO_ENABLED=1 go test -race -count=1 ./...)
REQUIRE_RPKG_INTEROP=1 python3 -m unittest discover -s tools -v
```

*(On macOS where `/var` symlinks to `/private/var`, prefix `companion` tests with `TMPDIR="$(python3 -c 'import os; print(os.path.realpath(os.environ.get("TMPDIR","/tmp")))')"` if `localui` path assertions fail.)*

---

## Step 6: Deliver Live Hardware Closure Checklist

AI cannot substitute for real-router verification. Hand the user the exact checklist from `docs/DEVICE-ADAPTATION.md` §4:
- **Tier 1**: Cold backup + `byte_identical` → enable temp Telnet → install persistent key SSH & close Telnet → **cold reboot router and verify SSH survives** → run factory stock restore at least once and confirm stock Web / Wi-Fi / WAN recover cleanly.
- **`ZTEPlus-Lite (Beta)` (`lite_beta`)**: Cold backup + `byte_identical` (confirm `/Plugin` install is blocked) → deploy static ARMv5/ARM64 Dropbear SSH & `/owdptsplugin/bin/owdpts` hook → install `zteplus-lite-arm5.xz` or `zteplus-lite-arm64.xz` (`/status ≥ 2.50 MiB` free) → verify DoT/DoH DNS, domain filtering, `/proc` traffic, `ZTEPLUS_PAUSED`, `:9099` panel, and **cold-reboot auto-start** → verify `ZTEPlus-Tool` plugin rescue SSH connectivity → run `standard` / `full` zero-residue restore.
- **Tier 2**: Install ZTEPlus → verify `:9099`, `/Plugin ≥ 2.5 MiB`, encrypted DNS & local domain filtering, stock Wi-Fi & FFE direct path → **cold reboot router and verify auto-start** → verify `ZTEPlus-Tool` plugin rescue SSH connectivity → *(optional)* `.rpkg` plugin smoke check & USB external storage check (if USB present) → run standard uninstall cleanly with no network drop.
- **Optional zero-flash-wear benchmark (`cmd/hwbench`)**: Run strictly in RAM (`/tmp` `tmpfs`, verifying `/Plugin` `df -Pk` shows `0 B` delta before and after, then remove `/tmp/hwbench`) and record sanitized throughput / thermal baselines in `docs/devices/<BOARD>.md`.
- **Optional official stock OTA re-verification**: Only after baseline closure is complete, keep persistent SSH intact (do not run `full` restore first), check for updates in the stock admin UI, and if upgraded, re-verify A/B slot persistence (`/Plugin`, SSH, `:9099`, upgrade locks) and `config.bin` round-trip compatibility, then update the verified firmware range in `docs/COMPATIBILITY.md`.
- Remind the user to complete the PR checklist in `.github/PULL_REQUEST_TEMPLATE.md` and re-verify privacy redaction before opening the PR.
