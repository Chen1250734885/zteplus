package localui

import (
	"os/exec"
	"strings"
	"testing"
)

func TestPasswordGuidanceMarkupAndCopyContracts(t *testing.T) {
	htmlBytes, err := uiFiles.ReadFile("ui/index.html")
	if err != nil {
		t.Fatal(err)
	}
	jsBytes, err := uiFiles.ReadFile("ui/app.js")
	if err != nil {
		t.Fatal(err)
	}
	cssBytes, err := uiFiles.ReadFile("ui/app.css")
	if err != nil {
		t.Fatal(err)
	}
	html, js, css := string(htmlBytes), string(jsBytes), string(cssBytes)

	// 1) Unified naming for forgetting saved stock router password (no ambiguous "清除已存密码").
	for _, src := range []struct {
		name string
		body string
	}{
		{"ui/index.html", html},
		{"ui/app.js", js},
		{"ui/app.css", css},
	} {
		if strings.Contains(src.body, "清除已存密码") {
			t.Errorf("%s still contains ambiguous wording 清除已存密码", src.name)
		}
	}

	for _, want := range []string{
		`<button id="btn-forget-saved" type="button" class="ghost small" hidden>清除已存原厂密码</button>`,
		`<button id="btn-forget-top" type="button" class="ghost small" hidden>清除已存原厂密码</button>`,
		`可点「清除已存原厂密码」`,
		`id="btn-quick-panel-pw" type="button" class="ghost small" title="通过 SSH 重设或清空 :9099 ZTEPlus 面板密码，不影响路由器原厂密码" hidden>重置面板密码</button>`,
		`id="gate-pw-label" class="req-label">原厂管理员密码</span>`,
		`id="gate-pw-saved-pill" class="tag ok" hidden>本机已加密保存</span>`,
		`<p class="muted field-hint">原厂后台（:80）密码，与 ZTEPlus 面板密码（:9099）相互独立。</p>`,
		`id="telnet-pw-card"`,
		`id="telnet-pw-user"`,
		`id="telnet-pw-value"`,
		`id="btn-telnet-pw-toggle"`,
		`id="btn-telnet-pw-copy"`,
		`id="btn-telnet-pw-close"`,
		`仅本次显示，切勿截图或分享；调试结束后请及时关闭 Telnet`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("ui/index.html missing %q", want)
		}
	}

	for _, want := range []string{
		`var LITE_BETA_BLOCKED_REASON = "轻量版暂不支持工具箱免配置重置面板密码；已知密码请在 :9099 内修改，忘记密码可在工具箱勾选「重置为默认配置」修复重装";`,
		`需要重置 ZTEPlus 面板密码、备份或恢复原厂时可随时操作`,
		`首次打开 :9099 时，请新建一个 ZTEPlus 面板密码（独立于路由器原厂密码，不会修改原厂后台与 Wi-Fi 密码）。`,
		`现在可以打开控制台，继续使用原有 ZTEPlus 面板密码登录。`,
		`请确认输入的是路由器原厂后台密码（不是 Wi-Fi 密码，也不是 ZTEPlus 面板密码）。`,
		`Telnet 已通过 SSH 即时开启（沿用路由器原有 Telnet 密码，未生成新密码）。`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("ui/app.js missing %q", want)
		}
	}
}

func TestPasswordGuidanceAndOneTimeTelnetCardUI(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node unavailable")
	}
	script := `
const fs = require("node:fs");
const vm = require("node:vm");
const assert = require("node:assert/strict");
const js = fs.readFileSync("ui/app.js", "utf8");

function makeEl(id, tag = "div") {
  const attrs = {};
  const handlers = {};
  const classes = new Set();
  if (id === "gate-pw-label") classes.add("req-label");
  return {
    id,
    tag,
    tagName: tag.toUpperCase(),
    hidden: id === "gate-pw-saved-pill" || id === "telnet-pw-card" || id === "install-success-card",
    disabled: false,
    checked: false,
    required: false,
    open: false,
    value: "",
    placeholder: "",
    textContent: "",
    href: "",
    title: "",
    className: "",
    style: {},
    dataset: {},
    children: [],
    classList: {
      add(c) { classes.add(c); },
      remove(c) { classes.delete(c); },
      toggle(c, force) {
        const next = force === undefined ? !classes.has(c) : !!force;
        if (next) classes.add(c); else classes.delete(c);
      },
      _has(c) { return classes.has(c); },
    },
    setAttribute(k, v) { attrs[k] = String(v); },
    getAttribute(k) { return attrs[k]; },
    removeAttribute(k) { delete attrs[k]; },
    appendChild(child) { this.children.push(child); return child; },
    removeChild(child) { this.children = this.children.filter(c => c !== child); },
    addEventListener(type, fn) { (handlers[type] ||= []).push(fn); },
    removeEventListener(type, fn) { handlers[type] = (handlers[type] || []).filter(f => f !== fn); },
    closest() { return null; },
    focus() {},
    select() {},
    scrollIntoView() {},
    showModal() { this.open = true; },
    close(v) { this.open = false; if (v !== undefined) this.returnValue = v; this.fire("close"); },
    fire(type, extra = {}) {
      const ev = { target: this, preventDefault() {}, stopPropagation() {}, ...extra };
      for (const fn of handlers[type] || []) fn(ev);
    },
  };
}

function collectText(node) {
  if (!node) return "";
  return (node.textContent || "") + (node.children || []).map(collectText).join("\n");
}

const byId = new Map();
function el(id, tag) {
  if (!byId.has(id)) byId.set(id, makeEl(id, tag));
  return byId.get(id);
}

for (const [id, tag] of [
  ["workbench", "div"], ["connect-gate", "main"], ["conn-pill", "span"], ["conn-host", "span"],
  ["btn-switch-conn", "button"], ["gate-auto", "div"], ["connect-form", "form"],
  ["gateHost", "input"], ["gatePassword", "input"], ["gate-pw-label", "span"], ["gate-pw-saved-pill", "span"],
  ["gateWorkDir", "input"], ["gateProfile", "select"], ["gateSshKey", "input"], ["sshKey", "input"],
  ["rememberPassword", "input"], ["autoBackup", "input"], ["btn-forget-saved", "button"], ["btn-forget-top", "button"],
  ["gate-error", "div"], ["gate-error-actions", "div"], ["gate-hints", "div"],
  ["rescue-gate", "div"], ["rescue-workbench", "div"], ["rescue-items", "div"], ["plugin-rescue-result", "p"], ["card-plugin-rescue", "details"],
  ["status", "div"], ["guide", "section"], ["guide-pill", "span"], ["guide-title", "strong"], ["guide-text", "p"],
  ["preset-full", "article"], ["preset-ssh", "article"], ["btn-quick-full", "button"], ["btn-quick-ssh", "button"],
  ["quickResetConfig", "input"], ["resetConfig", "input"], ["autoSsh", "input"], ["lockUpgrade", "input"], ["keepTelnet", "input"], ["forceKey", "input"],
  ["btn-install", "button"], ["btn-ssh", "button"], ["zteplusXz", "input"],
  ["install-success-card", "div"], ["install-success-title", "strong"], ["install-success-text", "p"],
  ["btn-install-success-console", "a"], ["btn-install-success-star", "a"], ["btn-install-success-close", "button"],
  ["telnet-pw-card", "div"], ["telnet-pw-user", "code"], ["telnet-pw-value", "code"],
  ["btn-telnet-pw-toggle", "button"], ["btn-telnet-pw-copy", "button"], ["btn-telnet-pw-close", "button"],
  ["diag-dialog", "dialog"], ["diag-preview", "pre"],
  ["panel-pw-dialog", "dialog"], ["panelNewPw", "input"], ["panelConfirmPw", "input"], ["panel-pw-error", "div"], ["panel-pw-fields", "div"],
  ["confirm-dialog", "dialog"], ["dialog-title", "h2"], ["dialog-text", "p"], ["dialog-plan", "div"], ["dialog-cancel", "button"], ["dialog-ok", "button"],
  ["run-badge", "span"], ["bar", "div"], ["percent", "span"], ["timeline", "ol"], ["stage-caption", "div"], ["log", "pre"], ["toast-bar", "div"],
  ["reconnect", "section"], ["network-change", "div"],
]) el(id, tag);

el("gateHost").value = "192.168.5.1";
el("autoSsh").checked = true;
el("lockUpgrade").checked = true;
el("confirm-dialog").showModal = function () { this.open = true; this.close("ok"); };

let copiedText = "";
let clipboardShouldFail = false;
const navigator = {
  clipboard: {
    writeText(text) {
      if (clipboardShouldFail) return Promise.reject(new Error("denied"));
      copiedText = text;
      return Promise.resolve();
    },
  },
};

let execCommandThrows = false;
const document = {
  hidden: false,
  body: makeEl("body", "body"),
  getElementById: id => byId.get(id) || null,
  createElement: tag => makeEl("", tag),
  execCommand() {
    if (execCommandThrows) throw new Error("execCommand failed");
    return false;
  },
  querySelectorAll(sel) {
    if (sel === "button") return [
      el("btn-quick-full"), el("btn-telnet-pw-toggle"), el("btn-telnet-pw-copy"), el("btn-telnet-pw-close"),
    ];
    if (sel.startsWith("#") && byId.has(sel.slice(1))) return [byId.get(sel.slice(1))];
    return [];
  },
  addEventListener() {},
};
let mobileViewport = false;
const window = {
  location: { search: "", protocol: "http:", pathname: "/" },
  history: { replaceState() {} },
  matchMedia: () => ({ matches: mobileViewport }),
  scrollTo() {},
  addEventListener() {},
};

let installResponder = async () => ({ ok: true, json: async () => ({ ok: true, data: { console_url: "http://192.168.5.1:9099/" } }) });
let telnetResponder = async () => ({ ok: true, json: async () => ({ ok: true, data: { enabled: true, path: "config.bin", telnet_password: "OneTime24CharSecretValue" } }) });
async function fetch(path, opts) {
  if (path === "/api/config") return { ok: true, json: async () => ({ ok: true }) };
  if (path === "/api/install") return installResponder(opts);
  if (path === "/api/telnet") return telnetResponder(opts);
  if (path === "/api/inspect") return { ok: true, json: async () => ({ ok: true, data: { web_ok: true, host: "192.168.5.1", ssh: { open: true, authenticated: true } } }) };
  return { ok: true, json: async () => ({ ok: true, data: [] }) };
}

const instrumented = js.replace(
  '  document.addEventListener("DOMContentLoaded", init);',
  '  globalThis.__ui = { state, syncGatePasswordPlaceholder, showGate, showGateError, renderStatus, runAction, resetRun, toggleTempTelnetPassword, copyTempTelnetPassword, clearTempTelnetPassword, openPanelPasswordDialog, setBusy };\n  document.addEventListener("DOMContentLoaded", init);'
);

const pendingTimers = new Set();
const ctx = {
  document, window, navigator, location: window.location, EventSource: class { close() {} }, fetch,
  setTimeout(fn) {
    const h = setImmediate(() => { pendingTimers.delete(h); fn(); });
    pendingTimers.add(h);
    return h;
  },
  clearTimeout(h) {
    if (h) { clearImmediate(h); pendingTimers.delete(h); }
  },
};
ctx.globalThis = ctx;
vm.runInNewContext(instrumented, ctx, { timeout: 1000 });
const ui = ctx.__ui;

let finished = false;
process.on("beforeExit", () => {
  if (!finished) {
    console.error("async test body did not finish before process exit");
    process.exit(1);
  }
});

(async () => {
  // 1) Connect gate saved-password pill and required star toggle.
  ui.state.profile = { host: "192.168.5.1", has_saved_password: true };
  el("gateHost").value = "192.168.5.1";
  ui.syncGatePasswordPlaceholder();
  assert.equal(el("gatePassword").required, false);
  assert.equal(el("gate-pw-label").classList._has("req-label"), false);
  assert.equal(el("gate-pw-saved-pill").hidden, false);

  // Switching to a different host restores required star and hides saved pill.
  el("gateHost").value = "192.168.8.1";
  ui.syncGatePasswordPlaceholder();
  assert.equal(el("gatePassword").required, true);
  assert.equal(el("gate-pw-label").classList._has("req-label"), true);
  assert.equal(el("gate-pw-saved-pill").hidden, true);

  // No saved password keeps required star and hides saved pill.
  ui.state.profile = { host: "192.168.5.1", has_saved_password: false };
  el("gateHost").value = "192.168.5.1";
  ui.syncGatePasswordPlaceholder();
  assert.equal(el("gatePassword").required, true);
  assert.equal(el("gate-pw-label").classList._has("req-label"), true);
  assert.equal(el("gate-pw-saved-pill").hidden, true);

  // 2) Gate error password confusion hint for 密码错误 / 密码验证失败 only.
  const wantPwHint = "请确认输入的是路由器原厂后台密码（不是 Wi-Fi 密码，也不是 ZTEPlus 面板密码）。";
  ui.showGateError("原厂管理员密码错误或无法连接路由器原厂后台");
  assert.equal(el("gate-hints").hidden, false);
  assert.match(collectText(el("gate-hints")), new RegExp(wantPwHint.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));

  ui.showGateError("已保存的原厂密码验证失败或路由器暂不可达，请重新输入原厂管理员密码");
  assert.equal(el("gate-hints").hidden, false);
  assert.match(collectText(el("gate-hints")), new RegExp(wantPwHint.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));

  ui.showGateError("设备暂未连通。请检查原路由器的 Wi-Fi 和管理地址，等待设备上线后再连接。");
  assert.equal(el("gate-hints").hidden, true);

  // 3) Guide text explicitly names ZTEPlus 面板密码.
  ui.renderStatus({
    web_ok: true, host: "192.168.5.1", profile_id: "be5100", support_tier: "full",
    ssh: { open: true, authenticated: true }, zteplus: { installed: true, console_open: true },
  });
  assert.match(el("guide-text").textContent, /ZTEPlus 面板密码/);

  // 4) Install success card copy for first install, preserve repair, reset reinstall, and router upgrade.
  const firstInstallMsg = "首次打开 :9099 时，请新建一个 ZTEPlus 面板密码（独立于路由器原厂密码，不会修改原厂后台与 Wi-Fi 密码）。项目完全开源免费，用得顺手欢迎给仓库点个 Star。";
  const keepPwMsg = "现在可以打开控制台，继续使用原有 ZTEPlus 面板密码登录。项目完全开源免费，用得顺手欢迎给仓库点个 Star。";

  // 4a) First install (zteplus not installed yet) -> new panel password message.
  ui.renderStatus({
    web_ok: true, host: "192.168.5.1", profile_id: "be5100", support_tier: "full",
    ssh: { open: true, authenticated: true }, zteplus: { installed: false, console_open: false },
  });
  await ui.runAction("quick-full");
  assert.equal(el("install-success-card").hidden, false);
  assert.equal(el("install-success-text").textContent, firstInstallMsg);

  // 4a2) Pre-inspect missed existing install, but backend auto-preserved config -> keep existing panel password message.
  installResponder = async () => ({ ok: true, json: async () => ({ ok: true, data: { console_url: "http://192.168.5.1:9099/", config_preserved: true } }) });
  await ui.runAction("quick-full");
  assert.equal(el("install-success-text").textContent, keepPwMsg);
  installResponder = async () => ({ ok: true, json: async () => ({ ok: true, data: { console_url: "http://192.168.5.1:9099/" } }) });

  // 4b) Preserve-config repair -> keep existing panel password message.
  ui.renderStatus({
    web_ok: true, host: "192.168.5.1", profile_id: "be5100", support_tier: "full",
    ssh: { open: true, authenticated: true }, zteplus: { installed: true, console_open: true },
  });
  el("quickResetConfig").checked = false;
  await ui.runAction("quick-full");
  assert.equal(el("install-success-text").textContent, keepPwMsg);

  // 4c) Reset-config reinstall (quickResetConfig checked) -> new panel password message.
  el("quickResetConfig").checked = true;
  await ui.runAction("quick-full");
  assert.equal(el("install-success-text").textContent, firstInstallMsg);

  // 4d) Advanced install with resetConfig checked -> new panel password message.
  el("resetConfig").checked = true;
  await ui.runAction("install");
  assert.equal(el("install-success-text").textContent, firstInstallMsg);

  // 4e) Router upgrade -> keep existing panel password message.
  await ui.runAction("upgrade-router");
  assert.equal(el("install-success-text").textContent, keepPwMsg);

  // 5) One-time Telnet password card (config.bin path): masked by default, never logged, toggle/copy/clear works,
  //    and on mobile viewport switches straight to progress tab while keeping dock active.
  el("log").textContent = "";
  el("diag-preview").textContent = "";
  mobileViewport = true;
  ui.state.mobTab = "home";
  await ui.runAction("telnet-on");
  assert.equal(el("telnet-pw-card").hidden, false);
  assert.equal(ui.state.mobTab, "progress", "mobile viewport must jump to progress tab so user sees one-time telnet password");
  assert.equal(ui.state.dockDismissed, false);
  mobileViewport = false;
  assert.equal(el("telnet-pw-user").textContent, "root");
  assert.equal(el("telnet-pw-value").textContent, "•".repeat(24));
  assert.equal(el("btn-telnet-pw-toggle").textContent, "显示明文");
  assert.ok(!el("log").textContent.includes("OneTime24CharSecretValue"), "telnet password MUST NEVER be written to log");

  // Busy state keeps toggle/copy/close enabled.
  ui.setBusy(true);
  assert.equal(el("btn-telnet-pw-toggle").disabled, false);
  assert.equal(el("btn-telnet-pw-copy").disabled, false);
  assert.equal(el("btn-telnet-pw-close").disabled, false);
  ui.setBusy(false);

  // Toggle reveals & hides plaintext.
  ui.toggleTempTelnetPassword();
  assert.equal(el("telnet-pw-value").textContent, "OneTime24CharSecretValue");
  assert.equal(el("btn-telnet-pw-toggle").textContent, "隐藏明文");
  ui.toggleTempTelnetPassword();
  assert.equal(el("telnet-pw-value").textContent, "•".repeat(24));
  assert.equal(el("btn-telnet-pw-toggle").textContent, "显示明文");

  // Copy copies plaintext without logging it or putting it in diag-preview.
  copiedText = "";
  ui.copyTempTelnetPassword();
  await new Promise(r => setImmediate(r));
  assert.equal(copiedText, "OneTime24CharSecretValue");
  assert.ok(!el("log").textContent.includes("OneTime24CharSecretValue"));
  assert.equal(el("diag-preview").textContent, "");

  // Clipboard failure (including throwing execCommand) reveals plaintext locally and cleans up temporary textarea.
  clipboardShouldFail = true;
  execCommandThrows = true;
  document.body.children.length = 0;
  ui.copyTempTelnetPassword();
  await new Promise(r => setImmediate(r));
  clipboardShouldFail = false;
  execCommandThrows = false;
  assert.equal(el("telnet-pw-value").textContent, "OneTime24CharSecretValue");
  assert.equal(el("diag-preview").textContent, "");
  assert.equal(document.body.children.length, 0, "temporary textarea must be cleared and removed in finally");

  // Close clears DOM & memory.
  ui.clearTempTelnetPassword();
  assert.equal(el("telnet-pw-card").hidden, true);
  assert.equal(el("telnet-pw-value").textContent, "");
  copiedText = "";
  ui.copyTempTelnetPassword();
  assert.equal(copiedText, "", "cleared password must not remain in memory");

  // resetRun() and telnet-off both clear the temporary password card.
  await ui.runAction("telnet-on");
  assert.equal(el("telnet-pw-card").hidden, false);
  ui.resetRun();
  assert.equal(el("telnet-pw-card").hidden, true);
  assert.equal(el("telnet-pw-value").textContent, "");

  await ui.runAction("telnet-on");
  assert.equal(el("telnet-pw-card").hidden, false);
  telnetResponder = async () => ({ ok: true, json: async () => ({ ok: true, data: { enabled: false, path: "sendcmd" } }) });
  await ui.runAction("telnet-off");
  assert.equal(el("telnet-pw-card").hidden, true);
  assert.equal(el("telnet-pw-value").textContent, "");

  // SSH instant telnet-on (no telnet_password) keeps card hidden and logs clear notice.
  el("log").textContent = "";
  telnetResponder = async () => ({ ok: true, json: async () => ({ ok: true, data: { enabled: true, path: "sendcmd" } }) });
  await ui.runAction("telnet-on");
  assert.equal(el("telnet-pw-card").hidden, true);
  assert.match(el("log").textContent, /Telnet 已通过 SSH 即时开启（沿用路由器原有 Telnet 密码，未生成新密码）。/);

  // 6) Lite beta password reset hint mentions 重置为默认配置.
  el("log").textContent = "";
  ui.renderStatus({
    web_ok: true, host: "192.168.5.1", profile_id: "e2631", support_tier: "lite_beta",
    ssh: { open: true, authenticated: true }, zteplus: { installed: true, console_open: true },
  });
  ui.openPanelPasswordDialog();
  assert.match(el("log").textContent, /轻量版暂不支持工具箱免配置重置面板密码；已知密码请在 :9099 内修改，忘记密码可在工具箱勾选「重置为默认配置」修复重装/);
  finished = true;
})().catch(err => { console.error(err); process.exitCode = 1; });
`
	if out, err := exec.Command(node, "-e", script).CombinedOutput(); err != nil {
		t.Fatalf("password guidance / one-time telnet card UI check failed: %v\n%s", err, out)
	}
}
