package localui

import (
	"encoding/json"
	"net/http"
	"os/exec"
	"strings"
	"testing"

	"zteplus-companion/core/workflow"
)

func TestConnectAutoUnregisteredDoesNotFallbackToBE5100AndBlocksWrites(t *testing.T) {
	wd := t.TempDir()
	srv := newTestServer(t)
	srv.baseWorkDir = wd
	srv.enableProfileStore(t.TempDir())
	web := &sr7410ConnectFakeWeb{
		wantPassword: "test-pw",
		model:        "ZXHN E3630",
		firmware:     "V1.0.0.10B5.0000",
	}
	srv.deps = offlineDeps()
	srv.deps.NewWeb = func(workflow.Request) workflow.WebAPI { return web }

	headers := map[string]string{"X-ZTEPlus-Token": srv.token, "Content-Type": "application/json"}
	rec := do(t, srv.routes(), http.MethodPost, "/api/connect",
		strings.NewReader(`{"host":"192.168.5.1","profile_id":"auto","web_password":"test-pw","auto_backup":true}`),
		headers)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/connect = %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		OK      bool                   `json:"ok"`
		Data    workflow.InspectResult `json:"data"`
		Profile profileView            `json:"profile"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode connect response: %v", err)
	}
	if resp.Data.ProfileID != "" || resp.Data.SupportTier != "" || !resp.Data.Unregistered {
		t.Fatalf("connect data = (profile=%q tier=%q unregistered=%v), want empty profile + unregistered=true",
			resp.Data.ProfileID, resp.Data.SupportTier, resp.Data.Unregistered)
	}
	if resp.Profile.ActiveProfileID != "" || resp.Profile.ProfilePinned {
		t.Fatalf("connect profile = %+v, want empty active_profile_id and unpinned", resp.Profile)
	}
	if srv.config().ProfileID != "" {
		t.Fatalf("server config retained profile_id=%q, want empty", srv.config().ProfileID)
	}

	// Diagnostics should label the device as unregistered rather than BE5100.
	diagRec := do(t, srv.routes(), http.MethodGet, "/api/diagnostics", nil, headers)
	if diagRec.Code != http.StatusOK {
		t.Fatalf("GET /api/diagnostics = %d: %s", diagRec.Code, diagRec.Body.String())
	}
	if !strings.Contains(diagRec.Body.String(), "未登记机型") || strings.Contains(diagRec.Body.String(), "ZXSLC SR7100") {
		t.Fatalf("diagnostics mislabeled unregistered device: %s", diagRec.Body.String())
	}

	// Auto mode blocks backup & mutating actions on unregistered models.
	bkRec := do(t, srv.routes(), http.MethodPost, "/api/backup", strings.NewReader(`{}`), headers)
	if bkRec.Code != http.StatusBadRequest || !strings.Contains(bkRec.Body.String(), "暂未登记适配") {
		t.Fatalf("POST /api/backup = %d: %s, want 400 unregistered block", bkRec.Code, bkRec.Body.String())
	}
	telRec := do(t, srv.routes(), http.MethodPost, "/api/telnet", strings.NewReader(`{"enable":true}`), headers)
	if telRec.Code != http.StatusBadRequest || !strings.Contains(telRec.Body.String(), "暂未登记适配") {
		t.Fatalf("POST /api/telnet = %d: %s, want 400 unregistered block", telRec.Code, telRec.Body.String())
	}

	// Pinned force-try mode connects with Unregistered=true and profile_pinned=true.
	recPinned := do(t, srv.routes(), http.MethodPost, "/api/connect",
		strings.NewReader(`{"host":"192.168.5.1","profile_id":"be5100","web_password":"test-pw","auto_backup":false}`),
		headers)
	if recPinned.Code != http.StatusOK {
		t.Fatalf("POST /api/connect (pinned force-try) = %d: %s", recPinned.Code, recPinned.Body.String())
	}
	var pinnedResp struct {
		Data    workflow.InspectResult `json:"data"`
		Profile profileView            `json:"profile"`
	}
	if err := json.Unmarshal(recPinned.Body.Bytes(), &pinnedResp); err != nil {
		t.Fatal(err)
	}
	if pinnedResp.Data.ProfileID != "be5100" || !pinnedResp.Data.Unregistered || !pinnedResp.Profile.ProfilePinned {
		t.Fatalf("pinned force-try response = data(%q, unreg=%v) pinned=%v",
			pinnedResp.Data.ProfileID, pinnedResp.Data.Unregistered, pinnedResp.Profile.ProfilePinned)
	}
	diagPinned := do(t, srv.routes(), http.MethodGet, "/api/diagnostics", nil, headers)
	if diagPinned.Code != http.StatusOK || !strings.Contains(diagPinned.Body.String(), "未登记机型强行套用") {
		t.Fatalf("pinned force-try diagnostics missing notice: %s", diagPinned.Body.String())
	}
}

func TestUnregisteredAutoAndForceTryDisclaimerUI(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node unavailable")
	}
	script := `
const fs = require("node:fs");
const vm = require("node:vm");
const assert = require("node:assert/strict");

const js = fs.readFileSync("ui/app.js", "utf8");
const exposed = js.replace(
  /\n\}\)\(\);\s*$/,
  "\nwindow.__test = { state, renderStatus, runAction, confirmDialog, syncGateProfileHint };\n})();\n"
);

const elements = new Map();
function makeEl(id, tag = "div") {
  const listeners = new Map();
  const classes = new Set();
  const el = {
    id,
    tagName: tag.toUpperCase(),
    textContent: "",
    value: "",
    title: "",
    href: "",
    hidden: false,
    disabled: false,
    checked: false,
    open: false,
    returnValue: "cancel",
    children: [],
    style: {},
    dataset: {},
    className: "",
    classList: {
      add: (...cs) => cs.forEach((c) => classes.add(c)),
      remove: (...cs) => cs.forEach((c) => classes.delete(c)),
      contains: (c) => classes.has(c),
      toggle: (c, f) => { if (f === undefined) { classes.has(c) ? classes.delete(c) : classes.add(c); } else if (f) classes.add(c); else classes.delete(c); },
    },
    setAttribute: (k, v) => { el[k] = v; },
    removeAttribute: (k) => { delete el[k]; },
    appendChild: (c) => { el.children.push(c); return c; },
    closest: () => null,
    focus: () => {},
    addEventListener: (ev, fn) => {
      if (!listeners.has(ev)) listeners.set(ev, []);
      listeners.get(ev).push(fn);
    },
    removeEventListener: (ev, fn) => {
      if (!listeners.has(ev)) return;
      listeners.set(ev, listeners.get(ev).filter((f) => f !== fn));
    },
    dispatch: (ev) => {
      for (const fn of (listeners.get(ev) || []).slice()) fn({ target: el, preventDefault: () => {} });
    },
    showModal: () => { el.open = true; if (el._onShowModal) el._onShowModal(); },
    close: (rv) => { if (rv !== undefined) el.returnValue = rv; el.open = false; el.dispatch("close"); },
  };
  return el;
}

function getEl(id) {
  if (!elements.has(id)) elements.set(id, makeEl(id));
  return elements.get(id);
}

const bySelector = {
  "#btn-quick-full": [getEl("btn-quick-full")],
  "#btn-install": [getEl("btn-install")],
  "#btn-quick-ssh": [getEl("btn-quick-ssh")],
  "#btn-ssh": [getEl("btn-ssh")],
  'button[data-action="restore-standard"]': [getEl("btn-restore-standard")],
  'button[data-action="restore-full"]': [getEl("btn-restore-full")],
};

const postCalls = [];
const sandbox = {
  console,
  setTimeout: (fn) => { fn(); return 1; },
  clearTimeout: () => {},
  URL,
  URLSearchParams,
  EventSource: function () { this.close = () => {}; },
  fetch: (url, opts) => {
    postCalls.push({ url, method: (opts && opts.method) || "GET", body: opts && opts.body });
    const respBody = url === "/api/config" ? { ok: true }
      : url === "/api/telnet" ? { ok: true, data: { enabled: true } }
      : { ok: true, data: {} };
    return Promise.resolve({
      ok: true,
      status: 200,
      headers: { get: () => "application/json" },
      text: () => Promise.resolve(JSON.stringify(respBody)),
      json: () => Promise.resolve(respBody),
    });
  },
  document: {
    getElementById: getEl,
    querySelectorAll: (sel) => bySelector[sel] || [],
    querySelector: (sel) => (bySelector[sel] || [])[0] || null,
    createElement: (tag) => makeEl("", tag),
    addEventListener: () => {},
    body: makeEl("body", "body"),
  },
  window: {
    location: { search: "", origin: "http://127.0.0.1:18080", hostname: "127.0.0.1", protocol: "http:" },
    matchMedia: () => ({ matches: false }),
    addEventListener: () => {},
  },
};
sandbox.window.document = sandbox.document;
vm.runInNewContext(exposed, sandbox);

const api = sandbox.window.__test;
api.state.profiles = [{ id: "be5100", display_name: "中兴巡天 BE5100（ZXSLC SR7100）", support_tier: "full", capabilities: { tier: "full", can_ssh: true, can_install: true, can_lock_upgrade: true, can_restore_standard: true, can_manage_ssh_keys: true, can_reset_panel_password: true, can_stock_tuning: true } }];
getEl("gateHost").value = "192.168.5.1";
getEl("gateProfile").value = "auto";

(async () => {
  // 1) Auto mode unregistered device: warns clearly and blocks actions.
  api.state.profile = { profile_id: "auto", active_profile_id: "", profile_pinned: false };
  const unregAuto = { host: "192.168.5.1", profile_id: "", support_tier: "", unregistered: true, model: "ZXSLC SR1000", firmware: "V1.0.0.6B6.8000", web_ok: true, telnet: { enabled: false }, ssh: { open: false, authenticated: false }, zteplus: {} };
  api.state.lastInspect = unregAuto;
  api.renderStatus(unregAuto);
  assert.equal(getEl("profile-pill").hidden, false);
  assert.equal(getEl("profile-pill").className, "tag warn");
  assert.match(getEl("profile-pill").textContent, /未登记机型.*ZXSLC SR1000/);
  assert.equal(getEl("btn-quick-full").disabled, true);
  assert.equal(getEl("btn-backup").disabled, true);
  assert.equal(getEl("btn-telnet-on").disabled, true);
  assert.equal(getEl("btn-restore-full").disabled, true);
  await api.runAction("telnet-on");
  assert.equal(postCalls.length, 0, "auto unregistered mode must not POST write action");

  // 2) Pinned force-try mode: requires explicit disclaimer checkbox before write.
  api.state.profile = { profile_id: "be5100", active_profile_id: "be5100", profile_pinned: true };
  getEl("gateProfile").value = "be5100";
  api.syncGateProfileHint();
  assert.equal(getEl("gateProfileHint").hidden, false);
  const unregPinned = { host: "192.168.5.1", profile_id: "be5100", support_tier: "full", unregistered: true, model: "ZXSLC SR1000", firmware: "V1.0.0.6B6.8000", web_ok: true, telnet: { enabled: true }, ssh: { open: false, authenticated: false }, zteplus: {} };
  api.state.lastInspect = unregPinned;
  api.renderStatus(unregPinned);
  assert.match(getEl("profile-pill").textContent, /强行套用/);
  assert.equal(getEl("btn-telnet-on").disabled, true);
  assert.equal(getEl("btn-telnet-off").disabled, false);

  const dlg = getEl("confirm-dialog");
  let sawDisabledUntilAck = false;
  dlg._onShowModal = () => {
    assert.equal(getEl("dialog-ack-wrap").hidden, false, "disclaimer checkbox must be shown");
    assert.equal(getEl("dialog-ok").disabled, true, "confirm button must start disabled until ack is checked");
    sawDisabledUntilAck = true;
    dlg.close("cancel");
  };
  await api.runAction("telnet-off");
  assert.equal(sawDisabledUntilAck, true);
  assert.equal(postCalls.filter((c) => c.url === "/api/telnet").length, 0, "canceling disclaimer must abort write");

  // Now check the disclaimer box and confirm: dialog-ok unlocks and write proceeds.
  let unlockedAfterCheck = false;
  dlg._onShowModal = () => {
    assert.equal(getEl("dialog-ok").disabled, true);
    getEl("dialog-ack").checked = true;
    getEl("dialog-ack").dispatch("change");
    assert.equal(getEl("dialog-ok").disabled, false, "checking disclaimer must enable confirm");
    unlockedAfterCheck = true;
    dlg.close("ok");
  };
  await api.runAction("telnet-off");
  assert.equal(unlockedAfterCheck, true);
  assert.equal(postCalls.filter((c) => c.url === "/api/telnet").length, 1, "accepted disclaimer must allow write");
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
`
	cmd := exec.Command(node, "-e", script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node unregistered UI test failed: %v\n%s", err, string(out))
	}
}
