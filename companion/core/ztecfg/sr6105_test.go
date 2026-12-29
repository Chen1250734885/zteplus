package ztecfg

import (
	"bytes"
	"testing"
)

func TestSR6105ProfileMetadataAndIsolation(t *testing.T) {
	p, ok := ProfileByID("sr6105")
	if !ok {
		t.Fatal("sr6105 profile not registered")
	}
	if p.BoardType != "SR6105" || p.FirmwareMin != "V1.0.0.6B5.8000" {
		t.Fatalf("unexpected sr6105 identity: %+v", p)
	}
	if !p.NoPluginPlatform || !p.LitePlatform || p.StaticDropbearARM64 || p.SupportTier() != "lite_beta" || p.EffectiveAutostartMode() != "owdpts" {
		t.Fatalf("sr6105 must be ARMv5 lite_beta + owdpts: %+v", p)
	}
	if p.LiteArtifactName() != "zteplus-lite-arm5.xz" {
		t.Fatalf("LiteArtifactName() = %q, want zteplus-lite-arm5.xz", p.LiteArtifactName())
	}
	caps := p.Capabilities()
	if caps.Tier != "lite_beta" || !caps.CanSSH || !caps.CanInstall || caps.InstallProduct != "zteplus-lite" || caps.CanStockTuning || caps.CanResetPanelPassword {
		t.Fatalf("unexpected sr6105 capabilities: %+v", caps)
	}
	if !p.DeclaredKeysOnly || len(p.Keys) != 1 || p.Keys[0].Key != "E2631Key13515211" || p.Keys[0].IV != "E2631Iv13515211" {
		t.Fatalf("unexpected sr6105 keys: %+v", p.Keys)
	}

	// Board/model matching: SR6105 resolves to sr6105 even when paired with
	// shared baseboard E1630, while board-only E1630 stays owned by e2631.
	for _, tc := range []struct {
		model, board, want string
	}{
		{"ZXSLC SR6105", "", "sr6105"},
		{"晴天 AX3000 / ZXSLC SR6105", "", "sr6105"},
		{"晴天墙面路由", "", "sr6105"},
		{"晴天AX3000", "", "sr6105"},
		{"ZXSLC SR6105", "type       : E1630\nflag       : 1\ncpuname    : ZX279128R\n", "sr6105"},
		{"", "SR6105", "sr6105"},
		{"", "type       : E1630\nflag       : 1\n", "e2631"},
		{"ZXHN E2631", "type       : E1630\n", "e2631"},
		{"AX3000", "", "e2631"},
		{"晴天AX3000 / ZXHN E2631", "", "e2631"},
		{"ZXSLC SR7410", "type       : E1630\n", "e2631"},
	} {
		got, found := ProfileByBoardOrModel(tc.model, tc.board)
		if !found || got.ID != tc.want {
			t.Errorf("ProfileByBoardOrModel(%q, %q) = (%q, %v), want (%q, true)", tc.model, tc.board, got.ID, found, tc.want)
		}
	}

	// Shared baseboard acceptance vs strict rejection of unrelated/compound boards.
	if !p.AcceptsBoardType("SR6105") || !p.AcceptsBoardType("type       : E1630\nflag       : 1\ncpuname    : ZX279128R\n") {
		t.Fatal("sr6105 must accept SR6105 and shared E1630 boardtype")
	}
	for _, bad := range []string{"", "SR7100", "SR7410", "E1630A", "E1630 / SR7410", "E3630V10a"} {
		if p.AcceptsBoardType(bad) {
			t.Errorf("sr6105 must reject boardtype %q", bad)
		}
	}
	if be, _ := ProfileByID("be5100"); be.AcceptsBoardType("type : E1630\n") {
		t.Fatal("be5100 must not accept E1630")
	}

	// Key ownership: e2631 remains primary owner for key-only lookup while
	// sr6105 accepts only its declared shared E2631Key13515211 key.
	if owner, ok := ProfileByKey("E2631Key13515211"); !ok || owner.ID != "e2631" {
		t.Fatalf("ProfileByKey(E2631Key13515211) = (%q, %v), want (e2631, true)", owner.ID, ok)
	}
	if !p.AcceptsKey("E2631Key13515211") {
		t.Fatal("sr6105 must accept E2631Key13515211")
	}
	for _, rejected := range []string{"SR6105Key13515211", "E2631Key80268031", "SR7110Key80718010"} {
		if p.AcceptsKey(rejected) {
			t.Errorf("sr6105 must reject key %q", rejected)
		}
	}

	if !FirmwareSupported("V1.0.0.6B5.8000", p.FirmwareMin) {
		t.Fatal("V1.0.0.6B5.8000 must satisfy sr6105 FirmwareMin")
	}
	if FirmwareSupported("V1.0.0.6B4.8000", p.FirmwareMin) {
		t.Fatal("V1.0.0.6B4.8000 must be below sr6105 FirmwareMin")
	}
}

func TestSR6105SyntheticContainerRoundTripAndTelnetPatch(t *testing.T) {
	p, ok := ProfileByID("sr6105")
	if !ok {
		t.Fatal("missing sr6105 profile")
	}
	xmlDoc := []byte(`<DB>` +
		`<Tbl name="DevInfo" RowCount="1"><Row No="0"><DM name="ModelName" val="ZXSLC SR6105"/><DM name="Description" val="ZTE E2631"/><DM name="ProductClass" val="ZXSLC SR6105"/></Row></Tbl>` +
		`<Tbl name="TelnetCfg" RowCount="1"><Row No="0"><DM name="TS_Enable" val="0"/><DM name="Wan_Enable" val="0"/><DM name="Lan_Enable" val="0"/><DM name="TS_Port" val="23"/><DM name="TS_UName" val="root"/><DM name="TS_UPwd" val="orig"/></Row></Tbl>` +
		`<Tbl name="PortControl" RowCount="1"><Row No="0"><DM name="ServName" val="TELNET"/><DM name="ServIPMode" val="0"/></Row></Tbl>` +
		`</DB>`)

	blob, err := Encode(xmlDoc, p.Keys[0], p.ChunkSize)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	c, err := Decode(blob, p.Keys[0])
	if err != nil {
		t.Fatalf("Decode(sr6105): %v", err)
	}
	if _, err := DecodeAuto(blob); err != nil {
		t.Fatalf("DecodeAuto(sr6105): %v", err)
	}
	if !bytes.Equal(c.XML, xmlDoc) || c.Key != "E2631Key13515211" || c.IV != "E2631Iv13515211" {
		t.Fatalf("decoded container mismatch: key=%q iv=%q", c.Key, c.IV)
	}
	re, err := Encode(c.XML, KeyPair{Key: c.Key, IV: c.IV}, c.ChunkSize)
	if err != nil {
		t.Fatalf("re-Encode: %v", err)
	}
	if !bytes.Equal(re, blob) {
		t.Fatal("byte_identical round-trip failed for sr6105")
	}
	patched, changes, err := EnableLANTelnetProfile(c.XML, "TempTelnet!1", p)
	if err != nil {
		t.Fatalf("EnableLANTelnetProfile: %v", err)
	}
	if len(changes) == 0 || !bytes.Contains(patched, []byte(`name="Lan_Enable" val="1"`)) || !bytes.Contains(patched, []byte(`name="Wan_Enable" val="0"`)) {
		t.Fatalf("unexpected telnet patch changes=%+v", changes)
	}
}
