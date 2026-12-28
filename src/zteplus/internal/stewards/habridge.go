package stewards

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"
	"strings"

	"zteplus/internal/model"
)

// HASystemState is the read-only system health sensor payload for Home Assistant.
type HASystemState struct {
	CPUPercent     float64 `json:"cpu_percent"`
	MemTotalBytes  uint64  `json:"mem_total_bytes"`
	MemAvailBytes  uint64  `json:"mem_avail_bytes"`
	TempC          float64 `json:"temp_c,omitempty"`
	Conntrack      int     `json:"conntrack"`
	ConntrackMax   int     `json:"conntrack_max"`
	FFEFlows       int     `json:"ffe_flows"`
	PluginIssues   int     `json:"plugin_issues"`
	FlashFreeBytes int64   `json:"flash_free_bytes"`
}

// HAUSBState is the read-only USB storage status sensor payload for Home Assistant.
type HAUSBState struct {
	Present   bool  `json:"present"`
	Bound     bool  `json:"bound"`
	FreeBytes int64 `json:"free_bytes"`
}

// HAPCDNState is the read-only PCDN heuristic alert sensor payload for Home Assistant.
type HAPCDNState struct {
	Alert        bool     `json:"alert"`
	Ratio        float64  `json:"ratio"`
	SuspectCount int      `json:"suspect_count"`
	TopUploaders []string `json:"top_uploaders,omitempty"`
}

// HAState is the Home Assistant read model.
type HAState struct {
	Presence struct {
		Online bool     `json:"online"`
		MACs   []string `json:"macs"`
	} `json:"presence"`
	WAN       model.WANStatus     `json:"wan"`
	Mesh      *model.MeshTopology `json:"mesh,omitempty"`
	ProxyMode model.Mode          `json:"proxy_mode"`
	Adblock   model.AdblockStatus `json:"adblock"`
	Core      model.CoreStatus    `json:"core"`
	SafeMode  bool                `json:"safe_mode"`
	Devices   []model.Device      `json:"devices"`
	System    *HASystemState      `json:"system,omitempty"`
	USB       *HAUSBState         `json:"usb,omitempty"`
	PCDN      *HAPCDNState        `json:"pcdn,omitempty"`
	UpdatedAt string              `json:"updated_at"`
}

// HAAction is the Home Assistant action envelope.
type HAAction struct {
	Action  string `json:"action"`
	MAC     string `json:"mac,omitempty"`
	Mode    string `json:"mode,omitempty"`
	Minutes int    `json:"minutes,omitempty"`
}

// ValidHAAction checks the action name and required fields.
func ValidHAAction(a HAAction) error {
	switch a.Action {
	case "wol":
		if strings.TrimSpace(a.MAC) == "" {
			return errors.New("ha: wol requires mac")
		}
	case "proxy_mode":
		if strings.TrimSpace(a.Mode) != string(model.ModeBypass) {
			return errors.New("ha: built-in proxy mode is disabled in this build (only bypass/direct)")
		}
	case "adblock_pause", "adblock_resume", "adblock_toggle", "state":
		// no extra fields
	default:
		return errors.New("ha: unsupported action")
	}
	return nil
}

// HAActionHandler is the narrow application callback used by the HTTP layer.
type HAActionHandler func(ctx context.Context, a HAAction) error

// AuthorizeBearer performs a constant-time comparison against the HA token.
// An empty configured token never authorises.
func AuthorizeBearer(r *http.Request, token string) bool {
	if token == "" || r == nil {
		return false
	}
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, "Bearer ") {
		return false
	}
	got := strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
	return subtle.ConstantTimeCompare([]byte(got), []byte(token)) == 1
}
