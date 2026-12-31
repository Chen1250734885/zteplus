package stewards

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"zteplus/internal/util"
)

const (
	wanDailySnapshotVersion  = 1
	wanDailySnapshotMaxBytes = 512
)

// WANDailySnapshot is the persisted checkpoint of the current local day's WAN
// byte counters. Monitor clears the in-memory counters at local midnight; the
// checkpoint lets the dashboard's "今日" values survive a plugin hot update or
// service restart on the same day instead of starting again from zero.
type WANDailySnapshot struct {
	Version int    `json:"version"`
	Date    string `json:"date"` // local calendar day, "2006-01-02"
	RxBytes uint64 `json:"rx_bytes"`
	TxBytes uint64 `json:"tx_bytes"`
	SavedAt string `json:"saved_at,omitempty"`
	// WAN interface cumulative counters at save time. On restore, the delta
	// between these and the live counters reconstructs everything the day
	// accumulated after the snapshot was written (e.g. while a build without
	// persistence was running, or after an ungraceful exit).
	WanRxAtSave uint64 `json:"wan_rx_at_save,omitempty"`
	WanTxAtSave uint64 `json:"wan_tx_at_save,omitempty"`
}

// DailyWAN returns the local calendar day key ("2006-01-02") and the day's WAN
// byte totals, including the pending sub-sample estimate reported by WAN().
func (m *Monitor) DailyWAN() (date string, rx, tx uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.day.Format("2006-01-02"), m.dailyRx + m.cache.pending.Rx, m.dailyTx + m.cache.pending.Tx
}

// RestoreDailyWAN adds a persisted same-day checkpoint into the in-memory
// daily counters. It is additive and must be called at most once per process:
// before the first Tick it seeds the day, and after a deferred cold-boot clock
// sync it preserves the bytes already accumulated since boot. It refuses
// unverified clocks and checkpoints from any other day.
func (m *Monitor) RestoreDailyWAN(date string, rx, tx uint64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.clockSuspect != nil && m.clockSuspect() {
		return false
	}
	today := util.DayFloor(m.now())
	if today.Format("2006-01-02") != date {
		return false
	}
	m.day = today
	m.dailyRx += rx
	m.dailyTx += tx
	// Keep the last published status in sync until the next Tick recomputes it.
	m.lastStatus.DailyRxBytes = m.dailyRx + m.cache.pending.Rx
	m.lastStatus.DailyTxBytes = m.dailyTx + m.cache.pending.Tx
	return true
}

// ReadWANDailySnapshot loads and validates a persisted daily WAN checkpoint.
// A missing file returns an error wrapping fs.ErrNotExist.
func ReadWANDailySnapshot(path string) (WANDailySnapshot, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return WANDailySnapshot{}, err
	}
	if len(raw) > wanDailySnapshotMaxBytes {
		return WANDailySnapshot{}, errors.New("wan daily snapshot exceeds size limit")
	}
	var snap WANDailySnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return WANDailySnapshot{}, fmt.Errorf("decode: %w", err)
	}
	if snap.Version != wanDailySnapshotVersion {
		return WANDailySnapshot{}, fmt.Errorf("unsupported version %d", snap.Version)
	}
	if _, err := time.Parse("2006-01-02", snap.Date); err != nil {
		return WANDailySnapshot{}, fmt.Errorf("invalid date %q", snap.Date)
	}
	return snap, nil
}

// WriteWANDailySnapshot atomically replaces path with snap (temp file, fsync,
// rename), matching the durability pattern of the device traffic ledger.
func WriteWANDailySnapshot(path string, snap WANDailySnapshot) error {
	if snap.Version == 0 {
		snap.Version = wanDailySnapshotVersion
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if len(raw) > wanDailySnapshotMaxBytes {
		return errors.New("wan daily snapshot exceeds size limit")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
