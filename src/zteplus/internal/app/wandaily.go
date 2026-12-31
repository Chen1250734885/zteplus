package app

import (
	"errors"
	"os"
	"time"

	"zteplus/internal/stewards"
)

// restoreWANDaily seeds the monitor's calendar-day WAN counters from the
// checkpoint written at the previous shutdown (plugin hot update, restart or
// reboot). While the wall clock is unverified (cold boot before SNTP) the
// restore stays pending and publishTelemetry retries it once the clock is
// trusted, matching the clock-guard policy for other dated state.
func (a *App) restoreWANDaily() {
	if a.mon == nil || a.wanDailyPath == "" {
		return
	}
	a.wanDailyMu.Lock()
	defer a.wanDailyMu.Unlock()
	if a.wanDailyDone || a.telemetryClockSuspect() {
		return
	}
	snap, err := stewards.ReadWANDailySnapshot(a.wanDailyPath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			a.log.Printf("wan daily counters load skipped: %v", err)
		}
		a.wanDailyDone = true
		return
	}
	dayRx, dayTx := a.reconstructWANDay(snap)
	if a.mon.RestoreDailyWAN(snap.Date, dayRx, dayTx) {
		a.log.Printf("wan daily counters restored: date=%s rx=%d tx=%d", snap.Date, dayRx, dayTx)
	}
	a.wanDailyDone = true
}

// reconstructWANDay combines the persisted day totals with the WAN interface
// delta since the snapshot was written. The WAN interface counters keep
// running across daemon restarts, so this recovers everything the day
// accumulated after the checkpoint was written — including traffic handled by
// a build without persistence running in between, or an ungraceful exit.
func (a *App) reconstructWANDay(snap stewards.WANDailySnapshot) (rx, tx uint64) {
	rx, tx = snap.RxBytes, snap.TxBytes
	if snap.WanRxAtSave == 0 && snap.WanTxAtSave == 0 {
		// Snapshot from a build without the counter annotation: fall back to
		// the persisted day totals only.
		return rx, tx
	}
	cur := a.mon.WAN()
	if cur.RxBytesTotal >= snap.WanRxAtSave {
		rx += cur.RxBytesTotal - snap.WanRxAtSave
	} else {
		// WAN counters reset (reboot) after the snapshot: everything counted
		// since boot happened on the snapshot's day (the dates match).
		rx += cur.RxBytesTotal
	}
	if cur.TxBytesTotal >= snap.WanTxAtSave {
		tx += cur.TxBytesTotal - snap.WanTxAtSave
	} else {
		tx += cur.TxBytesTotal
	}
	return rx, tx
}

// saveWANDaily persists the current day's WAN totals during a graceful
// shutdown so the "今日" card values survive a plugin hot update or restart.
// Routine operation writes nothing, matching the zero-flash-wear policy of the
// device traffic ledger.
func (a *App) saveWANDaily() {
	if a.mon == nil || a.wanDailyPath == "" || a.telemetryClockSuspect() {
		return
	}
	date, rx, tx := a.mon.DailyWAN()
	if rx == 0 && tx == 0 {
		return
	}
	a.wanDailyMu.Lock()
	defer a.wanDailyMu.Unlock()
	snap := stewards.WANDailySnapshot{
		Version: 1,
		Date:    date,
		RxBytes: rx,
		TxBytes: tx,
		SavedAt: a.now().UTC().Format(time.RFC3339),
	}
	if wan := a.mon.WAN(); wan.RxBytesTotal > 0 || wan.TxBytesTotal > 0 {
		snap.WanRxAtSave, snap.WanTxAtSave = wan.RxBytesTotal, wan.TxBytesTotal
	}
	if err := stewards.WriteWANDailySnapshot(a.wanDailyPath, snap); err != nil {
		a.log.Printf("wan daily counters save: %v", err)
	}
}
