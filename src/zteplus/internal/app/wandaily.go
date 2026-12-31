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
	if a.mon.RestoreDailyWAN(snap.Date, snap.RxBytes, snap.TxBytes) {
		a.log.Printf("wan daily counters restored: date=%s rx=%d tx=%d", snap.Date, snap.RxBytes, snap.TxBytes)
	}
	a.wanDailyDone = true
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
	if err := stewards.WriteWANDailySnapshot(a.wanDailyPath, snap); err != nil {
		a.log.Printf("wan daily counters save: %v", err)
	}
}
