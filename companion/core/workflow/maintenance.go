package workflow

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// All SSH maintenance clients use one device-local directory. Never steal
// an unknown owner's lock after a lost connection. /tmp clears at reboot.
func acquireMaintenance(ctx context.Context, tr Transport) (func(), error) {
	if err := takeMaintenance(ctx, tr); err != nil {
		return nil, err
	}
	return sync.OnceFunc(func() { _ = releaseMaintenance(tr, nil) }), nil
}

const maintenancePath = "/tmp/.zteplus-maintenance"

func takeMaintenance(ctx context.Context, tr Transport) error {
	if tr == nil {
		return errors.New("无法取得维护锁：连接已关闭")
	}
	_, _, rc, err := tr.Run(ctx, "umask 077; mkdir "+maintenancePath+" 2>/dev/null")
	if err != nil {
		return fmt.Errorf("维护通道异常，未能取得维护锁: %w", err)
	}
	if rc != 0 {
		return errors.New("无法取得维护锁，请先核对其他维护操作是否完成。若上次维护意外中断，请核对状态后重启设备再试")
	}
	return nil
}

func releaseMaintenance(tr Transport, reconnect func(context.Context) (Transport, func(), error)) error {
	remove := func(t Transport) error {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		_, _, rc, err := t.Run(ctx, "rmdir "+maintenancePath)
		if err != nil {
			return err
		}
		if rc != 0 {
			return fmt.Errorf("rmdir rc=%d", rc)
		}
		return nil
	}
	err := errors.New("维护连接已关闭")
	if tr != nil {
		err = remove(tr)
		if err == nil {
			return nil
		}
	}
	if reconnect != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		fresh, closeTr, dialErr := reconnect(ctx)
		if closeTr != nil {
			defer closeTr()
		}
		if dialErr == nil && fresh != nil {
			if retryErr := remove(fresh); retryErr == nil {
				return nil
			} else {
				err = errors.Join(err, retryErr)
			}
		} else {
			err = errors.Join(err, dialErr)
		}
	}
	return fmt.Errorf("维护锁可能残留，请核对后重启设备: %w", err)
}

var (
	errMainRunning    = errors.New("主程序仍在运行，请重新核对设备状态")
	errIncompleteStat = errors.New("未能确认主程序已停止，进程信息不完整，请重新检测设备状态")
)

// Distinguish a short read of a still-readable stat file from an inaccessible
// or empty process table. A PID that disappeared during the scan is harmless.
func verifyMainStopped(ctx context.Context, tr Transport) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	_, _, rc, err := tr.Run(ctx, `test -r /proc/self/stat || exit 2
seen=0
for f in /proc/[0-9]*/stat; do
 if ! read -r pid comm rest 2>/dev/null < "$f"; then
  [ -e "$f" ] || continue
  [ -r "$f" ] || exit 2
  exit 3
 fi
 [ -n "$rest" ] || exit 3
 case "$comm" in "(zteplus)"|"(zteplus-lite)") exit 1;; esac
 seen=1
done
[ "$seen" = 1 ] || exit 2`)
	if err := ctx.Err(); err != nil {
		return err
	}
	if err != nil {
		return errors.New("未能确认主程序已停止，请检查维护连接后重新检测")
	}
	switch rc {
	case 0:
		return nil
	case 1:
		return errMainRunning
	case 3:
		return errIncompleteStat
	default:
		return errors.New("未能确认主程序已停止，无法读取设备进程状态")
	}
}

// The daemon can spend 15s in App.Close after the HTTP listener closes.
// Only installs also require the old console port to be free for the new daemon.
const mainStopTimeout = 20 * time.Second

func waitMainStopped(ctx context.Context, tr Transport, deps Deps, consoleHost string) error {
	const interval = 400 * time.Millisecond
	waitCtx, cancel := context.WithTimeout(ctx, mainStopTimeout)
	defer cancel()

	// Only the forward install checks the console. Allow one incomplete
	// sample there, sharing the original deadline and never replaying stop.
	recheckAvailable := consoleHost != ""
	var consoleOpen bool
	for waited := time.Duration(0); waitCtx.Err() == nil; waited += interval {
		consoleOpen = consoleHost != "" && deps.probe(waitCtx, consoleHost, ConsolePort, 500*time.Millisecond)
		if !consoleOpen {
			err := verifyMainStopped(waitCtx, tr)
			if waitCtx.Err() != nil {
				break
			}
			if recheckAvailable && errors.Is(err, errIncompleteStat) {
				recheckAvailable = false
			} else if !errors.Is(err, errMainRunning) {
				return err
			}
		}
		if waited >= mainStopTimeout {
			break
		}
		if err := deps.sleep(waitCtx, interval); err != nil && waitCtx.Err() == nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if consoleOpen {
		return fmt.Errorf("workflow: 旧版 ZTEPlus 控制台（:%d）未能停止，已中止安装", ConsolePort)
	}
	return errors.New("未能确认主程序已停止，等待超时，请重新检测设备状态")
}
