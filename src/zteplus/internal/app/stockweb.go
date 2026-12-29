package app

import (
	"context"
	"errors"
	"slices"

	"zteplus/internal/config"
	"zteplus/internal/server"
	"zteplus/internal/stockweb"
)

// StockWebSupported reports whether the host supports ZTE stock :80 web admin bridging.
func (a *App) StockWebSupported() bool {
	if a.plat != nil && !a.plat.SupportsStockTuning() {
		return false
	}
	return a.stockWeb != nil
}

// StockWebCredentialSaved reports whether the local stock :80 admin password
// has been verified and saved (usable directly by authenticated console actions
// such as syncing a renamed device back to the stock router UI).
func (a *App) StockWebCredentialSaved() bool {
	return a.StockWebSupported() && a.stockWeb.CredMeta().Saved
}

// SetStockDeviceName pushes a renamed device alias back to local ZTE stock :80
// using the saved admin credential. Unlike AI MCP tools, this is invoked only
// by an explicit admin console action and does not require AI MCP to be on.
func (a *App) SetStockDeviceName(ctx context.Context, mac, name string) error {
	if !a.StockWebSupported() {
		return errors.New("当前平台不支持同步备注到中兴原厂")
	}
	if !a.stockWeb.CredMeta().Saved {
		return errors.New("尚未验证并保存原厂后台密码，请先在「AI 与 MCP」中验证原厂后台密码（可选择仅保存密码，无需开启 AI 接口）")
	}
	return a.stockWeb.SetDeviceName(ctx, mac, name)
}

// StockWebStatus returns the secret-free status view for Web UI and GET /api/v1/ai.
func (a *App) StockWebStatus() stockweb.StatusView {
	supported := a.StockWebSupported()
	if !supported {
		return stockweb.StatusView{Supported: false}
	}
	meta := a.stockWeb.CredMeta()
	ai := a.store.Get().AI
	return stockweb.StatusView{
		Supported:       true,
		Enabled:         ai.AllowStockWeb && meta.Saved,
		CredentialSaved: meta.Saved,
		VerifiedAt:      meta.VerifiedAt,
		Model:           meta.Model,
		Firmware:        meta.Firmware,
		LastError:       a.stockWeb.LastError(),
	}
}

// VerifyStockWeb verifies password (or saved credential when useSaved=true) against
// local 127.0.0.1:80, saves it atomically in 0600 stock-web.cred, and optionally enables AllowStockWeb.
func (a *App) VerifyStockWeb(ctx context.Context, password string, useSaved, enable bool) (server.AIStatus, error) {
	if !a.StockWebSupported() {
		return server.AIStatus{}, errors.New("当前平台不支持中兴原厂网页接口")
	}
	a.stockWebMu.Lock()
	defer a.stockWebMu.Unlock()

	if _, err := a.stockWeb.VerifyAndSave(ctx, password, useSaved); err != nil {
		return server.AIStatus{}, err
	}
	if a.store.Get().AI.AllowStockWeb != enable {
		if err := a.store.Update(func(c *config.Config) error {
			c.AI.AllowStockWeb = enable
			return nil
		}); err != nil {
			return server.AIStatus{}, err
		}
	}
	return a.AIStatus(), nil
}

// ClearStockWebCredential deletes stock-web.cred and disables AllowStockWeb.
func (a *App) ClearStockWebCredential() (server.AIStatus, error) {
	a.stockWebMu.Lock()
	defer a.stockWebMu.Unlock()

	if a.stockWeb != nil {
		if err := a.stockWeb.ClearCredential(); err != nil {
			return server.AIStatus{}, err
		}
	}
	if err := a.store.Update(func(c *config.Config) error {
		c.AI.AllowStockWeb = false
		return nil
	}); err != nil {
		return server.AIStatus{}, err
	}
	return a.AIStatus(), nil
}

func (a *App) authorizeStockWebLive(write bool) error {
	ai := a.store.Get().AI
	if !ai.Enabled {
		return errors.New("AI MCP 接口已关闭，已中止原厂网页接口操作")
	}
	if !ai.AllowStockWeb {
		return errors.New("原厂网页接口（:80）已关闭，已中止本次操作")
	}
	if write {
		if !ai.AllowWriteEnabled() {
			return errors.New("当前为只读诊断模式，已中止原厂网页修改操作")
		}
		if slices.Contains(ai.DisabledTools, "stock_web_manage") {
			return errors.New("工具「stock_web_manage」已被关闭，已中止本次操作")
		}
		return nil
	}
	if slices.Contains(ai.DisabledTools, "stock_web_status") {
		return errors.New("工具「stock_web_status」已被关闭，已中止本次操作")
	}
	return nil
}

// ReadStockWeb performs an on-demand Login -> Read -> Logout query across whitelisted stock :80 pages.
func (a *App) ReadStockWeb(ctx context.Context, sections []string) (stockweb.Snapshot, error) {
	if !a.StockWebSupported() {
		return stockweb.Snapshot{}, errors.New("当前平台不支持中兴原厂网页接口")
	}
	return a.stockWeb.ReadStatusWithCheck(ctx, sections, func() error {
		return a.authorizeStockWebLive(false)
	})
}

// ManageStockWeb previews or applies a whitelisted stock :80 configuration change.
func (a *App) ManageStockWeb(ctx context.Context, req stockweb.ManageRequest) (stockweb.ManageResult, error) {
	if !a.StockWebSupported() {
		return stockweb.ManageResult{}, errors.New("当前平台不支持中兴原厂网页接口")
	}
	return a.stockWeb.ManageWithCheck(ctx, req, func() error {
		return a.authorizeStockWebLive(true)
	})
}
