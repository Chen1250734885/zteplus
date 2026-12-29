import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { t } from '../src/i18n.ts'

test('i18n distinguishes ZTEPlus 面板密码 from router stock admin password and Wi-Fi password', () => {
  assert.equal(t.login, '登录 ZTEPlus 面板')
  assert.equal(t.setup, '设置 ZTEPlus 面板密码')
  assert.equal(t.welcome, '输入你为 ZTEPlus 单独设置的面板密码（与路由器原厂密码、Wi-Fi 密码相互独立）。')
  assert.equal(
    t.firstRun,
    '首次使用，请创建至少 8 个字符的 ZTEPlus 面板密码。此密码仅用于本控制台（:9099），不会修改路由器原厂后台密码或 Wi-Fi 密码。',
  )
  assert.equal(t.password, 'ZTEPlus 面板密码')
  assert.equal(t.enterPassword, '请输入 ZTEPlus 面板密码')
  assert.equal(t.changePassword, '修改 ZTEPlus 面板密码')
  assert.equal(t.forgotPasswordHint, '忘记面板密码？在 ZTEPlus 工具箱连接路由器后点击「重置面板密码」即可重设。')

  assert.equal(t.errors.weak_password, 'ZTEPlus 面板密码至少需要 8 个字符。')
  assert.equal(
    t.errors.invalid_credentials,
    '密码错误。请确认输入的是 ZTEPlus 面板密码（不是路由器原厂密码或 Wi-Fi 密码）。',
  )
  assert.equal(t.errors.already_initialised, 'ZTEPlus 面板密码已设置，请重新登录。')
  assert.equal(t.errors.setup_required, '请先创建 ZTEPlus 面板密码。')
})

test('main.tsx isolates browser password manager username as zteplus-admin and renders forgot-password help on login', () => {
  const mainSrc = readFileSync(new URL('../src/main.tsx', import.meta.url), 'utf8')
  const cssSrc = readFileSync(new URL('../src/style.css', import.meta.url), 'utf8')

  const hiddenUserInputs = mainSrc.match(/<input type="hidden" name="username" value="zteplus-admin" autoComplete="username" \/>/g) || []
  assert.equal(hiddenUserInputs.length, 2, 'both Login and Account forms must use value="zteplus-admin"')
  assert.equal(mainSrc.includes('name="username" value="admin"'), false, 'must not use shared username="admin" in auth forms')
  assert.equal(mainSrc.includes('{!setup && <small class="login-help">{t.forgotPasswordHint}</small>}'), true)
  assert.equal(mainSrc.includes('重新输入管理密码登录'), false)
  assert.equal(cssSrc.includes('.login-help'), true)
})

test('devices.tsx links unverified stock alias sync hint directly to /ai with save-only guidance', () => {
  const devicesSrc = readFileSync(new URL('../src/devices.tsx', import.meta.url), 'utf8')
  const cssSrc = readFileSync(new URL('../src/style.css', import.meta.url), 'utf8')

  assert.equal(
    devicesSrc.includes('前往 <a href="/ai">AI 与 MCP</a> 验证保存原厂后台密码后，修改备注可同时同步回中兴原厂（可选择仅保存密码，无需开启 AI 接口）。'),
    true,
  )
  assert.equal(cssSrc.includes('small a:not(.btn):not(.subtle-link)'), true)
})

test('system.tsx clarifies backup restore login password and excluded secret categories', () => {
  const systemSrc = readFileSync(new URL('../src/system.tsx', import.meta.url), 'utf8')

  assert.equal(
    systemSrc.includes('请使用本机原有的 ZTEPlus 面板密码登录（配置备份不会修改登录密码）。'),
    true,
  )
  assert.equal(systemSrc.includes('请使用本机原密码登录'), false)
  assert.equal(systemSrc.includes('备份不含 ZTEPlus 面板密码、原厂后台密码与访问令牌。'), true)
  assert.equal(systemSrc.includes('ZTEPlus 面板密码、原厂后台密码与访问令牌不包含在内。'), true)
  assert.equal(systemSrc.includes('不含 ZTEPlus 面板密码、原厂后台密码与访问令牌'), true)
  assert.equal(systemSrc.includes('不含登录密码与访问令牌'), false)
  assert.equal(systemSrc.includes('登录密码与访问令牌不包含在内'), false)
})
