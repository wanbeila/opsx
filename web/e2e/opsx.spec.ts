import { expect, test, type Page } from '@playwright/test'
import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process'
import fs from 'node:fs'
import net from 'node:net'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const repoRoot = path.resolve(__dirname, '..', '..')

function pickFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer()
    srv.unref()
    srv.on('error', reject)
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address()
      const port = typeof addr === 'object' && addr ? addr.port : 0
      srv.close(() => resolve(port))
    })
  })
}

function resolveOpsxBinary(): string {
  if (process.env.OPSX_BIN) return process.env.OPSX_BIN
  const candidates =
    process.platform === 'win32'
      ? [path.join(repoRoot, 'bin', 'opsx.exe')]
      : process.platform === 'darwin'
        ? [path.join(repoRoot, 'bin', 'opsx'), path.join(repoRoot, 'bin', 'opsx-darwin-arm64')]
        : [path.join(repoRoot, 'bin', 'opsx-linux-amd64'), path.join(repoRoot, 'bin', 'opsx')]
  for (const p of candidates) {
    if (fs.existsSync(p)) return p
  }
  throw new Error(`opsx binary not found; checked: ${candidates.join(', ')}`)
}

let serverProc: ChildProcessWithoutNullStreams | null = null
let tmpDir = ''
let baseURL = ''
let initToken = ''
const adminPassword = 'OpsxPlaywright!2026'

async function loginAsAdmin(page: Page) {
  await page.goto(`${baseURL}/login`)
  await page.getByPlaceholder('请输入用户名').fill('admin')
  await page.getByPlaceholder('请输入密码').fill(adminPassword)
  await page.getByRole('button', { name: /登\s*录/ }).click()
  await expect(page).toHaveURL(/\/overview/)
}

test.describe.serial('OPSX Web Console Browser E2E', () => {
  test.beforeAll(async () => {
    const binPath = resolveOpsxBinary()
    const port = await pickFreePort()
    const listenAddr = `127.0.0.1:${port}`
    baseURL = `https://${listenAddr}`
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'opsx-pw-e2e-'))

    serverProc = spawn(
      binPath,
      [
        'server',
        '--listen',
        listenAddr,
        '--advertise',
        listenAddr,
        '--data-dir',
        path.join(tmpDir, 'data'),
        '--master-key-file',
        path.join(tmpDir, 'master.key'),
      ],
      { stdio: ['pipe', 'pipe', 'pipe'] },
    )

    initToken = await new Promise<string>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('timed out waiting for opsx Initialization token')), 20_000)
      let stderrBuf = ''
      serverProc!.stderr.on('data', (chunk) => {
        stderrBuf += String(chunk)
      })
      serverProc!.on('exit', (code) => {
        clearTimeout(timer)
        reject(new Error(`opsx server exited early (code=${code}): ${stderrBuf}`))
      })
      let outBuf = ''
      serverProc!.stdout.on('data', (chunk) => {
        outBuf += String(chunk)
        for (const line of outBuf.split(/\r?\n/)) {
          if (line.startsWith('Initialization token: ')) {
            clearTimeout(timer)
            resolve(line.slice('Initialization token: '.length).trim())
            return
          }
        }
      })
    })
  })

  test.afterAll(async () => {
    if (serverProc && !serverProc.killed) {
      serverProc.kill()
      await new Promise<void>((resolve) => {
        serverProc!.once('exit', () => resolve())
        setTimeout(resolve, 3000)
      })
    }
    if (tmpDir) {
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })

  test('1. Init wizard -> Login -> Overview renders cleanly with zero console errors', async ({ page }) => {
    const consoleErrors: string[] = []
    page.on('console', (msg) => {
      if (msg.type() === 'error') consoleErrors.push(msg.text())
    })
    page.on('pageerror', (err) => consoleErrors.push(err.message))

    await page.goto(`${baseURL}/init`)
    await expect(page.getByText('opsx 初始化向导')).toBeVisible()
    await page.getByPlaceholder('请输入初始化令牌').fill(initToken)
    await page.getByPlaceholder('请输入密码', { exact: true }).fill(adminPassword)
    await page.getByPlaceholder('请再次输入密码', { exact: true }).fill(adminPassword)
    await page.getByRole('button', { name: '完成初始化' }).click()

    await expect(page.getByText('初始化完成')).toBeVisible()
    await page.getByRole('button', { name: '前往登录' }).click()
    await expect(page).toHaveURL(/\/login/)

    await page.getByPlaceholder('请输入用户名').fill('admin')
    await page.getByPlaceholder('请输入密码').fill(adminPassword)
    await page.getByRole('button', { name: /登\s*录/ }).click()

    await expect(page).toHaveURL(/\/overview/)
    await expect(page.getByText('最近任务动态')).toBeVisible()
    await expect(page.getByText('服务器快览')).toBeVisible()
    // Ensure verbose onboarding guide card is gone
    await expect(page.getByText('快速上手指南')).toHaveCount(0)
    // Ensure removed sidebar footer mode bar is gone
    await expect(page.getByText('精简交付模式')).toHaveCount(0)

    expect(consoleErrors).toEqual([])
  })

  test('2. Sidebar navigation never remounts AppLayout (zero full-page reload flash)', async ({ page }) => {
    await loginAsAdmin(page)
    await expect(page.locator('aside.ant-layout-sider')).toBeVisible()

    // Stamp the live Sider DOM node so we can assert it is never unmounted across route clicks.
    await page.evaluate(() => {
      ;(window as unknown as Record<string, unknown>).__opsxSiderNode = document.querySelector('aside.ant-layout-sider')
    })

    const navTargets: Array<{ group?: string; label: string; url: RegExp }> = [
      { label: '服务器', url: /\/nodes$/ },
      { label: '应用商店', url: /\/catalog$/ },
      { label: '应用实例', url: /\/instances$/ },
      { label: '任务中心', url: /\/tasks$/ },
      { group: '安全与系统', label: '系统设置', url: /\/settings$/ },
      { label: '概览', url: /\/overview$/ },
    ]

    for (const target of navTargets) {
      const sider = page.locator('aside.ant-layout-sider')
      if (target.group) {
        await sider.getByText(target.group, { exact: true }).click()
      }
      await sider.getByText(target.label, { exact: true }).click()
      await expect(page).toHaveURL(target.url)
      const sameSider = await page.evaluate(
        () => document.querySelector('aside.ant-layout-sider') === (window as unknown as Record<string, unknown>).__opsxSiderNode,
      )
      expect(sameSider, `Sider remounted when navigating to ${target.label}`).toBe(true)

      const noHorizOverflow = await page.evaluate(
        () => document.documentElement.scrollWidth <= document.documentElement.clientWidth,
      )
      expect(noHorizOverflow, `Horizontal overflow detected on ${target.label}`).toBe(true)
    }
  })

  test('3. Global Ctrl+K command palette searches and navigates', async ({ page }) => {
    await loginAsAdmin(page)
    await page.keyboard.press('Control+k')
    const input = page.getByPlaceholder('搜索页面、服务器主机名/IP、应用或实例…')
    await expect(input).toBeVisible()
    await input.fill('应用商店')
    await page.keyboard.press('Enter')
    await expect(page).toHaveURL(/\/catalog/)
  })

  test('4. App Store "..." menu opens with zero page jitter + multi-version submit & approve', async ({ page }) => {
    await loginAsAdmin(page)
    await page.goto(`${baseURL}/catalog`)
    const firstCard = page.locator('.opsx-app-card').first()
    await expect(firstCard).toBeVisible()

    const beforeScrollW = await page.evaluate(() => document.documentElement.scrollWidth)
    const beforeBox = await firstCard.boundingBox()
    expect(beforeBox).not.toBeNull()

    const moreBtn = firstCard.getByRole('button', { name: '更多操作' })
    await moreBtn.click()

    const menu = firstCard.locator('.opsx-card-menu')
    await expect(menu).toBeVisible()
    await expect(menu.getByRole('menuitem', { name: '编辑配置' })).toBeVisible()
    await expect(menu.getByRole('menuitem', { name: '发布新版本' })).toBeVisible()

    // Assert zero layout shift / zero card jitter when menu opens
    const afterScrollW = await page.evaluate(() => document.documentElement.scrollWidth)
    const afterBox = await firstCard.boundingBox()
    expect(afterScrollW).toBe(beforeScrollW)
    expect(Math.abs((afterBox?.x ?? 0) - (beforeBox?.x ?? 0))).toBeLessThanOrEqual(0.5)
    expect(Math.abs((afterBox?.y ?? 0) - (beforeBox?.y ?? 0))).toBeLessThanOrEqual(0.5)

    // Escape closes menu cleanly
    await page.keyboard.press('Escape')
    await expect(menu).toHaveCount(0)

    // Submit custom app v1.0.0 via UI modal and approve in review queue
    await page.getByRole('button', { name: '提交应用' }).click()
    const submitModal = page.locator('.ant-modal-content').filter({ hasText: '提交 Docker Compose 应用' })
    await expect(submitModal).toBeVisible()
    await submitModal.locator('#name').fill('pw-demo')
    await submitModal.locator('#version').fill('1.0.0')
    await submitModal.locator('#title').fill('PW Demo App')
    await submitModal.locator('#image').fill('nginx:1.26-alpine')
    await submitModal.getByRole('button', { name: '提交审核' }).click()

    // Switches automatically to review queue tab; approve submission
    await expect(page.getByText('pw-demo-1.0.0-1', { exact: true })).toBeVisible()
    await page.getByRole('row', { name: /pw-demo-1\.0\.0-1/ }).getByRole('button', { name: /审\s*核/ }).click()
    const reviewDrawer = page.locator('.ant-drawer-content').filter({ hasText: '应用审核：' })
    await expect(reviewDrawer).toBeVisible()
    await reviewDrawer.getByRole('button', { name: '批准并上架到应用商店' }).click()
    await expect(reviewDrawer).toBeHidden()

    // Back to 已上架应用, verify pw-demo card and publish v1.0.1 via card "..." -> 发布新版本
    await page.getByRole('tab', { name: /已上架应用/ }).click()
    const demoCard = page.locator('.opsx-app-card').filter({ hasText: 'PW Demo App' })
    await expect(demoCard).toBeVisible()
    await demoCard.getByRole('button', { name: '更多操作' }).click()
    await demoCard.getByRole('menuitem', { name: '发布新版本' }).click()

    const newVerModal = page.locator('.ant-modal-content').filter({ hasText: '发布新版本：PW Demo App' })
    await expect(newVerModal).toBeVisible()
    await expect(newVerModal.locator('#version')).toHaveValue('1.0.1')
    await newVerModal.locator('#image').fill('nginx:1.27-alpine')
    await newVerModal.getByRole('button', { name: '提交审核' }).click()

    await expect(page.getByText('pw-demo-1.0.1-1', { exact: true })).toBeVisible()
    await page.getByRole('row', { name: /pw-demo-1\.0\.1-1/ }).getByRole('button', { name: /审\s*核/ }).click()
    await expect(reviewDrawer).toBeVisible()
    await reviewDrawer.getByRole('button', { name: '批准并上架到应用商店' }).click()
    await expect(reviewDrawer).toBeHidden()

    // Verify multi-version Select dropdown on PW Demo App card
    await page.getByRole('tab', { name: /已上架应用/ }).click()
    await expect(demoCard.getByText('v1.0.1 (最新)')).toBeVisible()
    await expect(demoCard.getByText('2 个版本')).toBeVisible()
  })

  test('5. SSH Host management (?add_ssh=1 auto-modal, add, search, table column alignment)', async ({ page }) => {
    await loginAsAdmin(page)
    await page.goto(`${baseURL}/nodes?add_ssh=1`)

    const modal = page.locator('.ant-modal-content').filter({ hasText: '添加 SSH 无 Agent 主机' })
    await expect(modal).toBeVisible()
    await modal.getByPlaceholder('留空则默认使用 SSH 地址').fill('pw-ubuntu')
    await modal.getByPlaceholder('例如 192.168.10.20 或 app-01.internal').fill('10.0.0.88')
    // Switch credential mode to ephemeral so no private key is required to save host metadata
    await modal.getByText('不保存，每次临时输入').click()
    await modal.getByRole('button', { name: '添加主机' }).click()
    await expect(modal).toBeHidden()

    const row = page.getByRole('row', { name: /pw-ubuntu/ })
    await expect(row).toBeVisible()
    await expect(row.getByText('SSH 无 Agent')).toBeVisible()
    await expect(row.getByText('待测连通')).toBeVisible()

    // Verify table headers have zero horizontal overlap
    const headerBoxes = await page.locator('.ant-table-thead th').evaluateAll((ths) =>
      ths.map((th) => {
        const r = th.getBoundingClientRect()
        return { text: th.textContent?.trim() ?? '', left: r.left, right: r.right, width: r.width }
      }),
    )
    for (let i = 1; i < headerBoxes.length; i++) {
      expect(headerBoxes[i].left).toBeGreaterThanOrEqual(headerBoxes[i - 1].right - 1)
    }

    // Search filter works
    const search = page.getByPlaceholder('搜索主机名 / IP / ID')
    await search.fill('10.0.0.88')
    await expect(row).toBeVisible()
    await search.fill('does-not-exist')
    await expect(row).toHaveCount(0)
  })

  test('6. Mobile viewport (390x844) uses drawer navigation with zero horizontal overflow', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 })
    await loginAsAdmin(page)

    await expect(page.locator('aside.ant-layout-sider')).toHaveCount(0)
    const noOverflow = await page.evaluate(
      () => document.documentElement.scrollWidth <= document.documentElement.clientWidth,
    )
    expect(noOverflow).toBe(true)

    await page.getByRole('button', { name: '打开导航菜单' }).click()
    const drawer = page.locator('.ant-drawer-content')
    await expect(drawer).toBeVisible()
    await drawer.getByText('应用商店', { exact: true }).click()

    await expect(page).toHaveURL(/\/catalog/)
    await expect(drawer).toBeHidden()
  })
})
