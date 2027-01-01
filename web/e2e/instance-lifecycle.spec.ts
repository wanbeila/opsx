import { expect, test, type Page } from '@playwright/test'
import { useOpsxServer } from './server'

const server = useOpsxServer()
const actionURL = '**/deployments/one/actions'
const detailURL = '**/deployments/one'
const pending = { node_id: 'agent', status: 'pending', task_id: 'task-1' }
const deployment = {
  id: 'one', name: 'demo-one', runtime: 'compose', package_id: 'app', targets: { nodes: ['agent'] },
  nodes: [{ node_id: 'agent', status: 'running' }],
}
const other = { ...deployment, id: 'two', name: 'demo-two' }

test.beforeEach(async ({ page }) => {
  await page.route('**/api/v1/**', route => {
    const path = new URL(route.request().url()).pathname.replace('/api/v1/', '')
    const data: Record<string, unknown> = {
      'auth/me': { username: 'owner', role: 'admin' },
      settings: { settings: { ui_mode: 'full' } },
      deployments: { deployments: [deployment, other] },
      'deployments/one': deployment,
      'deployments/two': other,
      'nodes/agent': { id: 'agent', hostname: 'edge', access_mode: 'agent', status: 'offline', identity: {} },
      'nodes/agent/facts': { disks: [], nics: [] },
      'nodes/agent/installed-apps': { apps: [{ deployment_id: 'one', instance: deployment.name, status: 'running' }] },
    }
    return route.fulfill({ json: data[path] ?? { data: { result: [] } } })
  })
  await page.goto(`${server.baseURL}/instances`)
})

async function open(page: Page, name = deployment.name) {
  await page.getByText(name, { exact: true }).click()
  await expect(page.getByRole('dialog')).toContainText(name)
}

async function uninstall(page: Page, fromList = false) {
  const parent = fromList ? page.getByRole('row').filter({ hasText: deployment.name }) : page.getByRole('dialog')
  await parent.getByRole('button', { name: /卸\s*载/ }).click()
  await page.getByRole('button', { name: '确认卸载' }).click()
}

const notices = (page: Page) => page.locator('.ant-message')
const taskLink = (page: Page) => page.locator('a[href="/tasks?task_id=task-1"]')

test('列表等待审批，批准后由申请人在详情再次确认，凭批准 ID 执行一次', async ({ page }) => {
  const headers: (string | undefined)[] = []
  await page.route(actionURL, route => {
    headers.push(route.request().headers()['x-approval-id'])
    expect(route.request().postDataJSON()).toEqual({ action: 'uninstall', remove_volumes: false })
    if (headers.length < 3) {
      return route.fulfill({ status: 202, json: {
        approval_required: true, id: 'approval-1', operation: 'deployment.delete', status: headers.length === 1 ? 'pending' : 'approved',
      } })
    }
    return route.fulfill({ json: { action: 'uninstall', results: [pending] } })
  })
  await uninstall(page, true)
  await expect(notices(page)).toContainText('等待另一位')
  await expect(notices(page)).not.toContainText('卸载成功')
  expect(headers).toEqual([undefined])
  await open(page)
  await uninstall(page)
  await expect(notices(page)).toContainText('已提交')
  await expect(taskLink(page).first()).toBeVisible()
  expect(headers).toEqual([undefined, undefined, 'approval-1'])
})

test('SSH 明确完成时显示成功并关闭已删除的详情', async ({ page }) => {
  await open(page)
  await page.route(actionURL, route => route.fulfill({ json: {
    action: 'uninstall', results: [{ node_id: 'ssh', status: 'uninstalled' }], deployment_deleted: true,
  } }))
  await uninstall(page)
  await expect(notices(page)).toContainText('卸载成功')
  await expect(page.getByRole('dialog')).toBeHidden()
})

test('混合结果逐个节点展示，刷新后任务状态和链接仍可查', async ({ page }) => {
  await open(page)
  await page.route(actionURL, route => route.fulfill({ json: {
    action: 'stop', results: [{ node_id: 'ssh', status: 'stopped' }, pending, { node_id: 'failed-node', error: 'failed' }],
  } }))
  await page.route(detailURL, route => route.fulfill({ json: {
    ...deployment, nodes: [{ ...deployment.nodes[0], lifecycle_action: 'stop', lifecycle_task_id: 'task-1', lifecycle_status: 'failed' }],
  } }))
  await page.getByRole('dialog').getByRole('button', { name: /停\s*止/ }).click()
  await expect(notices(page)).toContainText(/ssh.*成功.*agent.*已提交.*failed-node.*失败/)
  await expect(notices(page)).toContainText('核查任务')
  await expect(page.getByRole('dialog').locator('a[href="/tasks?task_id=task-1"]')).toContainText('失败')
})

test('有任务 ID 但无状态仍只显示已提交', async ({ page }) => {
  await open(page)
  await page.route(actionURL, route => route.fulfill({ json: {
    action: 'restart', results: [{ node_id: 'agent', task_id: 'task-1' }],
  } }))
  await page.getByRole('dialog').getByRole('button', { name: /重\s*启/ }).click()
  await expect(taskLink(page)).toContainText('已提交')
  await expect(notices(page)).not.toContainText('重启成功')
})

for (const scenario of ['断连', '空结果', '空响应', '缺失节点', '未知结果', '异常 202']) {
  test(`${scenario}不报成功且不重放卸载`, async ({ page }) => {
    let count = 0
    await page.route(actionURL, route => {
      count++
      if (scenario === '断连') return route.abort()
      if (scenario === '空响应') return route.fulfill({ status: 204 })
      if (scenario === '缺失节点') return route.fulfill({ json: { action: 'uninstall', results: [{ status: 'uninstalled' }] } })
      if (scenario === '异常 202') return route.fulfill({ status: 202, json: {} })
      const results = scenario === '空结果' ? [] : [{ node_id: 'ssh', status: 'unknown' }]
      return route.fulfill({ json: { action: 'uninstall', results } })
    })
    await open(page)
    await uninstall(page)
    await expect(notices(page)).toContainText('核查任务')
    await expect(notices(page)).not.toContainText('卸载成功')
    await expect(page.getByRole('dialog')).toBeVisible()
    expect(count).toBe(1)
  })
}

for (const delayed of [false, true]) {
  test(`异步卸载后${delayed ? '稍后轮询' : '立即刷新'}返回 404 关闭过时详情`, async ({ page }) => {
    await open(page)
    let refreshes = 0
    await page.route(actionURL, route => route.fulfill({ json: { action: 'uninstall', results: [pending] } }))
    await page.route(detailURL, route => {
      if (delayed && ++refreshes === 1) return route.fulfill({ status: 503, json: {} })
      return route.fulfill({ status: 404, json: {} })
    })
    await page.route('**/api/v1/deployments', route => route.fulfill({ json: { deployments: [other] } }))
    await uninstall(page)
    await expect(notices(page)).toContainText('已提交')
    if (delayed) await expect(page.getByRole('dialog')).toBeVisible()
    await expect(notices(page)).toContainText('实例不存在或不可见')
    await expect(notices(page)).not.toContainText(/卸载成功|提交失败/)
    await expect(page.getByRole('dialog')).toBeHidden()
    await expect(page.getByText(deployment.name, { exact: true })).toBeHidden()
  })
}

test('切换详情后忽略上一个实例的迟到 404', async ({ page }) => {
  await open(page)
  let release!: () => void
  const held = new Promise<void>(resolve => { release = resolve })
  await page.route(detailURL, async route => {
    await held
    await route.fulfill({ status: 404, json: {} })
  })
  await page.route(actionURL, route => route.fulfill({ json: { action: 'uninstall', results: [pending] } }))
  const requested = page.waitForRequest(detailURL)
  await uninstall(page)
  await requested
  await page.keyboard.press('Escape')
  await expect(page.getByRole('dialog')).toBeHidden()
  await open(page, other.name)
  const responded = page.waitForResponse(detailURL)
  release()
  await responded
  await expect(page.getByRole('dialog')).toContainText(other.name)
  await expect(notices(page)).not.toContainText('实例不存在或不可见')
})

test('升级回滚 unknown 在商店、节点详情和实例页显示待核实', async ({ page }) => {
  const unknownNode = { node_id: 'agent', status: 'unknown', current_version: '1.0.0', previous_version: '0.9.0' }
  await page.route('**/api/v1/deployments', route => route.fulfill({ json: {
    deployments: [{ ...deployment, nodes: [unknownNode] }],
  } }))
  await page.route(detailURL, route => route.fulfill({ json: { ...deployment, nodes: [unknownNode] } }))
  await page.route('**/api/v1/nodes/agent/installed-apps', route => route.fulfill({ json: {
    apps: [{ deployment_id: 'one', instance: deployment.name, status: 'unknown', current_version: '1.0.0' }],
  } }))
  await page.route('**/api/v1/catalog**', route => route.fulfill({ json: {
    catalog: [{
      package_id: 'app', name: 'demo-one', version: '1.0.0', runtimes: ['compose'], recommended: 'compose',
      installed_nodes: [{ node_id: 'agent', hostname: 'edge', instance: deployment.name, package_id: 'app', version: '1.0.0', status: 'unknown', updated_at: new Date().toISOString() }],
    }],
  } }))

  await page.goto(`${server.baseURL}/instances`)
  await expect(page.getByText('待核实').first()).toBeVisible()
  await expect(page.getByText('结果未知')).toHaveCount(0)

  await page.goto(`${server.baseURL}/nodes/agent`)
  await expect(page.getByText('待核实').first()).toBeVisible()

  await page.goto(`${server.baseURL}/catalog`)
  await page.getByText('demo-one').first().hover()
  await expect(page.getByText('待核实').first()).toBeVisible()
})

test('推送后商店、节点详情和实例页同时显示当前版本和待装版本', async ({ page }) => {
  const pendingNode = { node_id: 'agent', status: 'running', current_version: 'v1', pending_version: 'v2', previous_version: '' }
  await page.route('**/api/v1/deployments', route => route.fulfill({ json: {
    deployments: [{ ...deployment, nodes: [pendingNode] }],
  } }))
  await page.route(detailURL, route => route.fulfill({ json: { ...deployment, nodes: [pendingNode] } }))
  await page.route('**/api/v1/nodes/agent/installed-apps', route => route.fulfill({ json: {
    apps: [{ deployment_id: 'one', instance: deployment.name, status: 'running', current_version: 'v1', pending_version: 'v2' }],
  } }))
  await page.route('**/api/v1/catalog**', route => route.fulfill({ json: {
    catalog: [{
      package_id: 'app', name: 'demo-one', version: 'v1', runtimes: ['compose'], recommended: 'compose',
      installed_nodes: [{ node_id: 'agent', hostname: 'edge', instance: deployment.name, package_id: 'app', version: 'v1', pending_version: 'v2', status: 'running', updated_at: new Date().toISOString() }],
    }],
  } }))

  await page.goto(`${server.baseURL}/instances`)
  await expect(page.getByText('v1').first()).toBeVisible()
  await expect(page.getByText(/待装.*v2|v2.*待装/).first()).toBeVisible()

  await page.goto(`${server.baseURL}/nodes/agent`)
  await expect(page.getByText(/v1/).first()).toBeVisible()
  await expect(page.getByText(/待装.*v2|v2.*待装/).first()).toBeVisible()

  await page.goto(`${server.baseURL}/catalog`)
  await page.getByRole('button', { name: '已装 1 台' }).hover()
  await expect(page.getByText(/v1/).first()).toBeVisible()
  await expect(page.getByText(/待装.*v2|v2.*待装/).first()).toBeVisible()
})

test('部分节点回滚失败不显示全部成功', async ({ page }) => {
  await page.route('**/api/v1/deployments', route => route.fulfill({ json: {
    deployments: [{
      ...deployment,
      nodes: [
        { node_id: 'n1', status: 'running', current_version: '2.0.0', previous_version: '1.0.0' },
        { node_id: 'n2', status: 'running', current_version: '2.0.0', previous_version: '1.0.0' },
      ],
    }],
  } }))
  await page.route('**/deployments/one/rollback', route => route.fulfill({ json: {
    status: 'partial',
    results: [
      { node_id: 'n1', status: 'rolled_back', version: '1.0.0' },
      { node_id: 'n2', status: 'failed', error: 'probe failed' },
    ],
  } }))
  await page.goto(`${server.baseURL}/instances`)
  await page.getByRole('row').filter({ hasText: deployment.name }).getByRole('button', { name: /回\s*滚/ }).click()
  await page.getByRole('button', { name: /确\s*认/ }).click()
  await expect(notices(page)).not.toContainText('SSH 实例已回滚到上一版本')
  await expect(notices(page)).not.toContainText('全部成功')
  await expect(notices(page)).toContainText(/失败|待核实|部分/)
})

for (const pendingApproval of [true, false]) {
  test(`节点详情单节点卸载${pendingApproval ? '待审批' : '已提交'}不报成功`, async ({ page }) => {
    await page.goto(`${server.baseURL}/nodes/agent`)
    await page.route(actionURL, route => {
      expect(route.request().postDataJSON()).toEqual({ action: 'uninstall', node_ids: ['agent'], remove_volumes: false })
      if (pendingApproval) return route.fulfill({ status: 202, json: { approval_required: true, id: 'approval-2', status: 'pending' } })
      return route.fulfill({ json: { action: 'uninstall', results: [pending] } })
    })
    await uninstall(page, true)
    if (pendingApproval) await expect(notices(page)).toContainText('等待另一位')
    else await expect(taskLink(page)).toContainText('已提交')
    await expect(notices(page)).not.toContainText('卸载成功')
  })
}
