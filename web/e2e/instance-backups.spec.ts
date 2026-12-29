import { expect, test, type Page } from '@playwright/test'
import { useOpsxServer } from './server'

const server = useOpsxServer()
const source = { deployment_id: 'dep-1', node_id: 'node-1', package_id: 'postgres-16.6.0-1', database: 'orders' }
const deployment = {
  id: source.deployment_id, name: 'pg-demo', package_id: source.package_id, runtime: 'compose',
  targets: { nodes: [source.node_id] }, nodes: [{ node_id: source.node_id, status: 'running' }],
  values: { database: source.database }, replicas: 1,
}
const backup = {
  ...source, id: 'archive-1', schedule_id: 'daily', kind: 'postgres_custom', size_bytes: 4096,
  dest_kind: 'local', path: 'archive-1.dump', sha256: 'f'.repeat(64), created_at: '2026-12-01T12:00:00Z',
}
const legacy = {
  id: 'old-json', schedule_id: 'daily', kind: 'metadata', size_bytes: 12, dest_kind: 'local',
  path: 'old.json', sha256: 'a'.repeat(64), created_at: backup.created_at,
}

test.beforeEach(async ({ page }) => {
  await page.route('**/api/v1/**', async route => {
    const path = new URL(route.request().url()).pathname.replace('/api/v1/', '')
    const responses: Record<string, unknown> = {
      'auth/me': { username: 'tester', role: 'admin' },
      settings: { settings: { ui_mode: 'full' } },
      nodes: { nodes: [{ id: source.node_id, access_mode: 'ssh',
        ssh: { credential_mode: 'stored', has_credential: true, host_key_fp: 'confirmed' } }] },
      deployments: { deployments: [
        { ...deployment, id: 'dep-2', name: 'stopped', nodes: [{ node_id: source.node_id, status: 'failed' }] },
        { ...deployment, id: 'dep-3', name: 'hidden', targets: { nodes: ['other'] }, nodes: [{ node_id: 'other', status: 'running' }] },
        { ...deployment, id: 'dep-4', name: 'mysql', package_id: 'mysql-8' },
        deployment,
      ] },
      'instance-backups/schedules': { schedules: [] },
      'instance-backups': { backups: [legacy, backup] },
      'instance-backups/archive-1/verify': { id: backup.id, verified: true },
    }
    await route.fulfill({ json: responses[path] ?? {} })
  })
  await page.goto(`${server.baseURL}/instance-backups`)
})

test('计划只列出授权的单节点运行实例，按部署 ID 保存到固定目录', async ({ page }) => {
  let saved: unknown
  await page.route('**/instance-backups/schedules', async route => {
    if (route.request().method() !== 'POST') return route.fallback()
    saved = route.request().postDataJSON()
    await route.fulfill({ status: 201, json: { schedule: saved } })
  })
  await page.getByRole('button', { name: '新建备份计划' }).click()
  const dialog = page.getByRole('dialog')
  await dialog.getByLabel('计划 ID').fill('hourly')
  await dialog.getByLabel('关联部署').press('ArrowDown')
  await expect(page.locator('.ant-select-item-option')).toHaveCount(1)
  await page.locator('.ant-select-item-option').filter({ hasText: 'pg-demo' }).click()
  await expect(dialog).toContainText('instance-backups')
  await dialog.getByRole('button', { name: /保\s*存/ }).click()
  await expect(dialog.getByText('请确认同盘风险')).toBeVisible()
  expect(saved).toBeUndefined()
  await dialog.getByRole('checkbox', { name: /同盘/ }).check()
  await dialog.getByRole('button', { name: /保\s*存/ }).click()
  await expect(dialog).toBeHidden()
  expect(saved).toEqual({
    id: 'hourly', deployment: 'dep-1', every_seconds: 3600, keep: 7, verify: true,
    dest_kind: 'local', dest_path: 'instance-backups', dest_endpoint: '', same_disk_ack: true,
  })
})

async function openRestore(page: Page) {
  await page.getByRole('tab', { name: /备份记录/ }).click()
  const row = page.getByRole('row').filter({ hasText: backup.id })
  await row.getByRole('button', { name: '恢复到新库' }).click()
  return page.getByRole('dialog')
}

test('旧元数据只能校验，业务归档可查看来源、大小和校验结果', async ({ page }) => {
  await page.getByRole('tab', { name: /备份记录/ }).click()
  const legacyRow = page.getByRole('row').filter({ hasText: legacy.id })
  await expect(legacyRow).toContainText('部署元数据')
  await expect(legacyRow.getByRole('button', { name: '恢复到新库' })).toHaveCount(0)
  const row = page.getByRole('row').filter({ hasText: backup.id })
  for (const value of ['PostgreSQL 数据', source.node_id, source.database, '4,096 B']) {
    await expect(row).toContainText(value)
  }
  await row.getByRole('button', { name: '校验完整性' }).click()
  await expect(row).toContainText('校验通过')
})

test('恢复绑定新库，等待审批保留输入，改名后重新申请且仅批准后执行', async ({ page }) => {
  const requests: unknown[] = []
  await page.route('**/instance-backups/archive-1/restore', async route => {
    const approval = route.request().headers()['x-approval-id']
    requests.push([route.request().postDataJSON(), approval])
    if (approval) return route.fulfill({ json: { id: backup.id, restored: true, target_database: 'copy_b' } })
    await route.fulfill({ status: 202, json: {
      approval_required: true, id: requests.length === 1 ? 'first' : 'second',
      status: requests.length > 2 ? 'approved' : 'pending',
    } })
  })
  const dialog = await openRestore(page)
  for (const text of [source.node_id, source.database, '保护性备份']) await expect(dialog).toContainText(text)
  const target = dialog.getByLabel('新库名')
  await target.fill(source.database)
  await expect(dialog.getByRole('button', { name: '申请恢复' })).toBeDisabled()
  await target.fill('copy_a')
  await dialog.getByRole('button', { name: '申请恢复' }).click()
  await expect(page.getByText('等待审批', { exact: true })).toBeVisible()
  await expect(page.getByText(/恢复成功/)).toHaveCount(0)
  await expect(target).toHaveValue('copy_a')
  await dialog.getByRole('button', { name: /关\s*闭/ }).click()
  await expect(dialog).toBeHidden()
  await openRestore(page)
  await expect(target).toHaveValue('copy_a')
  await expect(dialog).toContainText('first')
  await target.fill('copy_b')
  await expect(page.getByText('等待审批', { exact: true })).toHaveCount(0)
  await dialog.getByRole('button', { name: '申请恢复' }).click()
  await expect(dialog).toContainText('second')
  await dialog.getByRole('button', { name: '确认执行恢复' }).click()
  await expect(page.getByText('恢复成功，已创建新库 copy_b')).toBeVisible()
  expect(requests).toEqual([
    [{ target_database: 'copy_a' }, undefined], [{ target_database: 'copy_b' }, undefined],
    [{ target_database: 'copy_b' }, undefined], [{ target_database: 'copy_b' }, 'second'],
  ])
})

test('保护失败和不完整响应均不显示成功', async ({ page }) => {
  let attempt = 0
  await page.route('**/instance-backups/archive-1/restore', route => {
    if (++attempt === 1) return route.fulfill({ status: 400, json: { error: '保护性备份失败，请检查磁盘空间' } })
    return route.fulfill({ status: 202, json: {} })
  })
  const dialog = await openRestore(page)
  await dialog.getByLabel('新库名').fill('copy')
  await dialog.getByRole('button', { name: '申请恢复' }).click()
  await expect(dialog).toContainText('保护性备份失败，请检查磁盘空间')
  await dialog.getByRole('button', { name: '申请恢复' }).click()
  await expect(dialog).toContainText('未确认恢复结果')
  await expect(page.getByText(/恢复成功/)).toHaveCount(0)
})

test('只读用户可以查看归档，无法备份或恢复', async ({ page }) => {
  await page.route('**/auth/me', route => route.fulfill({ json: { username: 'viewer', role: 'readonly' } }))
  await page.reload()
  await expect(page.getByRole('button', { name: '新建备份计划' })).toBeDisabled()
  await page.getByRole('tab', { name: /备份记录/ }).click()
  await expect(page.getByRole('row').filter({ hasText: backup.id })).toContainText('PostgreSQL 数据')
  await expect(page.getByRole('button', { name: '恢复到新库' })).toHaveCount(0)
})

test('旧计划须重新指定部署，不能自动选择同名实例', async ({ page }) => {
  const schedule = {
    id: 'old-plan', deployment: deployment.name, deployment_id: '', every_seconds: 60, keep: 1,
    dest_kind: 'local', dest_path: 'old-path', same_disk_ack: true,
  }
  await page.route('**/instance-backups/schedules', route => route.fulfill({ json: { schedules: [schedule] } }))
  await page.reload()
  const row = page.getByRole('row').filter({ hasText: schedule.id })
  await expect(row.getByRole('button', { name: '立即备份' })).toBeDisabled()
  await row.getByRole('button', { name: /编\s*辑/ }).click()
  const dialog = page.getByRole('dialog')
  await expect(dialog.getByRole('checkbox', { name: /同盘/ })).not.toBeChecked()
  await dialog.getByRole('button', { name: /保\s*存/ }).click()
  await expect(dialog.getByText('请选择部署', { exact: true })).toBeVisible()
})
