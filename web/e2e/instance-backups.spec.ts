import { expect, test, type Page } from '@playwright/test'
import { useOpsxServer } from './server'

const server = useOpsxServer()
const source = { deployment_id: 'dep-1', node_id: 'node-1', package_id: 'postgres-16.6.0-1', database: 'orders' }
const candidate = { ...source, name: 'pg-demo' }
const mysql = { deployment_id: 'dep-2', node_id: 'node-2', package_id: 'mysql-8.0.40-1', database: 'Orders' }
const mysqlCandidate = { ...mysql, name: 'mysql-demo' }
const schedule = {
  id: 'daily', ...source, deployment: candidate.name, every_seconds: 3600, keep: 7, verify: true,
  dest_kind: 'local', dest_path: 'instance-backups', dest_endpoint: '', same_disk_ack: true,
}
const mysqlSchedule = { ...schedule, ...mysql, id: 'hourly-mysql', deployment: mysqlCandidate.name }
const backup = {
  ...source, id: 'archive-1', schedule_id: 'daily', kind: 'postgres_custom', size_bytes: 4096,
  dest_kind: 'local', path: 'archive-1.dump', sha256: 'f'.repeat(64), created_at: '2026-12-01T12:00:00Z',
}
const legacy = {
  id: 'old-json', schedule_id: 'daily', kind: 'metadata', size_bytes: 12, dest_kind: 'local',
  path: 'old.json', sha256: 'a'.repeat(64), created_at: backup.created_at,
}
const mysqlBackup = {
  ...backup, ...mysql, id: 'archive-2', schedule_id: mysqlSchedule.id, kind: 'mysql_sql', path: 'archive-2.sql',
}

test.beforeEach(async ({ page }) => {
  await page.route('**/api/v1/**', async route => {
    const path = new URL(route.request().url()).pathname.replace('/api/v1/', '')
    if (path === 'nodes' || path === 'deployments') {
      return route.fulfill({ status: 403, json: { error: 'forbidden' } })
    }
    const responses: Record<string, unknown> = {
      'auth/me': { username: 'tester', role: 'ops', scope: { groups: ['stage'], envs: ['stage'] } },
      settings: { settings: { ui_mode: 'full' } },
      'instance-backups/sources': { sources: [candidate, mysqlCandidate] },
      'instance-backups/schedules': { schedules: [schedule, mysqlSchedule] },
      'instance-backups/schedules/hourly-mysql/run': { backup: mysqlBackup },
      'instance-backups': { backups: [legacy, backup, mysqlBackup] },
      'instance-backups/archive-1/verify': { id: backup.id, verified: true },
    }
    await route.fulfill({ json: responses[path] ?? {} })
  })
  await page.goto(`${server.baseURL}/instance-backups`)
})

test('计划只列出授权的单节点运行实例，按部署 ID 保存到固定目录', async ({ page }) => {
  let saved: Record<string, unknown> | undefined
  await page.route('**/instance-backups/schedules', async route => {
    if (route.request().method() !== 'POST') {
      return route.fulfill({ json: { schedules: saved ? [{ ...saved, ...source }] : [] } })
    }
    saved = route.request().postDataJSON()
    await route.fulfill({ status: 201, json: { schedule: saved } })
  })
  await page.getByRole('button', { name: '新建备份计划' }).click()
  const dialog = page.getByRole('dialog')
  await dialog.getByLabel('计划 ID').fill('hourly')
  await dialog.getByLabel('关联部署').press('ArrowDown')
  await expect(page.locator('.ant-select-item-option')).toHaveCount(2)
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
  await page.getByRole('row').filter({ hasText: 'hourly' }).getByRole('button', { name: /编\s*辑/ }).click()
  await expect(dialog).toContainText(candidate.name)
  await dialog.getByLabel('保留份数').fill('3')
  await dialog.getByRole('button', { name: /保\s*存/ }).click()
  await expect(dialog).toBeHidden()
  expect(saved).toMatchObject({ id: 'hourly', deployment: 'dep-1', keep: 3 })
})

async function openRestore(page: Page, id = backup.id) {
  await page.getByRole('tab', { name: /备份记录/ }).click()
  const row = page.getByRole('row').filter({ hasText: id })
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

test('MySQL 与 PostgreSQL 同屏，按计划选择引擎并显示实际备份结果', async ({ page }) => {
  const row = page.getByRole('row').filter({ hasText: mysqlSchedule.id })
  await expect(row).toContainText('MySQL 8')
  await expect(page.getByRole('row').filter({ hasText: schedule.id })).toContainText('PostgreSQL 16')
  await row.getByRole('button', { name: '立即备份' }).click()
  await expect(page.getByText(/MySQL 备份完成.*archive-2/)).toBeVisible()
  await page.getByRole('button', { name: '新建备份计划' }).click()
  const dialog = page.getByRole('dialog')
  await dialog.getByLabel('关联部署').press('ArrowDown')
  const options = page.locator('.ant-select-item-option')
  await expect(options.filter({ hasText: mysqlCandidate.name })).toContainText('MySQL 8')
  await expect(options.filter({ hasText: candidate.name })).toContainText('PostgreSQL 16')
  await options.filter({ hasText: mysqlCandidate.name }).click()
  await expect(dialog).toContainText('InnoDB')
  await expect(dialog).toContainText('未加密')
})

test('MySQL 系统库不可恢复，归档独立于当前计划，目标名最多 64 字符', async ({ page }) => {
  await page.route('**/instance-backups/schedules', route => route.fulfill({ json: {
    schedules: [{ ...schedule, id: mysqlSchedule.id }],
  } }))
  await page.reload()
  await page.getByRole('tab', { name: /备份记录/ }).click()
  const row = page.getByRole('row').filter({ hasText: mysqlBackup.id })
  await expect(row).toContainText('MySQL 数据')
  await expect(row).toContainText('控制面本地')
  const dialog = await openRestore(page, mysqlBackup.id)
  for (const value of ['MySQL', 'INVOKER', '保护性备份']) await expect(dialog).toContainText(value)
  const submit = dialog.getByRole('button', { name: '申请恢复' })
  const target = dialog.getByLabel('新库名')
  for (const name of ['mysql', 'sys', 'information_schema', 'performance_schema', 'orders', 'Orders', 'a'.repeat(65), '_abc', 'a-b']) {
    await target.fill(name)
    await expect(submit).toBeDisabled()
  }
  for (const name of ['postgres', 'a'.repeat(64)]) {
    await target.fill(name)
    await expect(submit).toBeEnabled()
  }
})

test('MySQL 导入失败显示残留新库和临时账号检查提示', async ({ page }) => {
  await page.route('**/instance-backups/archive-2/restore', route => route.fulfill({
    status: 400, json: { error: 'MySQL 导入失败' },
  }))
  const dialog = await openRestore(page, mysqlBackup.id)
  await dialog.getByLabel('新库名').fill('copy')
  await dialog.getByRole('button', { name: '申请恢复' }).click()
  for (const value of ['MySQL 导入失败', '残留新库', 'opsx_i_', 'opsx_v_']) await expect(dialog).toContainText(value)
  await expect(page.getByText(/恢复成功/)).toHaveCount(0)
})

for (const archive of [backup, mysqlBackup]) {
  test(`${archive.kind} 待批改名需重申，保留输入且仅批准后执行`, async ({ page }) => {
    const requests: unknown[] = []
    await page.route(`**/instance-backups/${archive.id}/restore`, async route => {
      const approval = route.request().headers()['x-approval-id']
      requests.push([route.request().postDataJSON(), approval])
      if (approval) return route.fulfill({ json: { id: archive.id, restored: true, target_database: 'copy_b' } })
      await route.fulfill({ status: 202, json: {
        approval_required: true, id: requests.length === 1 ? 'first' : 'second',
        status: requests.length > 2 ? 'approved' : 'pending',
      } })
    })
    const dialog = await openRestore(page, archive.id)
    for (const text of [archive.node_id, archive.database, '保护性备份']) await expect(dialog).toContainText(text)
    const target = dialog.getByLabel('新库名')
    const forbidden = archive === backup ? ['postgres', 'template0', 'template1', 'a'.repeat(64)] : []
    for (const name of [archive.database, ...forbidden]) {
      await target.fill(name)
      await expect(dialog.getByRole('button', { name: '申请恢复' })).toBeDisabled()
    }
    await target.fill('copy_a')
    await dialog.getByRole('button', { name: '申请恢复' }).click()
    await expect(page.getByText('等待审批', { exact: true })).toBeVisible()
    await expect(page.getByText(/恢复成功/)).toHaveCount(0)
    await expect(target).toHaveValue('copy_a')
    await dialog.getByRole('button', { name: /关\s*闭/ }).click()
    await expect(dialog).toBeHidden()
    await openRestore(page, archive.id)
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
}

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
    id: 'old-plan', deployment: candidate.name, deployment_id: '', every_seconds: 60, keep: 1,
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
