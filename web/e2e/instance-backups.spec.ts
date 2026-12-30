import { expect, test, type Page } from '@playwright/test'
import { useOpsxServer } from './server'

const server = useOpsxServer()
const source = { deployment_id: 'dep-1', node_id: 'node-1', package_id: 'postgres-16.6.0-1', database: 'orders' }
const candidate = { ...source, name: 'pg-demo' }
const mysql = { deployment_id: 'dep-2', node_id: 'node-2', package_id: 'mysql-8.0.40-1', database: 'Orders' }
const mysqlCandidate = { ...mysql, name: 'mysql-demo' }
const redis = { deployment_id: 'dep-3', node_id: 'node-3', package_id: 'redis-7.4.2-1', database: 'all' }
const redisCandidate = { ...redis, name: 'redis-demo' }
const schedule = {
  id: 'daily', ...source, deployment: candidate.name, every_seconds: 3600, keep: 7, verify: true,
  dest_kind: 'local', dest_path: 'instance-backups', dest_endpoint: '', same_disk_ack: true,
}
const mysqlSchedule = { ...schedule, ...mysql, id: 'hourly-mysql', deployment: mysqlCandidate.name }
const redisSchedule = { ...schedule, ...redis, id: 'hourly-redis', deployment: redisCandidate.name }
const backup = {
  ...source, id: 'archive-1', schedule_id: 'daily', kind: 'postgres_custom', size_bytes: 4096,
  storage_format: 'sealed_v1', stored_bytes: 4176, stored_sha256: 'b'.repeat(64),
  dest_kind: 'local', path: 'archive-1.opsxbk', sha256: 'f'.repeat(64), created_at: '2026-12-01T12:00:00Z',
}
const legacy = {
  id: 'old-json', schedule_id: 'daily', kind: 'metadata', size_bytes: 12, dest_kind: 'local',
  storage_format: 'plain_v0', stored_bytes: 0, stored_sha256: '',
  path: 'old.json', sha256: 'a'.repeat(64), created_at: backup.created_at,
}
const mysqlBackup = {
  ...backup, ...mysql, id: 'archive-2', schedule_id: mysqlSchedule.id, kind: 'mysql_sql', path: 'archive-2.opsxbk',
}

const redisBackup = {
  ...backup, ...redis, id: 'archive-3', schedule_id: redisSchedule.id, kind: 'redis_rdb', path: 'archive-3.opsxbk',
}
const redisRestoreURL = '**/instance-backups/archive-3/restore'
const redisRunURL = '**/instance-backups/schedules/hourly-redis/run'
const redisResult = { id: redisBackup.id, restored: true, target_instance: 'drill-01', container: 'opsx-redis-restore-drill-01' }

const appSources = ['bind', 'volume'].map(storage => ({
  deployment_id: `dep-${storage}`, node_id: 'node-4', package_id: 'nginx-1.27.3-1',
  database: `nginx_${storage}`, name: `site-${storage}`,
}))
const appSchedules = appSources.map(site => ({ ...schedule, ...site, id: `hourly-${site.name}`, deployment: site.name }))
const appBackups = appSources.map((site, i) => ({
  ...backup, ...site, id: `archive-${site.name}`, schedule_id: appSchedules[i].id, kind: 'app_tar', path: `${site.name}.opsxbk`,
}))
const [bindBackup, volumeBackup] = appBackups
const appRunURL = `**/instance-backups/schedules/${bindBackup.schedule_id}/run`
const appRestoreURL = `**/instance-backups/${volumeBackup.id}/restore`
const directory = '/var/lib/opsx-app-restores/demo-a'
const appResult = { id: bindBackup.id, restored: true, target_copy: 'demo-a', storage: 'bind', directory }
const volumeResult = { ...appResult, id: volumeBackup.id, storage: 'volume', volume: 'opsx-app-restore-demo-a' }

test.beforeEach(async ({ page }) => {
  await page.route('**/api/v1/**', async route => {
    const path = new URL(route.request().url()).pathname.replace('/api/v1/', '')
    if (path === 'nodes' || path === 'deployments') {
      return route.fulfill({ status: 403, json: { error: 'forbidden' } })
    }
    const responses: Record<string, unknown> = {
      'auth/me': { username: 'tester', role: 'ops', scope: { groups: ['stage'], envs: ['stage'] } },
      settings: { settings: { ui_mode: 'full' } },
      'instance-backups/sources': { sources: [candidate, mysqlCandidate, redisCandidate, ...appSources] },
      'instance-backups/schedules': { schedules: [schedule, mysqlSchedule, redisSchedule, ...appSchedules], scheduler_paused: false },
      'instance-backups/schedules/hourly-mysql/run': { backup: mysqlBackup },
      'instance-backups/schedules/hourly-redis/run': { backup: redisBackup },
      'instance-backups': { backups: [legacy, backup, mysqlBackup, redisBackup, ...appBackups] },
      'instance-backups/old-json/verify': { id: legacy.id, verified: true },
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
  await expect(page.locator('.ant-select-item-option')).toHaveCount(5)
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
  const action = appBackups.some(b => b.id === id) ? '恢复到隔离副本' : id === redisBackup.id ? '恢复到隔离实例' : '恢复到新库'
  await row.getByRole('button', { name: action }).click()
  return page.getByRole('dialog')
}

test('维护期间可手动备份，按记录区分历史明文、密文和未知格式', async ({ page }) => {
  const notice = page.getByText('已暂停自动备份和清理，仍可手动执行')
  await expect(page.getByRole('tab', { name: /备份计划（5）/ })).toBeVisible()
  await expect(notice).toBeHidden()
  const plain = { ...backup, id: 'old-pg', path: 'old.dump', storage_format: 'plain_v0', stored_bytes: 0, stored_sha256: '' }
  const unknown = { ...backup, id: 'future-pg', path: 'future.opsxbk', storage_format: 'future' }
  await page.route('**/instance-backups/schedules', route => route.fulfill({ json: { schedules: [schedule], scheduler_paused: true } }))
  await page.route('**/api/v1/instance-backups', route => route.fulfill({ json: { backups: [plain, backup, unknown] } }))
  await page.reload()
  await expect(notice).toBeVisible()
  await expect(page.getByRole('button', { name: '立即备份' })).toBeEnabled()
  await page.getByRole('tab', { name: /备份记录/ }).click()
  const row = (id: string) => page.getByRole('row').filter({ hasText: id })
  await expect(row(plain.id)).toContainText('历史明文')
  await expect(row(plain.id)).not.toContainText('已加密')
  await expect(row(plain.id).getByRole('button', { name: '恢复到新库' })).toBeEnabled()
  for (const text of ['已加密', '原文 4,096 B', '密文 4,176 B', backup.sha256.slice(0, 14), backup.stored_sha256.slice(0, 14)]) {
    await expect(row(backup.id)).toContainText(text)
  }
  await expect(row(unknown.id)).toContainText('未知格式')
  await expect(row(unknown.id).getByRole('button', { name: /恢复/ })).toHaveCount(0)
  await expect(row(unknown.id).getByRole('button', { name: '校验完整性' })).toBeDisabled()
})

test('旧 JSON 仅校验，业务归档可查看来源、大小和校验结果', async ({ page }) => {
  await page.getByRole('tab', { name: /备份记录/ }).click()
  const legacyRow = page.getByRole('row').filter({ hasText: legacy.id })
  await expect(legacyRow).toContainText('部署元数据')
  await expect(legacyRow).not.toContainText(/已加密|历史明文/)
  await expect(legacyRow.getByRole('button', { name: /恢复/ })).toHaveCount(0)
  await legacyRow.getByRole('button', { name: '校验完整性' }).click()
  await expect(legacyRow).toContainText('校验通过')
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
  await expect(dialog).toContainText('主密钥')
  await expect(dialog).toContainText('离线托管')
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
  await expect(page.getByRole('row').filter({ hasText: bindBackup.schedule_id }).getByRole('button', { name: '立即备份' })).toBeDisabled()
  await page.getByRole('tab', { name: /备份记录/ }).click()
  await expect(page.getByRole('row').filter({ hasText: backup.id })).toContainText('PostgreSQL 数据')
  await expect(page.getByRole('row').filter({ hasText: volumeBackup.id })).toContainText('Nginx 站点文件')
  await expect(page.getByRole('button', { name: /恢复到/ })).toHaveCount(0)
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

test('三种引擎同屏，Redis 计划覆盖全部逻辑库', async ({ page }) => {
  const row = page.getByRole('row').filter({ hasText: redisSchedule.id })
  await expect(row).toContainText('Redis 全部逻辑库')
  await row.getByRole('button', { name: '立即备份' }).click()
  await expect(page.getByText(/Redis 备份完成.*archive-3/)).toBeVisible()
  await page.getByRole('button', { name: '新建备份计划' }).click()
  const dialog = page.getByRole('dialog')
  await dialog.getByLabel('关联部署').press('ArrowDown')
  const options = page.locator('.ant-select-item-option')
  for (const engine of ['PostgreSQL 16', 'MySQL 8', 'Redis 7.4']) {
    await expect(options.filter({ hasText: engine })).toHaveCount(1)
  }
  await options.filter({ hasText: 'Redis 全部逻辑库' }).click()
  for (const hint of ['加密保存', '内存', '磁盘']) await expect(dialog).toContainText(hint)
})

for (const [engine, archive, runURL] of [['Redis', redisBackup, redisRunURL], ['Nginx', bindBackup, appRunURL]] as const) {
  test(`${engine} 备份完成时刷新当前筛选，忽略迟到的旧记录`, async ({ page }) => {
    await checkBackupFilter(page, engine, archive, runURL)
  })
}

async function checkBackupFilter(page: Page, engine: string, archive: typeof backup, runURL: string) {
  let finishRun!: () => void
  let finishOld!: () => void
  const running = new Promise<void>(resolve => { finishRun = resolve })
  const slowList = new Promise<void>(resolve => { finishOld = resolve })
  const filters: (string | null)[] = []
  await page.route(runURL, async route => {
    await running
    await route.fulfill({ status: 201, json: { backup: archive } })
  })
  await expect(page.getByRole('tab', { name: /备份记录（6）/ })).toBeVisible()
  await page.route(url => url.pathname === '/api/v1/instance-backups', async route => {
    const filter = new URL(route.request().url()).searchParams.get('schedule_id')
    filters.push(filter)
    if (filter === schedule.id) await slowList
    await route.fulfill({ json: { backups: [filter === mysqlSchedule.id ? mysqlBackup : backup] } })
  })
  try {
    await page.getByRole('row').filter({ hasText: archive.schedule_id }).getByRole('button', { name: '立即备份' }).click()
    await page.getByRole('tab', { name: /备份记录/ }).click()
    for (const option of [schedule, mysqlSchedule]) {
      await page.getByRole('combobox').press('ArrowDown')
      await page.locator('.ant-select-item-option').filter({ hasText: option.id }).click()
      await expect.poll(() => filters).toContain(option.id)
    }
    await expect(page.getByRole('tab', { name: /备份记录（1）/ })).toBeVisible()
    finishRun()
    await expect(page.getByText(new RegExp(`${engine}.*备份完成.*${archive.id}`))).toBeVisible()
    await expect.poll(() => filters.length).toBe(3)
    expect(filters).toEqual([schedule.id, mysqlSchedule.id, mysqlSchedule.id])
    const oldResponse = page.waitForResponse('**/instance-backups?schedule_id=daily')
    finishOld()
    await (await oldResponse).finished()
    await page.getByRole('tab', { name: /备份计划/ }).click()
    await page.getByRole('tab', { name: /备份记录/ }).click()
    await expect(page.getByRole('row').filter({ hasText: mysqlBackup.id })).toBeVisible()
    await expect(page.getByRole('row').filter({ hasText: backup.id })).toHaveCount(0)
  } finally {
    finishRun()
    finishOld()
  }
}

test('Redis 恢复到隔离实例，改名需重新审批，确认后仅提交对应批准', async ({ page }) => {
  const requests: unknown[] = []
  await page.route(redisRestoreURL, async route => {
    const approval = route.request().headers()['x-approval-id']
    requests.push([route.request().postDataJSON(), approval])
    if (approval) return route.fulfill({ json: redisResult })
    await route.fulfill({ status: 202, json: {
      approval_required: true, id: requests.length === 1 ? 'first' : 'second', status: 'pending',
    } })
  })
  const dialog = await openRestore(page, redisBackup.id)
  const row = page.getByRole('row').filter({ hasText: redisBackup.id })
  for (const value of ['Redis RDB', 'Redis 全部逻辑库', '控制面本地']) await expect(row).toContainText(value)
  const target = dialog.getByLabel('隔离实例短名')
  const apply = dialog.getByRole('button', { name: '申请恢复' })
  for (const value of ['1bad', 'A', 'bad_name', 'a'.repeat(33)]) {
    await target.fill(value)
    await expect(apply).toBeDisabled()
  }
  await target.fill('a'.repeat(32))
  await apply.click()
  await expect(dialog).toContainText('等待审批')
  await dialog.getByRole('button', { name: /关\s*闭/ }).click()
  await openRestore(page, redisBackup.id)
  await expect(dialog).toContainText('first')
  await target.fill(redisResult.target_instance)
  await expect(dialog).not.toContainText('first')
  for (const hint of [redisResult.container, redis.node_id, '保护性备份', '自然过期', '不对外', '人工清理']) {
    await expect(dialog).toContainText(hint)
  }
  await apply.click()
  await expect(dialog).toContainText('second')
  await dialog.getByRole('button', { name: '确认执行恢复' }).click()
  await expect(page.getByText(/恢复成功.*opsx-redis-restore-drill-01/)).toBeVisible()
  expect(requests).toEqual([
    [{ target_instance: 'a'.repeat(32) }, undefined],
    [{ target_instance: 'drill-01' }, undefined],
    [{ target_instance: 'drill-01' }, 'second'],
  ])
})

async function startRedisRestore(page: Page) {
  const dialog = await openRestore(page, redisBackup.id)
  await dialog.getByLabel('隔离实例短名').fill(redisResult.target_instance)
  await dialog.getByRole('button', { name: '申请恢复' }).click()
  await dialog.getByRole('button', { name: '确认执行恢复' }).click()
  return dialog
}

const approved = { status: 202, json: { approval_required: true, id: 'approved-id', status: 'approved' } }

test('Redis 校验恢复结果的归档、短名、容器和成功标志', async ({ page }) => {
  const invalid = [{ id: 'other' }, { target_instance: 'other' }, { container: 'other' }, { restored: false }]
  await page.route(redisRestoreURL, route => route.fulfill(route.request().headers()['x-approval-id']
    ? { json: { ...redisResult, ...invalid.shift() } } : approved))
  const dialog = await openRestore(page, redisBackup.id)
  await dialog.getByLabel('隔离实例短名').fill(redisResult.target_instance)
  for (let i = 0; i < 4; i++) {
    await dialog.getByRole('button', { name: '申请恢复' }).click()
    await dialog.getByRole('button', { name: '确认执行恢复' }).click()
    await expect(dialog).toContainText('未确认恢复结果')
    await expect(page.getByText(/恢复成功/)).toHaveCount(0)
  }
  expect(invalid).toHaveLength(0)
})

test('Redis 恢复失败残留检查，断连后不重放', async ({ page }) => {
  let attempts = 0
  await page.route(redisRestoreURL, route => {
    if (!route.request().headers()['x-approval-id']) return route.fulfill(approved)
    if (++attempts === 1) return route.fulfill({ status: 400, json: { error: 'AOF 转换失败' } })
    return route.abort('connectionreset')
  })
  const dialog = await startRedisRestore(page)
  for (const hint of ['AOF 转换失败', '暂停重试', '临时容器', '目录', '残留', '保留现场']) {
    await expect(dialog).toContainText(hint)
  }
  await dialog.getByRole('button', { name: '申请恢复' }).click()
  await dialog.getByRole('button', { name: '确认执行恢复' }).click()
  for (const hint of ['连接中断', '任务', '审计', '容器']) await expect(dialog).toContainText(hint)
  await expect(page.getByText(/恢复成功/)).toHaveCount(0)
  expect(attempts).toBe(2)
})

test('Redis 手动备份和恢复超过 30 秒仍等待且可取消', async ({ page }) => {
  test.setTimeout(60_000)
  let release!: () => void
  const waiting = new Promise<void>(resolve => { release = resolve })
  let requests = 0
  await page.route(redisRunURL, async route => {
    requests++
    await waiting
    await route.fulfill({ json: { backup: redisBackup } })
  })
  await page.route(redisRestoreURL, async route => {
    if (!route.request().headers()['x-approval-id']) return route.fulfill(approved)
    requests++
    await waiting
    await route.fulfill({ json: redisResult })
  })
  try {
    const run = page.getByRole('row').filter({ hasText: redisSchedule.id }).getByRole('button', { name: '立即备份' })
    await run.click()
    await expect(run).toBeDisabled()
    const dialog = await startRedisRestore(page)
    await expect.poll(() => requests).toBe(2)
    // The browser's native XHR timeout uses real time even with a mocked page clock.
    await page.waitForTimeout(31_000)
    await expect(dialog).toContainText('正在执行恢复')
    await expect(dialog.getByLabel('隔离实例短名')).toBeDisabled()
    await expect(dialog.getByRole('button', { name: '确认执行恢复' })).toBeDisabled()
    await dialog.getByRole('button', { name: '取消恢复' }).click()
    await expect(dialog).toContainText('已取消')
    await dialog.getByRole('button', { name: /关\s*闭/ }).click()
    await page.getByRole('tab', { name: /备份计划/ }).click()
    await page.getByRole('button', { name: '取消备份' }).click()
    await expect(page.getByText(/已取消.*任务.*审计.*容器/)).toBeVisible()
    await expect(run).toBeEnabled()
    expect(requests).toBe(2)
  } finally {
    release()
  }
})

test('四类来源同屏，Nginx 计划显示两种范围、停写和容量风险', async ({ page }) => {
  for (const [i, mode] of ['站点目录', '站点命名卷'].entries()) {
    const row = page.getByRole('row').filter({ hasText: appSchedules[i].id })
    await expect(row).toContainText(mode)
    await expect(row).not.toContainText(appSources[i].database)
  }
  await page.getByRole('button', { name: '新建备份计划' }).click()
  const dialog = page.getByRole('dialog')
  await dialog.getByLabel('关联部署').press('ArrowDown')
  const options = page.locator('.ant-select-item-option')
  for (const label of ['PostgreSQL 16', 'MySQL 8', 'Redis 7.4', '站点目录', '站点命名卷']) {
    await expect(options.filter({ hasText: label })).toHaveCount(1)
  }
  await options.filter({ hasText: '站点命名卷' }).click()
  for (const hint of ['shared/default.conf', 'HTML', '停写', '256 MiB', '加密保存', '同盘']) {
    await expect(dialog).toContainText(hint)
  }
})

for (const result of [appResult, volumeResult]) {
  test(`Nginx ${result.storage} 预览原模式，改名重新申请，批准后显式恢复`, async ({ page }) => {
    const requests: unknown[] = []
    await page.route(`**/instance-backups/${result.id}/restore`, route => {
      const approval = route.request().headers()['x-approval-id']
      requests.push([route.request().postDataJSON(), approval])
      if (approval) return route.fulfill({ json: result })
      return route.fulfill({ status: 202, json: {
        approval_required: true, operation: 'instance.restore', id: requests.length === 1 ? 'first' : 'second',
        status: requests.length === 1 ? 'pending' : 'approved',
      } })
    })
    const dialog = await openRestore(page, result.id)
    const mode = result.storage === 'bind' ? '站点目录' : '站点命名卷'
    const row = page.getByRole('row').filter({ hasText: result.id })
    for (const hint of [mode, 'Nginx 站点文件', '控制面本地']) await expect(row).toContainText(hint)
    await expect(dialog.getByRole('textbox')).toHaveCount(1)
    await expect(dialog.getByRole('combobox')).toHaveCount(0)
    const target = dialog.getByLabel('隔离副本短名')
    const apply = dialog.getByRole('button', { name: '申请恢复' })
    for (const value of ['../demo', '0demo', 'DEMO', 'a_b', 'a'.repeat(33)]) {
      await target.fill(value)
      await expect(apply).toBeDisabled()
    }
    await target.fill('a'.repeat(32))
    await apply.click()
    await expect(dialog).toContainText('等待审批')
    await dialog.getByRole('button', { name: /关\s*闭/ }).click()
    await openRestore(page, result.id)
    await expect(dialog).toContainText('first')
    await target.fill('demo-a')
    await expect(dialog).not.toContainText('first')
    for (const hint of [mode, result.id, directory + '/config/default.conf', '保护性备份', '切流', '停写']) {
      await expect(dialog).toContainText(hint)
    }
    if (result.storage === 'bind') {
      await expect(dialog).toContainText(directory + '/html')
      await expect(dialog).not.toContainText('opsx-app-restore-')
    } else {
      await expect(dialog).toContainText(volumeResult.volume)
      await expect(dialog).not.toContainText(directory + '/html')
    }
    await apply.click()
    await expect(dialog).toContainText('second')
    await expect(dialog).toContainText('审批已通过')
    expect(requests).toHaveLength(2)
    await dialog.getByRole('button', { name: '确认执行恢复' }).click()
    await expect(page.getByText(/恢复成功.*demo-a/)).toBeVisible()
    expect(requests).toEqual([
      [{ target_copy: 'a'.repeat(32) }, undefined], [{ target_copy: 'demo-a' }, undefined],
      [{ target_copy: 'demo-a' }, 'second'],
    ])
  })

  test(`Nginx ${result.storage} 卷名、目录或恢复信息错误不报成功`, async ({ page }) => {
    const invalid = [
      { id: 'other' }, { target_copy: 'other' }, { restored: false }, { directory: '/other' },
      { storage: result.storage === 'bind' ? 'volume' : 'bind' }, { volume: 'other' },
      { volume: result.storage === 'volume' ? undefined : '' },
    ]
    await page.route(`**/instance-backups/${result.id}/restore`, route => route.fulfill(route.request().headers()['x-approval-id']
      ? { json: { ...result, ...invalid.shift() } } : appApproved))
    const dialog = await openRestore(page, result.id)
    await dialog.getByLabel('隔离副本短名').fill('demo-a')
    for (let i = invalid.length; i > 0; i--) {
      await dialog.getByRole('button', { name: '申请恢复' }).click()
      await dialog.getByRole('button', { name: '确认执行恢复' }).click()
      await expect(dialog).toContainText('未确认恢复结果')
      await expect(page.getByText(/恢复成功/)).toHaveCount(0)
    }
    expect(invalid).toHaveLength(0)
  })
}

const appApproved = { status: 202, json: { ...approved.json, operation: 'instance.restore' } }

for (const [reason, response] of [
  ['缺少审批 ID', { status: 202, json: { ...appApproved.json, id: undefined } }],
  ['审批操作不符', { status: 202, json: { ...appApproved.json, operation: 'instance.deploy' } }],
  ['申请阶段提前返回 200', { status: 200, json: volumeResult }],
] as const) {
  test(`Nginx ${reason}时不进入执行或成功状态`, async ({ page }) => {
    const approvals: (string | undefined)[] = []
    await page.route(appRestoreURL, route => {
      approvals.push(route.request().headers()['x-approval-id'])
      return route.fulfill(response)
    })
    const dialog = await openRestore(page, volumeBackup.id)
    await dialog.getByLabel('隔离副本短名').fill('demo-a')
    await dialog.getByRole('button', { name: '申请恢复' }).click()
    await expect(dialog).toContainText('未确认恢复结果')
    await expect(dialog.getByRole('button', { name: '确认执行恢复' })).toHaveCount(0)
    await expect(page.getByText(/恢复成功/)).toHaveCount(0)
    expect(approvals).toEqual([undefined])
  })
}

async function startAppRestore(page: Page) {
  const dialog = await openRestore(page, volumeBackup.id)
  await dialog.getByLabel('隔离副本短名').fill('demo-a')
  await dialog.getByRole('button', { name: '申请恢复' }).click()
  await dialog.getByRole('button', { name: '确认执行恢复' }).click()
  return dialog
}

test('Nginx 失败核查目录和卷，断连不重放', async ({ page }) => {
  let attempts = 0
  await page.route(appRestoreURL, route => {
    if (!route.request().headers()['x-approval-id']) return route.fulfill(appApproved)
    if (++attempts === 1) return route.fulfill({ status: 400, json: { error: '卷已存在' } })
    return route.abort('connectionreset')
  })
  const dialog = await startAppRestore(page)
  for (const hint of ['卷已存在', '任务', '审计', '暂停重试', '残留', '保留现场', directory, volumeResult.volume]) {
    await expect(dialog).toContainText(hint)
  }
  await dialog.getByRole('button', { name: '申请恢复' }).click()
  await dialog.getByRole('button', { name: '确认执行恢复' }).click()
  await expect(dialog).toContainText('连接中断')
  await expect(dialog).toContainText('结果未知')
  await expect(page.getByText(/恢复成功/)).toHaveCount(0)
  expect(attempts).toBe(2)
})

test('Nginx 长任务取消后不重放备份和恢复', async ({ page }) => {
  test.setTimeout(60_000)
  let release!: () => void
  const waiting = new Promise<void>(resolve => { release = resolve })
  let requests = 0
  await page.route(appRunURL, async route => {
    requests++
    await waiting
    await route.fulfill({ status: 201, json: { backup: bindBackup } })
  })
  await page.route(appRestoreURL, async route => {
    if (!route.request().headers()['x-approval-id']) return route.fulfill(appApproved)
    requests++
    await waiting
    await route.fulfill({ json: volumeResult })
  })
  try {
    const run = page.getByRole('row').filter({ hasText: bindBackup.schedule_id }).getByRole('button', { name: '立即备份' })
    await run.click()
    const dialog = await startAppRestore(page)
    await expect.poll(() => requests).toBe(2)
    await page.waitForTimeout(31_000)
    await expect(dialog).toContainText('正在执行恢复')
    await expect(dialog.getByLabel('隔离副本短名')).toBeDisabled()
    await expect(dialog.getByRole('button', { name: '确认执行恢复' })).toBeDisabled()
    await dialog.getByRole('button', { name: '取消恢复' }).click()
    await expect(dialog).toContainText('已取消')
    await dialog.getByRole('button', { name: /关\s*闭/ }).click()
    await page.getByRole('tab', { name: /备份计划/ }).click()
    await page.getByRole('button', { name: '取消备份' }).click()
    await expect(page.getByText(/已取消.*任务.*审计/)).toBeVisible()
    await expect(run).toBeEnabled()
    expect(requests).toBe(2)
  } finally {
    release()
  }
})
