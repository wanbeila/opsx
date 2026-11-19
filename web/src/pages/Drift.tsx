import { useCallback, useEffect, useMemo, useState } from 'react'
import {
  Alert,
  Button,
  Card,
  Checkbox,
  Col,
  Drawer,
  Input,
  Popconfirm,
  Row,
  Select,
  Space,
  Spin,
  Statistic,
  Table,
  Tabs,
  Tag,
  Typography,
  message,
} from 'antd'
import type { TableProps } from 'antd'
import {
  acceptDrift,
  apiErrorMessage,
  checkDriftNow,
  deletePatch,
  getDrift,
  listDeployments,
  listDrift,
  listPatches,
  overwriteDrift,
  type DriftRecord,
  type FilePatchView,
} from '../api/client'
import { TABLE_SCROLL_Y } from '../layout'

const MONO = "'JetBrains Mono Variable', ui-monospace, SFMono-Regular, Menlo, Consolas, monospace"

const statusMeta: Record<string, { label: string; color: string }> = {
  open: { label: 'open · 未处理', color: 'red' },
  accepted: { label: 'accepted · 已接受', color: 'green' },
  overwritten: { label: 'overwritten · 已覆盖', color: 'default' },
}

function shortSHA(v: string): string {
  if (!v) return '—'
  return v.slice(0, 7)
}

function formatTime(v?: string): string {
  if (!v) return '—'
  const d = new Date(v)
  if (Number.isNaN(d.getTime())) return v
  const p = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`
}

type DiffRow = { left: string | null; right: string | null; changed: boolean }

// diffLines marks changed lines with a short LCS. Very long files fall
// back to a side-by-side zip so the drawer stays responsive.
function diffLines(expected: string, actual: string): DiffRow[] {
  const a = expected.replace(/\r\n/g, '\n').split('\n')
  const b = actual.replace(/\r\n/g, '\n').split('\n')
  if (a.length * b.length > 40000) {
    const n = Math.max(a.length, b.length)
    const rows: DiffRow[] = []
    for (let i = 0; i < n; i++) {
      const left = i < a.length ? a[i] : null
      const right = i < b.length ? b[i] : null
      rows.push({ left, right, changed: left !== right })
    }
    return rows
  }
  const dp: number[][] = Array.from({ length: a.length + 1 }, () => Array(b.length + 1).fill(0))
  for (let i = a.length - 1; i >= 0; i--) {
    for (let j = b.length - 1; j >= 0; j--) {
      dp[i][j] = a[i] === b[j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1])
    }
  }
  const rows: DiffRow[] = []
  let i = 0
  let j = 0
  while (i < a.length && j < b.length) {
    if (a[i] === b[j]) {
      rows.push({ left: a[i], right: b[j], changed: false })
      i++
      j++
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      rows.push({ left: a[i], right: null, changed: true })
      i++
    } else {
      rows.push({ left: null, right: b[j], changed: true })
      j++
    }
  }
  while (i < a.length) {
    rows.push({ left: a[i], right: null, changed: true })
    i++
  }
  while (j < b.length) {
    rows.push({ left: null, right: b[j], changed: true })
    j++
  }
  return rows
}

export function FileDiff({ expected, actual }: { expected: string; actual: string }) {
  const rows = useMemo(() => diffLines(expected, actual), [expected, actual])
  const cell = (text: string | null, changed: boolean, side: 'left' | 'right') => {
    const bg = !changed || text === null ? 'transparent' : side === 'left' ? '#fdecec' : '#e9f7ef'
    return (
      <div
        style={{
          display: 'flex',
          gap: 8,
          padding: '1px 8px',
          background: bg,
          minHeight: 20,
          whiteSpace: 'pre',
        }}
      >
        <span style={{ color: '#9ca3af', width: 28, flex: 'none', textAlign: 'right' }}>
          {text === null ? '' : ' '}
        </span>
        <span>{text ?? ''}</span>
      </div>
    )
  }
  return (
    <div
      style={{
        display: 'grid',
        gridTemplateColumns: '1fr 1fr',
        fontFamily: MONO,
        fontSize: 12,
        lineHeight: 1.55,
        border: '1px solid #eef0f3',
        borderRadius: 8,
        overflow: 'auto',
        maxHeight: 420,
      }}
    >
      <div style={{ borderRight: '1px solid #eef0f3' }}>
        <div style={{ padding: '6px 8px', color: '#6b7280', background: '#f7f8fa' }}>期望（重渲染）</div>
        {rows.map((r, idx) => (
          <div key={`l${idx}`}>{cell(r.left, r.changed, 'left')}</div>
        ))}
      </div>
      <div>
        <div style={{ padding: '6px 8px', color: '#6b7280', background: '#f7f8fa' }}>实际（节点）</div>
        {rows.map((r, idx) => (
          <div key={`r${idx}`}>{cell(r.right, r.changed, 'right')}</div>
        ))}
      </div>
    </div>
  )
}

function sleep(ms: number) {
  return new Promise((resolve) => window.setTimeout(resolve, ms))
}

async function waitDriftSettled(id: string): Promise<DriftRecord | null> {
  const deadline = Date.now() + 20000
  while (Date.now() < deadline) {
    const res = await getDrift(id)
    if (res.data.status !== 'open') return res.data
    await sleep(1000)
  }
  return null
}

export function InstanceDriftPanel({ deploymentId }: { deploymentId: string }) {
  const [messageApi, contextHolder] = message.useMessage()
  const [rows, setRows] = useState<DriftRecord[]>([])
  const [loading, setLoading] = useState(false)
  const [current, setCurrent] = useState<DriftRecord | null>(null)
  const [busy, setBusy] = useState(false)
  const [changeOverride, setChangeOverride] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const res = await listDrift({ deployment_id: deploymentId, status: 'open' })
      setRows(res.data.drift ?? [])
    } catch (err) {
      messageApi.error(apiErrorMessage(err, '加载漂移失败'))
    } finally {
      setLoading(false)
    }
  }, [deploymentId, messageApi])

  useEffect(() => {
    void load()
  }, [load])

  const open = async (id: string) => {
    try {
      const res = await getDrift(id)
      setCurrent(res.data)
    } catch (err) {
      messageApi.error(apiErrorMessage(err, '加载差异失败'))
    }
  }

  const onAccept = async () => {
    if (!current) return
    setBusy(true)
    try {
      await acceptDrift(current.id)
      messageApi.success('已接受为补丁，后续部署将保留此手工改动')
      setCurrent(null)
      await load()
    } catch (err) {
      messageApi.error(apiErrorMessage(err, '接受失败'))
    } finally {
      setBusy(false)
    }
  }

  const onOverwrite = async () => {
    if (!current) return
    setBusy(true)
    try {
      await overwriteDrift(current.id, changeOverride)
      messageApi.info('已提交覆盖，配置-only 重部署中')
      const settled = await waitDriftSettled(current.id)
      if (!settled) messageApi.warning('覆盖仍在进行，可稍后刷新')
      setCurrent(null)
      await load()
    } catch (err) {
      messageApi.error(apiErrorMessage(err, '覆盖失败'))
    } finally {
      setBusy(false)
    }
  }

  return (
    <Card size="small" title={`配置漂移（${rows.length}）`} style={{ marginBottom: 16 }}>
      {contextHolder}
      <Typography.Paragraph type="secondary" style={{ fontSize: 12, marginBottom: 8 }}>
        只告警，不自动覆盖（D-29）。接受后后续部署保留手工改动；覆盖回去会重部署该实例。
      </Typography.Paragraph>
      <Table
        rowKey="id"
        size="small"
        loading={loading}
        pagination={false}
        dataSource={rows}
        locale={{ emptyText: '没有未处理的漂移' }}
        columns={[
          { title: '节点', dataIndex: 'node_id', width: 120 },
          {
            title: '路径',
            dataIndex: 'path',
            render: (v: string) => (
              <Typography.Text code style={{ fontSize: 12 }}>
                {v}
              </Typography.Text>
            ),
          },
          {
            title: '',
            width: 80,
            render: (_v, row) => (
              <Button type="link" size="small" onClick={() => void open(row.id)}>
                差异
              </Button>
            ),
          },
        ]}
      />
      <Drawer
        title="文件差异"
        width={720}
        open={current !== null}
        onClose={() => setCurrent(null)}
        extra={
          current && current.status === 'open' ? (
            <Space>
              <Checkbox checked={changeOverride} onChange={(e) => setChangeOverride(e.target.checked)}>
                窗口外仍要变更
              </Checkbox>
              <Popconfirm
                title="覆盖回去？"
                description="将触发配置-only 重部署，用平台渲染内容覆盖节点文件，手工改动将丢失。"
                okText="覆盖回去"
                okButtonProps={{ danger: true }}
                onConfirm={() => void onOverwrite()}
              >
                <Button size="small" loading={busy}>
                  覆盖回去
                </Button>
              </Popconfirm>
              <Popconfirm
                title="接受为补丁？"
                description="将把节点当前内容保存为补丁，后续部署将保留此手工改动。"
                okText="接受为补丁"
                onConfirm={() => void onAccept()}
              >
                <Button type="primary" size="small" loading={busy} disabled={current.truncated || !current.actual_sha}>
                  接受为补丁
                </Button>
              </Popconfirm>
            </Space>
          ) : null
        }
      >
        {current && (
          <Space direction="vertical" style={{ width: '100%' }} size={12}>
            <Typography.Text code>{current.path}</Typography.Text>
            {current.truncated && (
              <Alert type="warning" showIcon message="实际内容超过 256 KiB，已截断，不能接受为补丁。覆盖回去不受截断影响。" />
            )}
            {current.expected_hint && <Alert type="info" showIcon message={current.expected_hint} />}
            <FileDiff expected={current.expected_content ?? ''} actual={current.actual_content ?? ''} />
          </Space>
        )}
      </Drawer>
    </Card>
  )
}

export default function Drift() {
  const [messageApi, contextHolder] = message.useMessage()
  const [rows, setRows] = useState<DriftRecord[]>([])
  const [patches, setPatches] = useState<FilePatchView[]>([])
  const [loading, setLoading] = useState(true)
  const [checking, setChecking] = useState(false)
  const [query, setQuery] = useState('')
  const [status, setStatus] = useState<string>('')
  const [current, setCurrent] = useState<DriftRecord | null>(null)
  const [busy, setBusy] = useState(false)
  const [changeOverride, setChangeOverride] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const [driftRes, depRes] = await Promise.all([
        listDrift(status ? { status } : undefined),
        listDeployments(),
      ])
      const listed = driftRes.data.drift ?? []
      setRows(listed)
      const depIDs = (depRes.data.deployments ?? []).map((d) => d.id)
      const groups = await Promise.all(
        depIDs.map(async (id) => {
          try {
            const res = await listPatches(id)
            return res.data.patches ?? []
          } catch {
            return []
          }
        }),
      )
      setPatches(groups.flat())
    } catch (err) {
      messageApi.error(apiErrorMessage(err, '加载配置漂移失败'))
    } finally {
      setLoading(false)
    }
  }, [messageApi, status])

  useEffect(() => {
    void load()
  }, [load])

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase()
    if (!q) return rows
    return rows.filter((d) => `${d.node_id} ${d.deployment_id} ${d.path}`.toLowerCase().includes(q))
  }, [rows, query])

  const openCount = rows.filter((d) => d.status === 'open').length
  const nodeCount = new Set(rows.filter((d) => d.status === 'open').map((d) => d.node_id)).size

  const openDetail = async (id: string) => {
    try {
      const res = await getDrift(id)
      setCurrent(res.data)
    } catch (err) {
      messageApi.error(apiErrorMessage(err, '加载差异失败'))
    }
  }

  const onAccept = async () => {
    if (!current) return
    setBusy(true)
    try {
      await acceptDrift(current.id)
      messageApi.success('已接受为补丁，后续部署将保留此手工改动')
      const res = await getDrift(current.id)
      setCurrent(res.data)
      await load()
    } catch (err) {
      messageApi.error(apiErrorMessage(err, '接受失败'))
    } finally {
      setBusy(false)
    }
  }

  const onOverwrite = async () => {
    if (!current) return
    setBusy(true)
    try {
      await overwriteDrift(current.id, changeOverride)
      messageApi.info('已提交覆盖，配置-only 重部署中')
      const settled = await waitDriftSettled(current.id)
      setCurrent(settled)
      await load()
      if (!settled) messageApi.warning('覆盖仍在进行，可稍后刷新')
    } catch (err) {
      messageApi.error(apiErrorMessage(err, '覆盖失败'))
    } finally {
      setBusy(false)
    }
  }

  const onDeletePatch = async (p: FilePatchView) => {
    try {
      await deletePatch(p.deployment_id, p.path)
      messageApi.success('补丁已删除，下次部署将恢复平台渲染')
      await load()
    } catch (err) {
      messageApi.error(apiErrorMessage(err, '删除补丁失败'))
    }
  }

  const onCheck = async () => {
    setChecking(true)
    try {
      await checkDriftNow()
      messageApi.success('已下发立即检测（只读 drift.check，不改动节点文件）')
      await sleep(1500)
      await load()
    } catch (err) {
      messageApi.error(apiErrorMessage(err, '立即检测失败'))
    } finally {
      setChecking(false)
    }
  }

  const columns: TableProps<DriftRecord>['columns'] = [
    { title: '节点', dataIndex: 'node_id', width: 140 },
    {
      title: '实例',
      dataIndex: 'deployment_id',
      width: 160,
      render: (v: string) => (
        <Typography.Text code style={{ fontSize: 12 }}>
          {v}
        </Typography.Text>
      ),
    },
    {
      title: '文件路径',
      dataIndex: 'path',
      render: (v: string, row) => (
        <span>
          <Typography.Text code style={{ fontSize: 12 }}>
            {v}
          </Typography.Text>
          {row.truncated && (
            <div style={{ fontSize: 12, color: '#d97706' }}>已截断</div>
          )}
        </span>
      ),
    },
    {
      title: '期望 / 实际',
      width: 150,
      render: (_v, row) => (
        <div style={{ fontFamily: MONO, fontSize: 12 }}>
          <div>期望 {shortSHA(row.expected_sha)}</div>
          <div style={{ color: row.status === 'open' ? '#dc2626' : undefined, fontWeight: row.status === 'open' ? 600 : 400 }}>
            实际 {shortSHA(row.actual_sha)}
          </div>
        </div>
      ),
    },
    { title: '检测时间', dataIndex: 'detected_at', width: 170, render: (v: string) => formatTime(v) },
    {
      title: '状态',
      dataIndex: 'status',
      width: 160,
      render: (v: string) => {
        const meta = statusMeta[v] ?? { label: v, color: 'default' }
        return <Tag color={meta.color}>{meta.label}</Tag>
      },
    },
    {
      title: '操作',
      width: 90,
      render: (_v, row) => (
        <Button type="link" size="small" onClick={() => void openDetail(row.id)}>
          {row.status === 'open' ? '查看差异' : '详情'}
        </Button>
      ),
    },
  ]

  const patchColumns: TableProps<FilePatchView>['columns'] = [
    {
      title: '实例',
      dataIndex: 'deployment_id',
      width: 180,
      render: (v: string) => (
        <Typography.Text code style={{ fontSize: 12 }}>
          {v}
        </Typography.Text>
      ),
    },
    {
      title: '文件路径',
      dataIndex: 'path',
      render: (v: string) => (
        <Typography.Text code style={{ fontSize: 12 }}>
          {v}
        </Typography.Text>
      ),
    },
    { title: '接受人', dataIndex: 'accepted_by', width: 120 },
    { title: '接受时间', dataIndex: 'created_at', width: 170, render: (v: string) => formatTime(v) },
    {
      title: '操作',
      width: 90,
      render: (_v, row) => (
        <Popconfirm
          title="删除补丁？"
          description="删除后下次部署将恢复平台渲染，该文件的手工改动不再保留。"
          okText="删除"
          okButtonProps={{ danger: true }}
          onConfirm={() => void onDeletePatch(row)}
        >
          <Button type="link" size="small" danger>
            删除
          </Button>
        </Popconfirm>
      ),
    },
  ]

  return (
    <div>
      {contextHolder}
      <div style={{ display: 'flex', justifyContent: 'space-between', gap: 16, flexWrap: 'wrap', marginBottom: 16 }}>
        <div>
          <h1 style={{ margin: 0, fontSize: 20, fontWeight: 650 }}>配置漂移</h1>
          <div style={{ color: '#6b7280', fontSize: 13, marginTop: 4 }}>
            检测周期 5m · 只告警不自动覆盖（D-29）· 接受 = 存为补丁，后续部署保留
          </div>
        </div>
        <Button type="primary" loading={checking} onClick={() => void onCheck()}>
          立即检测
        </Button>
      </div>
      <Alert
        type="info"
        showIcon
        style={{ marginBottom: 16 }}
        message="发现手工改动只告警，由你决定：接受把改动存为补丁、后续部署保留；覆盖回去触发配置-only 重部署。未处理的漂移会显示在实例页，下次部署预览会列出将被覆盖的手工改动。"
      />
      <Row gutter={16} style={{ marginBottom: 16 }}>
        <Col xs={24} md={8}>
          <Card>
            <Statistic title="未处理漂移（open）" value={openCount} valueStyle={{ color: '#dc2626' }} />
          </Card>
        </Col>
        <Col xs={24} md={8}>
          <Card>
            <Statistic title="涉及节点" value={nodeCount} valueStyle={{ color: '#5e6ad2' }} />
          </Card>
        </Col>
        <Col xs={24} md={8}>
          <Card>
            <Statistic title="补丁" value={patches.length} valueStyle={{ color: '#16a34a' }} />
          </Card>
        </Col>
      </Row>
      <Tabs
        items={[
          {
            key: 'drift',
            label: `漂移列表 ${rows.length}`,
            children: (
              <Card styles={{ body: { padding: 12 } }}>
                <Space wrap style={{ marginBottom: 12 }}>
                  <Input
                    allowClear
                    placeholder="搜索节点 / 实例 / 路径"
                    style={{ width: 260 }}
                    value={query}
                    onChange={(e) => setQuery(e.target.value)}
                  />
                  <Select
                    style={{ width: 180 }}
                    value={status}
                    onChange={setStatus}
                    options={[
                      { value: '', label: '全部状态' },
                      { value: 'open', label: 'open · 未处理' },
                      { value: 'accepted', label: 'accepted · 已接受' },
                      { value: 'overwritten', label: 'overwritten · 已覆盖' },
                    ]}
                  />
                </Space>
                <Table
                  rowKey="id"
                  size="small"
                  loading={loading}
                  columns={columns}
                  dataSource={filtered}
                  pagination={false}
                  scroll={{ y: TABLE_SCROLL_Y }}
                />
              </Card>
            ),
          },
          {
            key: 'patches',
            label: `补丁管理 ${patches.length}`,
            children: (
              <Card styles={{ body: { padding: 12 } }}>
                <Alert
                  type="info"
                  showIcon
                  style={{ marginBottom: 12 }}
                  message="补丁在接受漂移时保存。下次部署用补丁替换平台渲染，从而保留改动。删除后下次部署恢复平台渲染。密钥以 ****** 展示。"
                />
                <Spin spinning={loading}>
                  <Table
                    rowKey={(p) => `${p.deployment_id}:${p.path}`}
                    size="small"
                    columns={patchColumns}
                    dataSource={patches}
                    pagination={false}
                    scroll={{ y: TABLE_SCROLL_Y }}
                    locale={{ emptyText: '暂无补丁 · 在漂移列表接受后生成' }}
                  />
                </Spin>
              </Card>
            ),
          },
        ]}
      />
      <Drawer
        title={current ? current.path : '文件差异'}
        width={860}
        open={current !== null}
        onClose={() => setCurrent(null)}
        extra={
          current && current.status === 'open' ? (
            <Space>
              <Checkbox checked={changeOverride} onChange={(e) => setChangeOverride(e.target.checked)}>
                窗口外仍要变更
              </Checkbox>
              <Popconfirm
                title="覆盖回去？"
                description="将触发配置-only 重部署，用平台渲染内容覆盖节点文件并恢复期望，手工改动将丢失。"
                okText="覆盖回去"
                okButtonProps={{ danger: true }}
                onConfirm={() => void onOverwrite()}
              >
                <Button loading={busy}>覆盖回去</Button>
              </Popconfirm>
              <Popconfirm
                title="接受为补丁？"
                description="将把节点当前内容保存为补丁，后续部署将保留此手工改动。漂移标记为 accepted。"
                okText="接受为补丁"
                onConfirm={() => void onAccept()}
              >
                <Button type="primary" loading={busy} disabled={current.truncated || !current.actual_sha}>
                  接受为补丁
                </Button>
              </Popconfirm>
            </Space>
          ) : null
        }
      >
        {current && (
          <Space direction="vertical" style={{ width: '100%' }} size={12}>
            <Space wrap>
              <Tag color={statusMeta[current.status]?.color}>{statusMeta[current.status]?.label ?? current.status}</Tag>
              <span>节点 {current.node_id}</span>
              <Typography.Text type="secondary">期望 {shortSHA(current.expected_sha)} · 实际 {shortSHA(current.actual_sha)}</Typography.Text>
            </Space>
            {current.truncated && (
              <Alert type="warning" showIcon message="实际内容超过单文件上限 256 KiB，已截断，不能接受为补丁。覆盖回去不受截断影响。" />
            )}
            {current.expected_hint && <Alert type="info" showIcon message={current.expected_hint} />}
            {current.status !== 'open' && (
              <Alert
                type="success"
                showIcon
                message={
                  current.status === 'accepted'
                    ? `已接受为补丁 · ${current.resolved_by || ''} · ${formatTime(current.resolved_at)}。后续部署将保留此手工改动。`
                    : `已覆盖回去 · ${current.resolved_by || ''} · ${formatTime(current.resolved_at)}。`
                }
              />
            )}
            <FileDiff expected={current.expected_content ?? ''} actual={current.actual_content ?? ''} />
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
              {current.status === 'open' ? '只告警，不自动覆盖（D-29）' : '该漂移已处理'}
            </Typography.Text>
          </Space>
        )}
      </Drawer>
    </div>
  )
}
