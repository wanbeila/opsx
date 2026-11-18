import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  Alert,
  Button,
  Card,
  Col,
  Descriptions,
  Form,
  Input,
  InputNumber,
  Popconfirm,
  Row,
  Select,
  Space,
  Spin,
  Switch,
  Table,
  Tag,
  Typography,
  message,
} from 'antd'
import type { TableProps } from 'antd'
import {
  apiErrorMessage,
  applyBaseline,
  getBaselineParams,
  getTask,
  listNodes,
  listTasks,
  type NodeView,
  type TaskEventView,
  type TaskView,
} from '../api/client'

// Status palette follows pages/Tasks.tsx.
const statusColors: Record<string, string> = {
  pending: 'default',
  running: 'processing',
  succeeded: 'success',
  failed: 'error',
  cancelled: 'warning',
  unknown: 'gold',
}

const terminalStatuses = ['succeeded', 'failed', 'cancelled', 'unknown']

function formatTime(iso: string): string {
  if (!iso) return '-'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return '-'
  return d.toLocaleString('zh-CN', { hour12: false })
}

function formatBytes(n: number): string {
  if (n >= 1024 ** 3) return `${(n / 1024 ** 3).toFixed(1)} GiB`
  if (n >= 1024 ** 2) return `${(n / 1024 ** 2).toFixed(1)} MiB`
  return `${n} B`
}

function str(v: unknown, fallback = '-'): string {
  return typeof v === 'string' && v !== '' ? v : fallback
}

// ---- Loose shapes for GET /baseline/params (defensive: every field optional) ----

interface BaselinePackageMeta {
  id?: string
  name?: string
  version?: string
  revision?: number
  trust?: string
}

interface BaselineParamsData {
  package?: BaselinePackageMeta | null
  params?: { properties?: Record<string, unknown> } | null
  defaults?: Record<string, unknown> | null
  last_task?: { id?: string; status?: string; created_at?: string; updated_at?: string } | null
}

// ---- Form model ----

interface SysctlRow {
  key?: string
  value?: string
}

interface PortRow {
  port?: number | null
  proto?: string
}

interface BaselineFormValues {
  hostname?: string
  ops_user?: string
  ntp_servers?: string // one server per line
  timezone?: string
  swap_off?: boolean
  nofile?: number | null
  sysctl?: SysctlRow[]
  ports?: PortRow[]
  dry_run?: boolean
}

function sysctlToRows(v: unknown): SysctlRow[] {
  if (typeof v !== 'object' || v === null || Array.isArray(v)) return []
  return Object.entries(v as Record<string, unknown>).map(([key, value]) => ({
    key,
    value: typeof value === 'object' && value !== null ? JSON.stringify(value) : String(value ?? ''),
  }))
}

function portsToRows(v: unknown): PortRow[] {
  if (!Array.isArray(v)) return []
  const rows: PortRow[] = []
  for (const item of v as unknown[]) {
    if (typeof item !== 'object' || item === null) continue
    const p = item as { port?: unknown; proto?: unknown }
    if (typeof p.port !== 'number') continue
    rows.push({ port: p.port, proto: p.proto === 'udp' ? 'udp' : 'tcp' })
  }
  return rows
}

// ---- Step result matrix ----

interface StepRow {
  key: string
  stepId: string
  module: string
  status: string
  summary: string
  failed: boolean
}

// summarizeResult renders the step_succeeded result JSON of the baseline
// modules (internal/agent/task/baseline_*.go) as a human-readable line.
function summarizeResult(module: string, result: Record<string, unknown> | undefined): string {
  if (!result) return '-'
  switch (module) {
    case 'selinux.check':
      return str(result.status) + (result.warning === true ? '（enforcing 告警）' : '')
    case 'disk.identify': {
      const disks = Array.isArray(result.empty_disks) ? (result.empty_disks as unknown[]) : []
      if (disks.length === 0) return '无空闲磁盘'
      return disks
        .map((d) => {
          const disk = (d ?? {}) as { name?: unknown; size_bytes?: unknown }
          const size = typeof disk.size_bytes === 'number' ? `（${formatBytes(disk.size_bytes)}）` : ''
          return str(disk.name, '?') + size
        })
        .join('、')
    }
    case 'hostname.set':
      return str(result.hostname) + (result.hosts_entry_added === true ? '（已补充 hosts 条目）' : '')
    case 'time.sync': {
      const servers = Array.isArray(result.servers)
        ? (result.servers as unknown[]).map((s) => str(s)).filter((s) => s !== '-').join('、')
        : ''
      return str(result.mode) + (servers ? `：${servers}` : '')
    }
    case 'user.create':
      return `${str(result.name)}（${result.created === true ? '新建' : '已存在'}）`
    case 'sysctl.set':
      return `${str(result.key)} = ${str(result.value)}`
    case 'ulimit.set':
      return `${str(result.domain, '*')} ${str(result.type)} ${str(result.item)} ${str(result.value)}`
    case 'swap.off':
      return result.disabled === true ? '已禁用' : '-'
    case 'firewall.open': {
      const opened = Array.isArray(result.opened) ? (result.opened as unknown[]) : []
      const ports = opened
        .map((p) => {
          const port = (p ?? {}) as { port?: unknown; proto?: unknown }
          return `${typeof port.port === 'number' ? port.port : '?'}/${str(port.proto, 'tcp')}`
        })
        .join('、')
      return str(result.backend, 'none') + (ports ? `：${ports}` : '')
    }
    default:
      return JSON.stringify(result)
  }
}

export default function Baseline() {
  const [messageApi, contextHolder] = message.useMessage()
  const [form] = Form.useForm<BaselineFormValues>()

  const [nodes, setNodes] = useState<NodeView[]>([])
  const [nodesLoading, setNodesLoading] = useState(false)
  const [nodeID, setNodeID] = useState<string>()
  const [paramsLoading, setParamsLoading] = useState(false)
  const [pkgMeta, setPkgMeta] = useState<BaselinePackageMeta | null>(null)
  // params schema properties of the built-in package; used to keep the
  // submitted params within the schema (unknown keys are rejected).
  const [schemaProps, setSchemaProps] = useState<Record<string, unknown> | null>(null)

  const [submitting, setSubmitting] = useState(false)
  const [polling, setPolling] = useState(false)
  const [applyError, setApplyError] = useState<string | null>(null)
  const [result, setResult] = useState<{ task: TaskView; events: TaskEventView[] } | null>(null)

  const [recentTasks, setRecentTasks] = useState<TaskView[]>([])
  const [recentLoading, setRecentLoading] = useState(false)

  const pollTimer = useRef<number>()
  const pollGen = useRef(0)
  const nodeRef = useRef<string | undefined>(undefined)

  const stopPolling = useCallback(() => {
    pollGen.current += 1
    if (pollTimer.current !== undefined) {
      window.clearTimeout(pollTimer.current)
      pollTimer.current = undefined
    }
  }, [])

  const loadRecent = useCallback(
    async (nid?: string) => {
      setRecentLoading(true)
      try {
        const res = await listTasks(nid)
        if (nodeRef.current !== nid) return // node switched meanwhile
        const all = res.data.tasks ?? []
        setRecentTasks(all.filter((t) => t.instance === 'baseline').slice(0, 10))
      } catch (err) {
        messageApi.error(apiErrorMessage(err, '加载基线任务列表失败'))
      } finally {
        setRecentLoading(false)
      }
    },
    [messageApi],
  )

  const loadParams = useCallback(
    async (nid: string) => {
      setParamsLoading(true)
      try {
        const res = await getBaselineParams(nid)
        if (nodeRef.current !== nid) return // node switched meanwhile
        const data = (res.data ?? {}) as BaselineParamsData
        setPkgMeta(data.package ?? null)
        setSchemaProps(data.params?.properties ?? null)
        const d = data.defaults ?? {}
        form.setFieldsValue({
          hostname: str(d.hostname, ''),
          ops_user: str(d.ops_user, 'ops'),
          ntp_servers: Array.isArray(d.ntp_servers)
            ? (d.ntp_servers as unknown[]).map((s) => str(s, '')).filter(Boolean).join('\n')
            : '',
          timezone: str(d.timezone, 'Asia/Shanghai'),
          swap_off: typeof d.swap_off === 'boolean' ? d.swap_off : true,
          nofile: typeof d.nofile === 'number' ? d.nofile : 65536,
          sysctl: sysctlToRows(d.sysctl),
          ports: portsToRows(d.ports),
          dry_run: typeof d.dry_run === 'boolean' ? d.dry_run : false,
        })
      } catch (err) {
        messageApi.error(apiErrorMessage(err, '加载基线参数失败'))
      } finally {
        if (nodeRef.current === nid) setParamsLoading(false)
      }
    },
    [form, messageApi],
  )

  useEffect(() => {
    setNodesLoading(true)
    listNodes()
      .then((res) => setNodes(res.data.nodes ?? []))
      .catch((err) => messageApi.error(apiErrorMessage(err, '加载节点列表失败')))
      .finally(() => setNodesLoading(false))
    void loadRecent()
    return () => stopPolling()
  }, [loadRecent, messageApi, stopPolling])

  // pollTask fetches the task until it reaches a terminal status. gen
  // guards against node switches / new runs invalidating an in-flight poll.
  const pollTask = async (id: string, nid: string, gen: number) => {
    try {
      const res = await getTask(id)
      if (gen !== pollGen.current) return
      const data = res.data
      setResult({ task: data.task, events: data.events ?? [] })
      const status = data.task?.status ?? ''
      if (terminalStatuses.includes(status)) {
        setPolling(false)
        void loadRecent(nid)
        return
      }
    } catch (err) {
      if (gen !== pollGen.current) return
      setPolling(false)
      messageApi.error(apiErrorMessage(err, '获取任务状态失败'))
      return
    }
    pollTimer.current = window.setTimeout(() => {
      if (gen === pollGen.current) void pollTask(id, nid, gen)
    }, 2000)
  }

  const handleNodeChange = (nid: string) => {
    nodeRef.current = nid
    setNodeID(nid)
    stopPolling()
    setPolling(false)
    setResult(null)
    setApplyError(null)
    void loadParams(nid)
    void loadRecent(nid)
  }

  const timezoneSupported = schemaProps !== null && 'timezone' in schemaProps

  // buildParams maps the form onto the built-in package's params schema.
  // dryRun is forced by the invoked button; keys absent from the schema
  // (e.g. timezone on the current package) are never submitted.
  const buildParams = (values: BaselineFormValues, dryRun: boolean): Record<string, unknown> => {
    const sysctl: Record<string, string> = {}
    for (const row of values.sysctl ?? []) {
      const key = (row?.key ?? '').trim()
      if (key) sysctl[key] = (row?.value ?? '').trim()
    }
    const ports = (values.ports ?? [])
      .filter((p): p is PortRow & { port: number } => typeof p?.port === 'number')
      .map((p) => ({ port: p.port, proto: p.proto === 'udp' ? 'udp' : 'tcp' }))
    const params: Record<string, unknown> = {
      hostname: (values.hostname ?? '').trim(),
      ops_user: (values.ops_user ?? '').trim(),
      ntp_servers: (values.ntp_servers ?? '')
        .split('\n')
        .map((s) => s.trim())
        .filter(Boolean),
      swap_off: values.swap_off === true,
      nofile: typeof values.nofile === 'number' ? values.nofile : 65536,
      sysctl,
      ports,
      dry_run: dryRun,
    }
    if (timezoneSupported) params.timezone = (values.timezone ?? '').trim()
    if (schemaProps) {
      for (const key of Object.keys(params)) {
        if (!(key in schemaProps)) delete params[key]
      }
    }
    return params
  }

  const runApply = async (dryRun: boolean) => {
    if (!nodeID) {
      messageApi.warning('请先选择目标节点')
      return
    }
    let values: BaselineFormValues
    try {
      values = await form.validateFields()
    } catch {
      return // antd scrolls to the invalid fields
    }
    form.setFieldValue('dry_run', dryRun)
    setSubmitting(true)
    setApplyError(null)
    stopPolling()
    const gen = pollGen.current
    try {
      const res = await applyBaseline(nodeID, buildParams(values, dryRun))
      const { task_id: taskID, error } = res.data ?? {}
      if (!taskID) {
        messageApi.error(error || '创建基线任务失败')
        return
      }
      messageApi.success(`基线任务已创建：${taskID.slice(0, 13)}…`)
      if (error) setApplyError(error)
      setResult(null)
      setPolling(true)
      void pollTask(taskID, nodeID, gen)
    } catch (err) {
      messageApi.error(apiErrorMessage(err, '应用基线失败'))
    } finally {
      setSubmitting(false)
    }
  }

  const stepRows = useMemo<StepRow[]>(() => {
    if (!result) return []
    const events = result.events ?? []
    const steps = result.task?.steps ?? []
    return steps.map((s) => {
      const evs = events.filter((e) => e.step_id === s.id)
      const succeeded = evs.find((e) => e.type === 'step_succeeded')
      const failed = evs.find((e) => e.type === 'step_failed')
      const started = evs.some((e) => e.type === 'step_started')
      const status = succeeded ? 'succeeded' : failed ? 'failed' : started ? 'running' : 'pending'
      const summary = succeeded
        ? summarizeResult(s.module, succeeded.result)
        : failed
          ? failed.message || '执行失败'
          : '-'
      return { key: s.id, stepId: s.id, module: s.module, status, summary, failed: !!failed }
    })
  }, [result])

  const stepColumns: TableProps<StepRow>['columns'] = [
    {
      title: '步骤',
      dataIndex: 'stepId',
      render: (v: string) => (
        <Typography.Text code style={{ fontSize: 12 }}>
          {v}
        </Typography.Text>
      ),
    },
    {
      title: '模块',
      dataIndex: 'module',
      render: (v: string) => (
        <Typography.Text code style={{ fontSize: 12 }}>
          {v}
        </Typography.Text>
      ),
    },
    {
      title: '状态',
      dataIndex: 'status',
      width: 100,
      render: (s: string) => <Tag color={statusColors[s] ?? 'default'}>{s}</Tag>,
    },
    {
      title: '结果',
      dataIndex: 'summary',
      render: (v: string, row) =>
        row.failed ? (
          <Typography.Text type="danger" style={{ fontSize: 12 }}>
            {v}
          </Typography.Text>
        ) : (
          <span style={{ fontSize: 12 }}>{v}</span>
        ),
    },
  ]

  const recentColumns: TableProps<TaskView>['columns'] = [
    {
      title: '任务 ID',
      dataIndex: 'id',
      render: (id: string) => (
        <Typography.Text code style={{ fontSize: 12 }}>
          {id.slice(0, 13)}…
        </Typography.Text>
      ),
    },
    {
      title: '节点',
      dataIndex: 'node_id',
      render: (v: string) => (v ? `${v.slice(0, 13)}…` : '-'),
    },
    {
      title: '状态',
      dataIndex: 'status',
      width: 110,
      render: (s: string) => <Tag color={statusColors[s] ?? 'default'}>{s}</Tag>,
    },
    { title: '创建时间', dataIndex: 'created_at', render: formatTime },
    { title: '更新时间', dataIndex: 'updated_at', render: formatTime },
  ]

  const taskFailedMsg = result?.events?.find((e) => e.type === 'task_failed')?.message

  return (
    <div>
      {contextHolder}
      <div style={{ marginBottom: 16 }}>
        <h1 style={{ margin: 0, fontSize: 20, fontWeight: 600 }}>服务器基线</h1>
        <Typography.Text type="secondary" style={{ fontSize: 12 }}>
          {pkgMeta
            ? `内置包 ${pkgMeta.name ?? 'server-baseline'} · 版本 ${pkgMeta.version ?? '-'}-${pkgMeta.revision ?? '-'} · 信任级别 ${pkgMeta.trust ?? 'builtin'}`
            : 'scope:node 内置基线包'}
        </Typography.Text>
      </div>

      <Alert
        type="info"
        showIcon
        style={{ marginBottom: 16 }}
        message="基线是 scope:node 内置包，由 agent 在目标节点以任务模型执行；步骤按幂等键记录结果，相同参数重复执行结果一致。巡检（dry-run）只读取比对，不修改系统配置。"
      />

      <Row gutter={[16, 16]}>
        <Col xs={24} lg={12}>
          <Card title="基线参数" size="small">
            <Spin spinning={paramsLoading}>
              <Form
                form={form}
                layout="vertical"
                disabled={!nodeID}
                initialValues={{
                  hostname: '',
                  ops_user: 'ops',
                  ntp_servers: '',
                  timezone: 'Asia/Shanghai',
                  swap_off: true,
                  nofile: 65536,
                  sysctl: [],
                  ports: [],
                  dry_run: false,
                }}
              >
                <Form.Item
                  name="hostname"
                  label="主机名"
                  extra="留空则保持节点当前主机名"
                >
                  <Input placeholder="如 web-01" allowClear />
                </Form.Item>
                <Form.Item
                  name="ops_user"
                  label="运维用户名"
                  rules={[{ required: true, message: '请输入运维用户名' }]}
                  extra="不存在时自动创建该系统用户"
                >
                  <Input placeholder="ops" />
                </Form.Item>
                <Form.Item
                  name="ntp_servers"
                  label="NTP 服务器"
                  extra="每行一个，按顺序配置为 chrony 上游；留空则跳过时间同步"
                >
                  <Input.TextArea rows={3} placeholder={'ntp.aliyun.com\ntime.cloudflare.com'} />
                </Form.Item>
                <Form.Item
                  name="timezone"
                  label="时区"
                  extra={
                    timezoneSupported
                      ? '如 Asia/Shanghai'
                      : '当前基线包未包含时区参数，此项不会提交'
                  }
                >
                  <Input placeholder="Asia/Shanghai" disabled={!timezoneSupported} />
                </Form.Item>
                <Form.Item
                  name="swap_off"
                  label="禁用 Swap"
                  valuePropName="checked"
                  extra="生产节点建议禁用；关闭则保留系统现有 swap 配置"
                >
                  <Switch />
                </Form.Item>
                <Form.Item
                  name="nofile"
                  label="文件描述符上限（nofile）"
                  rules={[{ required: true, message: '请输入 nofile' }]}
                  extra="soft / hard 同值，写入 limits 配置"
                >
                  <InputNumber min={1} max={1048576} style={{ width: '100%' }} />
                </Form.Item>
                <Form.Item label="sysctl 参数" extra="写入 /etc/sysctl.d/99-opsx.conf 并立即生效">
                  <Form.List name="sysctl">
                    {(fields, { add, remove }) => (
                      <Space direction="vertical" size={8} style={{ width: '100%' }}>
                        {fields.map((field) => (
                          <Space key={field.key} align="baseline" wrap>
                            <Form.Item name={[field.name, 'key']} noStyle>
                              <Input placeholder="参数名，如 vm.swappiness" style={{ width: 220 }} />
                            </Form.Item>
                            <Form.Item name={[field.name, 'value']} noStyle>
                              <Input placeholder="值" style={{ width: 120 }} />
                            </Form.Item>
                            <Button type="text" danger size="small" onClick={() => remove(field.name)}>
                              删除
                            </Button>
                          </Space>
                        ))}
                        <Button type="dashed" size="small" onClick={() => add({ key: '', value: '' })}>
                          + 添加参数
                        </Button>
                      </Space>
                    )}
                  </Form.List>
                </Form.Item>
                <Form.Item label="防火墙放行端口" extra="留空则跳过防火墙配置；协议支持 tcp / udp">
                  <Form.List name="ports">
                    {(fields, { add, remove }) => (
                      <Space direction="vertical" size={8} style={{ width: '100%' }}>
                        {fields.map((field) => (
                          <Space key={field.key} align="baseline" wrap>
                            <Form.Item
                              name={[field.name, 'port']}
                              noStyle
                              rules={[{ required: true, message: '请输入端口' }]}
                            >
                              <InputNumber min={1} max={65535} placeholder="端口" style={{ width: 110 }} />
                            </Form.Item>
                            <Form.Item name={[field.name, 'proto']} noStyle>
                              <Select
                                style={{ width: 90 }}
                                options={[
                                  { value: 'tcp', label: 'tcp' },
                                  { value: 'udp', label: 'udp' },
                                ]}
                              />
                            </Form.Item>
                            <Button type="text" danger size="small" onClick={() => remove(field.name)}>
                              删除
                            </Button>
                          </Space>
                        ))}
                        <Button type="dashed" size="small" onClick={() => add({ port: null, proto: 'tcp' })}>
                          + 添加端口
                        </Button>
                      </Space>
                    )}
                  </Form.List>
                </Form.Item>
                <Form.Item
                  name="dry_run"
                  label="巡检模式（dry-run）"
                  valuePropName="checked"
                  extra="开启后仅执行只读巡检步骤；右侧按钮会按各自模式提交"
                  style={{ marginBottom: 0 }}
                >
                  <Switch />
                </Form.Item>
              </Form>
            </Spin>
          </Card>
        </Col>

        <Col xs={24} lg={12}>
          <Card
            title="巡检 / 应用结果"
            size="small"
            extra={polling ? <Tag color="processing">轮询中</Tag> : null}
          >
            <Space direction="vertical" size={12} style={{ width: '100%' }}>
              <div>
                <Typography.Text type="secondary" style={{ display: 'block', marginBottom: 4 }}>
                  目标节点
                </Typography.Text>
                <Select
                  showSearch
                  optionFilterProp="label"
                  placeholder="选择目标节点"
                  style={{ width: '100%' }}
                  loading={nodesLoading}
                  value={nodeID}
                  onChange={handleNodeChange}
                  options={nodes.map((n) => ({
                    value: n.id,
                    label: `${n.hostname} (${n.id.slice(0, 8)})${n.status === 'online' ? '' : ' · 离线'}`,
                  }))}
                />
              </div>
              <Space wrap>
                <Button
                  onClick={() => void runApply(true)}
                  disabled={!nodeID || submitting || polling}
                  loading={submitting}
                >
                  运行 dry-run 巡检
                </Button>
                <Popconfirm
                  title="应用基线"
                  description="将修改目标节点的系统配置（主机名、用户、内核参数、防火墙等），确定应用？"
                  okText="应用"
                  cancelText="取消"
                  onConfirm={() => void runApply(false)}
                  disabled={!nodeID || submitting || polling}
                >
                  <Button type="primary" disabled={!nodeID || submitting || polling}>
                    应用基线
                  </Button>
                </Popconfirm>
              </Space>
              <Alert
                type="info"
                showIcon
                message="dry-run 仅读取节点当前状态（SELinux、空闲磁盘）进行比对，不会修改任何配置。"
              />
              {applyError && (
                <Alert type="error" showIcon message="基线任务预检失败" description={applyError} />
              )}
              {polling && !result && (
                <Spin tip="任务执行中，正在轮询状态…">
                  <div style={{ padding: 24 }} />
                </Spin>
              )}
              {result && (
                <>
                  <Descriptions
                    size="small"
                    column={1}
                    items={[
                      {
                        key: 'id',
                        label: '任务 ID',
                        children: (
                          <Typography.Text code style={{ fontSize: 12 }}>
                            {result.task?.id ?? '-'}
                          </Typography.Text>
                        ),
                      },
                      {
                        key: 'status',
                        label: '状态',
                        children: (
                          <Tag color={statusColors[result.task?.status ?? ''] ?? 'default'}>
                            {result.task?.status ?? '-'}
                          </Tag>
                        ),
                      },
                      { key: 'created', label: '创建时间', children: formatTime(result.task?.created_at ?? '') },
                      { key: 'updated', label: '更新时间', children: formatTime(result.task?.updated_at ?? '') },
                    ]}
                  />
                  {taskFailedMsg && (
                    <Alert type="error" showIcon message="任务失败" description={taskFailedMsg} />
                  )}
                  <Table<StepRow>
                    rowKey="key"
                    size="small"
                    columns={stepColumns}
                    dataSource={stepRows}
                    pagination={false}
                  />
                </>
              )}
              {!polling && !result && (
                <Typography.Text type="secondary">
                  暂无结果。选择目标节点后运行巡检或应用基线，任务状态与步骤结果将展示在这里。
                </Typography.Text>
              )}
            </Space>
          </Card>
        </Col>
      </Row>

      <Card
        size="small"
        style={{ marginTop: 16 }}
        title={
          <Space>
            最近基线任务
            <Typography.Text type="secondary" style={{ fontSize: 12, fontWeight: 400 }}>
              {nodeID ? '当前节点' : '全部节点'}
            </Typography.Text>
          </Space>
        }
        extra={
          <Button size="small" loading={recentLoading} onClick={() => void loadRecent(nodeID)}>
            刷新
          </Button>
        }
      >
        <Table<TaskView>
          rowKey="id"
          size="small"
          loading={recentLoading}
          columns={recentColumns}
          dataSource={recentTasks}
          pagination={{ pageSize: 5, showSizeChanger: false }}
        />
      </Card>
    </div>
  )
}
