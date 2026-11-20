import { useCallback, useEffect, useMemo, useState, type CSSProperties, type ReactNode } from 'react'
import {
  Alert,
  Button,
  Input,
  InputNumber,
  Modal,
  Popconfirm,
  Select,
  Space,
  Spin,
  Table,
  Tag,
  Typography,
  message,
} from 'antd'
import type { TableProps } from 'antd'
import axios from 'axios'
import { useNavigate } from 'react-router-dom'
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Info,
  Lock,
  Plus,
  RefreshCw,
  ShieldCheck,
  Trash2,
  XCircle,
} from 'lucide-react'
import {
  apiErrorMessage,
  checkExternalService,
  deleteExternalService,
  externalServiceSQLScript,
  listDeployments,
  listExternalServices,
  normalizeCheckResult,
  registerExternalService,
  type DeploymentView,
  type ExternalCheckResult,
  type ExternalServiceView,
} from '../api/client'
import { asRecord } from '../lib/yamlmini'
import { TABLE_SCROLL_Y } from '../layout'

// provides Tag colors follow the external-services.html design.
const providesColors: Record<string, string> = {
  postgres: 'blue',
  mysql: 'gold',
  redis: 'purple',
  http: 'default',
}

const defaultPorts: Record<string, number> = {
  postgres: 5432,
  mysql: 3306,
  redis: 6379,
  http: 80,
}

function outputsOf(svc: ExternalServiceView): Record<string, unknown> {
  if (typeof svc.outputs === 'string') {
    try {
      return asRecord(JSON.parse(svc.outputs)) ?? {}
    } catch {
      return {}
    }
  }
  return svc.outputs ?? {}
}

function tcpOf(svc: ExternalServiceView): { host: string; port: number } | null {
  let health: unknown = svc.health
  if (typeof health === 'string') {
    try {
      health = JSON.parse(health)
    } catch {
      return null
    }
  }
  const tcp = asRecord(asRecord(health)?.tcp)
  if (!tcp || typeof tcp.host !== 'string') return null
  return { host: tcp.host, port: typeof tcp.port === 'number' ? tcp.port : 0 }
}

function addrOf(svc: ExternalServiceView): string {
  const tcp = tcpOf(svc)
  return tcp ? `${tcp.host}:${tcp.port}` : '-'
}

// hasCreds reports whether a postgres service declares the full
// username/password/database trio needed for the driver-level check.
function hasCreds(outputs: Record<string, unknown>): boolean {
  const str = (k: string) => typeof outputs[k] === 'string' && (outputs[k] as string) !== ''
  return str('username') && str('password') && str('database')
}

interface HealthTag {
  label: string
  color: string
  sub?: string
}

function healthTag(svc: ExternalServiceView, check: ExternalCheckResult | 'pending' | undefined): HealthTag {
  if (!check) return { label: '未校验', color: 'default' }
  if (check === 'pending') return { label: '校验中', color: 'processing' }
  if (!check.reachable) return { label: '不可达', color: 'error', sub: 'TCP 连接失败' }
  if (check.missing_privileges.length > 0)
    return { label: '权限不足', color: 'warning', sub: `缺少 ${check.missing_privileges.length} 项权限` }
  if (svc.provides === 'postgres' && hasCreds(outputsOf(svc)) && !check.database_exists)
    return { label: '库不存在', color: 'error', sub: '请由 DBA 先建库' }
  return { label: '健康', color: 'success' }
}

// ---- check result panel (design: external-services.html checkRows) ----

function CheckRows({
  result,
  provides,
  addr,
  database,
  fullCheck,
}: {
  result: ExternalCheckResult
  provides: string
  addr: string
  database: string
  fullCheck: boolean
}) {
  const rows: { cls: string; icon: ReactNode; t: string; d: ReactNode }[] = []
  rows.push(
    result.reachable
      ? {
          cls: '#16a34a',
          icon: <CheckCircle2 size={18} />,
          t: '连通性 · 通过',
          d: `TCP ${addr} 可达（5s 超时内握手成功）`,
        }
      : { cls: '#dc2626', icon: <XCircle size={18} />, t: '连通性 · 失败', d: result.error || 'TCP 连接失败' },
  )
  if (fullCheck) {
    rows.push(
      result.database_exists
        ? {
            cls: '#16a34a',
            icon: <CheckCircle2 size={18} />,
            t: '库存在 · 通过',
            d: `数据库 ${database} 已存在`,
          }
        : {
            cls: '#dc2626',
            icon: <XCircle size={18} />,
            t: '库存在 · 失败',
            d: `数据库 ${database} 不存在，请由 DBA 先建库`,
          },
    )
    rows.push(
      result.missing_privileges.length > 0
        ? {
            cls: '#d97706',
            icon: <AlertTriangle size={18} />,
            t: '账号权限 · 不足',
            d: (
              <span>
                缺少以下权限，需由 DBA 授予后重试：
                <ul style={{ margin: '6px 0 0', paddingLeft: 18, color: '#d97706', lineHeight: 1.8 }}>
                  {result.missing_privileges.map((p) => (
                    <li key={p}>
                      <Typography.Text code style={{ fontSize: 12 }}>
                        {p}
                      </Typography.Text>
                    </li>
                  ))}
                </ul>
              </span>
            ),
          }
        : {
            cls: '#16a34a',
            icon: <CheckCircle2 size={18} />,
            t: '账号权限 · 满足',
            d: 'CONNECT / CREATE 等所需权限均已具备',
          },
    )
  } else {
    rows.push({
      cls: '#9ca3af',
      icon: <Info size={18} />,
      t: '库存在 · 不适用',
      d:
        provides === 'mysql'
          ? 'MySQL 仅做 TCP 校验（驱动许可限制），库存在由 DBA 保证'
          : '该类型不做库存在校验',
    })
    rows.push({
      cls: '#9ca3af',
      icon: <Info size={18} />,
      t: '账号权限 · 不适用',
      d: provides === 'postgres' ? '未提供完整账号（username/password/database），仅做 TCP 校验' : '该类型不做账号权限校验',
    })
  }
  return (
    <div>
      {rows.map((r, i) => (
        <div
          key={i}
          style={{
            display: 'flex',
            alignItems: 'flex-start',
            gap: 11,
            padding: '13px 0',
            borderBottom: i < rows.length - 1 ? '1px dashed #eef0f3' : 'none',
          }}
        >
          <span style={{ color: r.cls, marginTop: 1, flex: 'none' }}>{r.icon}</span>
          <div>
            <div style={{ fontSize: 13, fontWeight: 600 }}>{r.t}</div>
            <div style={{ fontSize: 12, color: '#6b7280', marginTop: 3, lineHeight: 1.6 }}>{r.d}</div>
          </div>
        </div>
      ))}
    </div>
  )
}

function CheckSummary({
  result,
  fullCheck,
}: {
  result: ExternalCheckResult
  fullCheck: boolean
}) {
  if (!result.reachable)
    return (
      <Alert
        type="error"
        showIcon
        style={{ marginTop: 16 }}
        message={
          <span>
            <strong>校验失败，拒绝登记。</strong>无法连通外部服务，请确认地址、端口与网络可达性后重试。
          </span>
        }
      />
    )
  if (result.missing_privileges.length > 0)
    return (
      <Alert
        type="warning"
        showIcon
        style={{ marginTop: 16 }}
        message={
          <span>
            <strong>权限不足，拒绝登记。</strong>账号缺少 {result.missing_privileges.length} 项权限。请由客户 DBA 授予后重新校验；平台不接触管理员账号。
          </span>
        }
      />
    )
  if (fullCheck && !result.database_exists)
    return (
      <Alert
        type="error"
        showIcon
        style={{ marginTop: 16 }}
        message={
          <span>
            <strong>校验失败，拒绝登记。</strong>数据库不存在，请由 DBA 先建库后重试。
          </span>
        }
      />
    )
  return (
    <Alert
      type="success"
      showIcon
      style={{ marginTop: 16 }}
      message={
        <span>
          <strong>校验通过。</strong>连通性、库存在与账号权限均满足，可登记并被实例绑定。
        </span>
      }
    />
  )
}

// ---- SQL script helpers ----

// copyText prefers the async Clipboard API and falls back to the legacy
// execCommand path for non-secure contexts (same as Tokens.tsx).
async function copyText(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text)
      return true
    }
  } catch {
    // fall through to the legacy path
  }
  try {
    const ta = document.createElement('textarea')
    ta.value = text
    ta.style.position = 'fixed'
    ta.style.opacity = '0'
    document.body.appendChild(ta)
    ta.select()
    const ok = document.execCommand('copy')
    document.body.removeChild(ta)
    return ok
  } catch {
    return false
  }
}

// highlightSQL escapes first, then colors comments/keywords/strings like
// the design's dark code block (#0d1117).
function highlightSQL(t: string): string {
  const esc = t.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
  return esc
    .split('\n')
    .map((line) => {
      if (line.trim().startsWith('--')) return `<span style="color:#8b949e">${line}</span>`
      return line
        .replace(
          /\b(CREATE DATABASE|CREATE USER|GRANT ALL PRIVILEGES|GRANT|ON DATABASE|ON|TO|WITH PASSWORD|IDENTIFIED BY|CHARACTER SET|FLUSH PRIVILEGES)\b/g,
          '<span style="color:#79c0ff">$1</span>',
        )
        .replace(/':password'/g, '<span style="color:#a5d6ff">\':password\'</span>')
    })
    .join('\n')
}

const codeBlockStyle: CSSProperties = {
  background: '#0d1117',
  color: '#e6edf3',
  borderRadius: 10,
  padding: '16px 18px',
  fontFamily: 'var(--mono)',
  fontSize: 12.5,
  lineHeight: 1.75,
  overflow: 'auto',
  whiteSpace: 'pre',
  maxHeight: 340,
  margin: 0,
}

// yamlScalar quotes a string for safe inclusion in the generated manifest.
function yamlScalar(v: string): string {
  const t = v.trim()
  if (t === '') return '""'
  if (/^-?\d+(\.\d+)?$/.test(t)) return t
  if (/^[A-Za-z0-9_][A-Za-z0-9_.\-/]*$/.test(t) && !/^(true|false|null|yes|no|~)$/i.test(t)) return t
  return JSON.stringify(t)
}

interface OutputRow {
  key: string
  value: string
}

const defaultOutputRows = (): OutputRow[] => [
  { key: 'host', value: '' },
  { key: 'port', value: '5432' },
  { key: 'database', value: '' },
  { key: 'username', value: '' },
]

export default function ExternalServices() {
  const navigate = useNavigate()
  const [services, setServices] = useState<ExternalServiceView[]>([])
  const [deployments, setDeployments] = useState<DeploymentView[]>([])
  const [checks, setChecks] = useState<Record<string, ExternalCheckResult | 'pending'>>({})
  const [loading, setLoading] = useState(false)

  // Register modal.
  const [regOpen, setRegOpen] = useState(false)
  const [regPhase, setRegPhase] = useState<'form' | 'checking' | 'done' | 'failed'>('form')
  const [rgName, setRgName] = useState('')
  const [rgSubmitted, setRgSubmitted] = useState(false)
  const [rgProvides, setRgProvides] = useState('postgres')
  const [rgVersion, setRgVersion] = useState('')
  const [rgHost, setRgHost] = useState('')
  const [rgPort, setRgPort] = useState(5432)
  const [rgOutputs, setRgOutputs] = useState<OutputRow[]>(defaultOutputRows())
  const [rgPassword, setRgPassword] = useState('')
  const [regResult, setRegResult] = useState<ExternalCheckResult | null>(null)

  // Check modal.
  const [checkName, setCheckName] = useState<string | null>(null)
  const [checkLoading, setCheckLoading] = useState(false)

  // SQL script modal.
  const [sqlName, setSqlName] = useState<string | null>(null)
  const [sqlConsumers, setSqlConsumers] = useState<string[]>([])
  const [sqlSel, setSqlSel] = useState<string[]>([])
  const [sqlCustom, setSqlCustom] = useState('')
  const [sqlScript, setSqlScript] = useState('')
  const [sqlLoading, setSqlLoading] = useState(false)

  const runCheck = useCallback(async (name: string): Promise<ExternalCheckResult> => {
    setChecks((prev) => ({ ...prev, [name]: 'pending' }))
    try {
      const res = await checkExternalService(name)
      const result = normalizeCheckResult(res.data)
      setChecks((prev) => ({ ...prev, [name]: result }))
      return result
    } catch (err) {
      const result: ExternalCheckResult = {
        reachable: false,
        database_exists: false,
        missing_privileges: [],
        error: apiErrorMessage(err, '校验失败'),
      }
      setChecks((prev) => ({ ...prev, [name]: result }))
      return result
    }
  }, [])

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const res = await listExternalServices()
      const list = res.data.external_services ?? []
      setServices(list)
      // The store keeps no check result, so probe every service once on
      // load to fill the health column (parallel, 5s budget each).
      for (const s of list) void runCheck(s.name)
    } catch (err) {
      message.error(apiErrorMessage(err, '加载外部服务失败'))
    } finally {
      setLoading(false)
    }
  }, [runCheck])

  useEffect(() => {
    void load()
    listDeployments()
      .then((res) => setDeployments(res.data.deployments ?? []))
      .catch(() => undefined)
  }, [load])

  const consumersOf = useCallback(
    (name: string) =>
      deployments.filter((d) => Object.values(d.bind ?? {}).includes(name)).map((d) => d.name),
    [deployments],
  )

  const stats = useMemo(() => {
    let ok = 0
    let priv = 0
    let down = 0
    for (const s of services) {
      const h = healthTag(s, checks[s.name])
      if (h.label === '健康') ok++
      else if (h.label === '权限不足') priv++
      else if (h.label === '不可达' || h.label === '库不存在') down++
    }
    return { ok, priv, down }
  }, [services, checks])

  // ---- register ----

  const openReg = () => {
    setRgName('')
    setRgSubmitted(false)
    setRgProvides('postgres')
    setRgVersion('')
    setRgHost('')
    setRgPort(5432)
    setRgOutputs(defaultOutputRows())
    setRgPassword('')
    setRegResult(null)
    setRegPhase('form')
    setRegOpen(true)
  }

  const onProvides = (p: string) => {
    setRgProvides(p)
    const port = defaultPorts[p] ?? 80
    setRgPort(port)
    setRgOutputs((prev) => prev.map((r) => (r.key === 'port' ? { ...r, value: String(port) } : r)))
  }

  const rgNameInvalid = rgName.trim() === '' || services.some((s) => s.name === rgName.trim())

  const buildManifest = (): string => {
    const name = rgName.trim()
    const lines = [
      'apiVersion: v1alpha1',
      'kind: ExternalService',
      'metadata:',
      `  name: ${yamlScalar(name)}`,
      `provides: ${rgProvides}`,
    ]
    if (rgVersion.trim()) lines.push(`version: ${yamlScalar(rgVersion)}`)
    lines.push('outputs:')
    const seen = new Set<string>()
    for (const row of rgOutputs) {
      const k = row.key.trim()
      if (!k || seen.has(k)) continue
      seen.add(k)
      lines.push(`  ${yamlScalar(k)}: ${yamlScalar(row.value)}`)
    }
    if (rgPassword) {
      lines.push('  password:', `    secretRef: ${yamlScalar(`${name}-password`)}`)
    }
    lines.push('health:', '  tcp:', `    host: ${yamlScalar(rgHost)}`, `    port: ${rgPort}`)
    return lines.join('\n')
  }

  const doRegister = async () => {
    setRgSubmitted(true)
    if (rgNameInvalid) return
    if (!rgHost.trim()) {
      message.warning('请填写 health TCP 主机地址')
      return
    }
    const hostRow = rgOutputs.find((r) => r.key.trim() === 'host')
    if (!hostRow || !hostRow.value.trim()) {
      message.warning('outputs 至少包含 host')
      return
    }
    const manifest = buildManifest()
    const secrets: Record<string, string> = rgPassword ? { password: rgPassword } : {}
    setRegPhase('checking')
    try {
      await registerExternalService(manifest, secrets)
      const outputs: Record<string, unknown> = {}
      for (const r of rgOutputs) if (r.key.trim()) outputs[r.key.trim()] = r.value
      if (rgPassword) outputs.password = '******'
      setRegResult({
        reachable: true,
        database_exists: rgProvides === 'postgres' && hasCreds(outputs),
        missing_privileges: [],
        error: '',
      })
      setRegPhase('done')
      void load()
    } catch (err) {
      if (axios.isAxiosError(err) && err.response?.status === 400) {
        const data = err.response.data as Record<string, unknown> | undefined
        if (data && ('reachable' in data || 'Reachable' in data)) {
          setRegResult(normalizeCheckResult(data))
          setRegPhase('failed')
          return
        }
      }
      message.error(apiErrorMessage(err, '登记外部服务失败'))
      setRegPhase('form')
    }
  }

  const finishReg = () => {
    message.success(`外部服务 ${rgName.trim()} 已登记`)
    setRegOpen(false)
  }

  // ---- check modal ----

  const checkSvc = checkName ? services.find((s) => s.name === checkName) : undefined
  const checkResult = checkName ? checks[checkName] : undefined

  const openCheck = async (svc: ExternalServiceView) => {
    setCheckName(svc.name)
    const cached = checks[svc.name]
    if (!cached || cached === 'pending') {
      setCheckLoading(true)
      await runCheck(svc.name)
      setCheckLoading(false)
    }
  }

  const recheck = async () => {
    if (!checkName) return
    setCheckLoading(true)
    await runCheck(checkName)
    setCheckLoading(false)
    message.info(`已对 ${checkName} 重新发起校验`)
  }

  // ---- SQL script modal ----

  const generateSql = async (consumers: string[]) => {
    if (!sqlName) return
    if (consumers.length === 0) {
      setSqlScript('-- 请至少选择一个消费方')
      return
    }
    setSqlLoading(true)
    try {
      const res = await externalServiceSQLScript(sqlName, consumers)
      setSqlScript(res.data.script ?? '')
    } catch (err) {
      message.error(apiErrorMessage(err, '生成建库脚本失败'))
      setSqlScript('')
    } finally {
      setSqlLoading(false)
    }
  }

  const openSql = (svc: ExternalServiceView) => {
    const consumers = consumersOf(svc.name)
    setSqlName(svc.name)
    setSqlConsumers(consumers)
    const sel = consumers.slice(0, 2)
    setSqlSel(sel)
    setSqlCustom('')
    setSqlScript('')
    if (sel.length > 0) void generateSql(sel)
    else setSqlScript('-- 请至少选择一个消费方')
  }

  const toggleConsumer = (c: string) => {
    setSqlSel((prev) => (prev.includes(c) ? prev.filter((x) => x !== c) : [...prev, c]))
  }

  const addCustomConsumer = () => {
    const c = sqlCustom.trim()
    if (!c) return
    if (!sqlConsumers.includes(c)) setSqlConsumers((prev) => [...prev, c])
    setSqlSel((prev) => (prev.includes(c) ? prev : [...prev, c]))
    setSqlCustom('')
  }

  const copySql = async () => {
    const ok = await copyText(sqlScript)
    if (ok) message.success('建库脚本已复制到剪贴板')
    else message.error('复制失败，请手动选择代码')
  }

  // ---- delete ----

  const doDelete = async (svc: ExternalServiceView) => {
    try {
      await deleteExternalService(svc.name)
      message.info(`外部服务 ${svc.name} 已删除`)
      if (checkName === svc.name) setCheckName(null)
      if (sqlName === svc.name) setSqlName(null)
      void load()
    } catch (err) {
      message.error(apiErrorMessage(err, '删除外部服务失败'))
    }
  }

  // ---- table ----

  const columns: TableProps<ExternalServiceView>['columns'] = [
    {
      title: '名称',
      dataIndex: 'name',
      render: (name: string, s) => (
        <div>
          <Typography.Text strong style={{ fontFamily: 'var(--mono)' }}>
            {name}
          </Typography.Text>
          <div style={{ fontSize: 12, color: '#9ca3af', marginTop: 3 }}>
            {Object.keys(outputsOf(s)).length} 个输出 · {consumersOf(name).length} 个消费方
          </div>
        </div>
      ),
    },
    {
      title: 'provides',
      dataIndex: 'provides',
      width: 110,
      render: (p: string) => <Tag color={providesColors[p] ?? 'default'}>{p}</Tag>,
    },
    {
      title: '版本',
      dataIndex: 'version',
      width: 100,
      render: (v: string) => (
        <span style={{ fontFamily: 'var(--mono)', fontSize: 12.5 }}>{v || '—'}</span>
      ),
    },
    {
      title: '地址',
      key: 'addr',
      width: 180,
      render: (_: unknown, s) => (
        <span style={{ fontFamily: 'var(--mono)', fontSize: 12.5 }}>{addrOf(s)}</span>
      ),
    },
    {
      title: '健康状态',
      key: 'health',
      width: 140,
      render: (_: unknown, s) => {
        const h = healthTag(s, checks[s.name])
        return (
          <div>
            <Tag color={h.color}>{h.label}</Tag>
            {h.sub && <div style={{ fontSize: 12, color: '#9ca3af', marginTop: 3 }}>{h.sub}</div>}
          </div>
        )
      },
    },
    {
      title: '操作',
      key: 'actions',
      width: 280,
      render: (_: unknown, s) => {
        const sqlable = s.provides === 'postgres' || s.provides === 'mysql'
        return (
          <span onClick={(e) => e.stopPropagation()}>
            <Space size={0}>
              <Button type="link" size="small" onClick={() => navigate(`/adoptions?external=${encodeURIComponent(s.name)}`)}>
                迁移
              </Button>
              <Button type="link" size="small" onClick={() => openCheck(s)}>
                校验
              </Button>
              <Button
                type="link"
                size="small"
                disabled={!sqlable}
                title={sqlable ? undefined : '该类型无建库脚本'}
                onClick={() => openSql(s)}
              >
                建库脚本
              </Button>
              <Popconfirm
                title={`删除外部服务 ${s.name}？`}
                description="删除后绑定该服务的实例将无法解析依赖。平台不会删除外部数据库本身。"
                okText="删除"
                okButtonProps={{ danger: true }}
                cancelText="取消"
                onConfirm={() => doDelete(s)}
              >
                <Button type="link" size="small" danger>
                  删除
                </Button>
              </Popconfirm>
            </Space>
          </span>
        )
      },
    },
  ]

  const regFullCheck =
    rgProvides === 'postgres' &&
    hasCreds({
      ...Object.fromEntries(rgOutputs.filter((r) => r.key.trim()).map((r) => [r.key.trim(), r.value])),
      ...(rgPassword ? { password: rgPassword } : {}),
    })

  return (
    <div>
      {/* Page head (design: external-services.html). */}
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: 16,
          flexWrap: 'wrap',
          marginBottom: 16,
        }}
      >
        <Typography.Text type="secondary" style={{ fontSize: 13 }}>
          共 {services.length} 个外部服务 · 健康 {stats.ok} · 权限不足 {stats.priv} · 不可达 {stats.down} · 平台不安装 / 不升级 / 不备份外部服务
        </Typography.Text>
        <Button type="primary" onClick={openReg}>
          <Plus size={16} />
          登记外部服务
        </Button>
      </div>

      <Alert
        type="info"
        showIcon
        icon={<Info size={16} />}
        style={{ marginBottom: 16 }}
        message={
          <span>
            外部服务可被实例绑定、被健康检查。登记时平台立即校验连通性、库是否存在、账号权限是否满足，不满足将<strong>拒绝登记</strong>
            并列出缺少的权限。库与账号需由客户 DBA 预先创建（D-26），平台不接触外部数据库管理员账号。
          </span>
        }
      />

      <Table
        rowKey="name"
        size="small"
        loading={loading}
        columns={columns}
        dataSource={services}
        onRow={(s) => ({ onClick: () => openCheck(s), style: { cursor: 'pointer' } })}
        scroll={{ y: TABLE_SCROLL_Y }}
        pagination={{ pageSize: 20, showSizeChanger: false }}
      />

      <div
        style={{
          marginTop: 12,
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
        }}
      >
        <Typography.Text type="secondary" style={{ fontSize: 12 }}>
          显示 {services.length} 条，共 {services.length} 条 · 健康状态为登记时校验结果，可按需复检
        </Typography.Text>
        <Button type="link" size="small" style={{ padding: 0 }} onClick={() => navigate('/instances')}>
          查看实例绑定 →
        </Button>
      </div>

      {/* Register modal (design: external-services.html). */}
      <Modal
        title="登记外部服务"
        open={regOpen}
        width={680}
        onCancel={() => setRegOpen(false)}
        footer={
          regPhase === 'form'
            ? [
                <Button key="cancel" onClick={() => setRegOpen(false)}>
                  取消
                </Button>,
                <Button key="ok" type="primary" onClick={doRegister}>
                  <ShieldCheck size={15} />
                  登记并校验
                </Button>,
              ]
            : regPhase === 'done'
              ? [
                  <Button key="finish" type="primary" onClick={finishReg}>
                    完成
                  </Button>,
                ]
              : regPhase === 'failed'
                ? [
                    <Button key="back" type="primary" onClick={() => setRegPhase('form')}>
                      返回修改
                    </Button>,
                  ]
                : null
        }
      >
        {regPhase === 'form' && (
          <div>
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12, marginBottom: 16 }}>
              <div>
                <div style={{ fontSize: 13, fontWeight: 500, marginBottom: 6 }}>
                  名称 <span style={{ color: '#dc2626' }}>*</span>
                </div>
                <Input
                  placeholder="customer-pg"
                  style={{ fontFamily: 'var(--mono)' }}
                  status={rgSubmitted && rgNameInvalid ? 'error' : undefined}
                  value={rgName}
                  onChange={(e) => setRgName(e.target.value)}
                />
                {rgSubmitted && rgNameInvalid && (
                  <div style={{ fontSize: 12, color: '#dc2626', marginTop: 5 }}>名称已存在或为空。</div>
                )}
              </div>
              <div>
                <div style={{ fontSize: 13, fontWeight: 500, marginBottom: 6 }}>
                  provides <span style={{ color: '#dc2626' }}>*</span>
                </div>
                <Select
                  style={{ width: '100%' }}
                  value={rgProvides}
                  onChange={onProvides}
                  options={['postgres', 'mysql', 'redis', 'http'].map((p) => ({ value: p, label: p }))}
                />
              </div>
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12, marginBottom: 16 }}>
              <div>
                <div style={{ fontSize: 13, fontWeight: 500, marginBottom: 6 }}>版本</div>
                <Input
                  placeholder="16.4"
                  style={{ fontFamily: 'var(--mono)' }}
                  value={rgVersion}
                  onChange={(e) => setRgVersion(e.target.value)}
                />
              </div>
              <div>
                <div style={{ fontSize: 13, fontWeight: 500, marginBottom: 6 }}>health · TCP</div>
                <Space.Compact style={{ width: '100%' }}>
                  <Input
                    placeholder="host"
                    style={{ fontFamily: 'var(--mono)', flex: 2 }}
                    value={rgHost}
                    onChange={(e) => setRgHost(e.target.value)}
                  />
                  <InputNumber
                    placeholder="port"
                    min={1}
                    max={65535}
                    style={{ fontFamily: 'var(--mono)', flex: 1 }}
                    value={rgPort}
                    onChange={(v) => setRgPort(v ?? 5432)}
                  />
                </Space.Compact>
              </div>
            </div>
            <div style={{ marginBottom: 16 }}>
              <div style={{ fontSize: 13, fontWeight: 500, marginBottom: 6 }}>outputs（键值）</div>
              {rgOutputs.map((row, i) => (
                <div key={i} style={{ display: 'flex', gap: 8, marginBottom: 8, alignItems: 'center' }}>
                  <Input
                    placeholder="键"
                    style={{ fontFamily: 'var(--mono)', flex: '0 0 40%' }}
                    value={row.key}
                    onChange={(e) =>
                      setRgOutputs((prev) => prev.map((r, j) => (j === i ? { ...r, key: e.target.value } : r)))
                    }
                  />
                  <Input
                    placeholder="值"
                    style={{ fontFamily: 'var(--mono)', flex: 1 }}
                    value={row.value}
                    onChange={(e) =>
                      setRgOutputs((prev) => prev.map((r, j) => (j === i ? { ...r, value: e.target.value } : r)))
                    }
                  />
                  <Button
                    title="移除"
                    onClick={() => setRgOutputs((prev) => prev.filter((_, j) => j !== i))}
                  >
                    <Trash2 size={14} />
                  </Button>
                </div>
              ))}
              <Button size="small" onClick={() => setRgOutputs((prev) => [...prev, { key: '', value: '' }])}>
                <Plus size={14} />
                添加输出
              </Button>
              <div style={{ fontSize: 12, color: '#9ca3af', marginTop: 5 }}>
                至少包含 host。password 等密钥请用下方 secret 字段，不要写明文输出。
              </div>
            </div>
            <div
              style={{
                border: '1px solid #eef0f3',
                borderRadius: 9,
                padding: '12px 14px',
                background: '#fafbfc',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: 7, fontSize: 13, fontWeight: 600, marginBottom: 8 }}>
                <Lock size={15} style={{ color: '#d97706' }} />
                password（secret · 只写）
              </div>
              <Input.Password
                placeholder="账号口令"
                style={{ fontFamily: 'var(--mono)' }}
                value={rgPassword}
                onChange={(e) => setRgPassword(e.target.value)}
              />
              <div style={{ fontSize: 12, color: '#9ca3af', marginTop: 8, lineHeight: 1.6 }}>
                保存后不可读：平台以主密钥加密存储，outputs 中仅保留 <Typography.Text code>secretRef</Typography.Text> 引用，API 响应掩码为{' '}
                <Typography.Text code>******</Typography.Text>。
              </div>
            </div>
          </div>
        )}
        {regPhase === 'checking' && (
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, padding: '12px 0' }}>
            <Spin size="small" />
            <Typography.Text type="secondary">正在校验连通性 / 库存在 / 账号权限…</Typography.Text>
          </div>
        )}
        {(regPhase === 'done' || regPhase === 'failed') && regResult && (
          <div>
            {regPhase === 'done' && (
              <Alert
                type="success"
                showIcon
                style={{ marginBottom: 16 }}
                message={
                  <span>
                    <strong>校验通过，已登记。</strong>secret 已密封存储，outputs 中 password 仅保留 secretRef 引用。
                  </span>
                }
              />
            )}
            <CheckRows
              result={regResult}
              provides={rgProvides}
              addr={`${rgHost}:${rgPort}`}
              database={String(rgOutputs.find((r) => r.key.trim() === 'database')?.value ?? '')}
              fullCheck={regFullCheck}
            />
            <CheckSummary result={regResult} fullCheck={regFullCheck} />
          </div>
        )}
      </Modal>

      {/* Check result modal (design: external-services.html). */}
      <Modal
        title={
          <span>
            校验结果 ·{' '}
            <Typography.Text style={{ fontFamily: 'var(--mono)' }}>{checkName}</Typography.Text>
          </span>
        }
        open={checkName !== null}
        width={560}
        onCancel={() => setCheckName(null)}
        footer={[
          <Button key="recheck" onClick={recheck} loading={checkLoading}>
            <RefreshCw size={14} />
            重新校验
          </Button>,
          <Button key="close" type="primary" onClick={() => setCheckName(null)}>
            关闭
          </Button>,
        ]}
      >
        {checkSvc && (
          <Spin spinning={checkLoading}>
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
              {checkSvc.provides} {checkSvc.version} · {addrOf(checkSvc)}
            </Typography.Text>
            {checkResult && checkResult !== 'pending' ? (
              <>
                <CheckRows
                  result={checkResult}
                  provides={checkSvc.provides}
                  addr={addrOf(checkSvc)}
                  database={String(outputsOf(checkSvc).database ?? '')}
                  fullCheck={checkSvc.provides === 'postgres' && hasCreds(outputsOf(checkSvc))}
                />
                <CheckSummary
                  result={checkResult}
                  fullCheck={checkSvc.provides === 'postgres' && hasCreds(outputsOf(checkSvc))}
                />
              </>
            ) : (
              !checkLoading && (
                <div style={{ padding: '12px 0' }}>
                  <Typography.Text type="secondary">暂无校验结果，请点击「重新校验」。</Typography.Text>
                </div>
              )
            )}
          </Spin>
        )}
      </Modal>

      {/* SQL script modal (design: external-services.html). */}
      <Modal
        title={
          <span>
            建库脚本 ·{' '}
            <Typography.Text style={{ fontFamily: 'var(--mono)' }}>{sqlName}</Typography.Text>
          </span>
        }
        open={sqlName !== null}
        width={680}
        onCancel={() => setSqlName(null)}
        footer={[
          <Button key="copy" onClick={copySql} disabled={!sqlScript}>
            <Copy size={14} />
            复制脚本
          </Button>,
          <Button key="close" type="primary" onClick={() => setSqlName(null)}>
            关闭
          </Button>,
        ]}
      >
        <Typography.Text type="secondary" style={{ fontSize: 12, display: 'block', marginBottom: 12 }}>
          选择消费方（对应 <Typography.Text code>?consumers=a,b</Typography.Text>），脚本按数据库类型生成。口令占位{' '}
          <Typography.Text code>:password</Typography.Text> 由 DBA 执行时替换。
        </Typography.Text>
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 14 }}>
          {sqlConsumers.map((c) => {
            const on = sqlSel.includes(c)
            return (
              <span
                key={c}
                onClick={() => toggleConsumer(c)}
                style={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: 6,
                  border: `1px solid ${on ? '#5e6ad2' : '#e5e7eb'}`,
                  borderRadius: 8,
                  padding: '5px 11px',
                  fontSize: 12.5,
                  cursor: 'pointer',
                  color: on ? '#5e6ad2' : '#6b7280',
                  background: on ? '#eef0fb' : '#fff',
                  fontWeight: on ? 600 : 400,
                }}
              >
                {on ? <Check size={14} /> : <Plus size={14} />}
                {c}
              </span>
            )
          })}
          {sqlConsumers.length === 0 && (
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
              暂无绑定该服务的实例，可手动输入消费方名。
            </Typography.Text>
          )}
        </div>
        <Space.Compact style={{ width: '100%', marginBottom: 14 }}>
          <Input
            placeholder="消费方名（如 system-server）"
            value={sqlCustom}
            onChange={(e) => setSqlCustom(e.target.value)}
            onPressEnter={addCustomConsumer}
          />
          <Button onClick={addCustomConsumer}>添加</Button>
          <Button type="primary" loading={sqlLoading} onClick={() => generateSql(sqlSel)}>
            生成脚本
          </Button>
        </Space.Compact>
        <Spin spinning={sqlLoading}>
          <pre style={codeBlockStyle} dangerouslySetInnerHTML={{ __html: highlightSQL(sqlScript) }} />
        </Spin>
        <div style={{ fontSize: 12, color: '#9ca3af', marginTop: 10, lineHeight: 1.6 }}>
          平台只生成脚本，不执行建库（bind.provision 执行留 P3/P6）。第一版支持 PostgreSQL 与 MySQL；MySQL 仅 TCP 校验（驱动许可限制）。
        </div>
      </Modal>
    </div>
  )
}
