import { useCallback, useEffect, useMemo, useState } from 'react'
import {
  Alert,
  Button,
  Card,
  Checkbox,
  Descriptions,
  Input,
  Modal,
  Popconfirm,
  Segmented,
  Select,
  Space,
  Table,
  Tag,
  Typography,
  message,
} from 'antd'
import type { TableProps } from 'antd'
import { useNavigate } from 'react-router-dom'
import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  FileText,
  GitBranch,
  Package,
  Plus,
  RefreshCw,
  Shield,
  Terminal,
  Trash2,
} from 'lucide-react'
import {
  apiErrorMessage,
  checkRouteConflicts,
  deleteGatewayRoute,
  getDeployment,
  getPackage,
  listGatewayRoutes,
  listProducts,
  registerGatewayRoute,
  type DeploymentView,
  type GatewayRouteView,
  type PackageDetail,
  type RouteEntry,
} from '../api/client'
import { asRecord, parseYamlMini } from '../lib/yamlmini'
import { TABLE_SCROLL_Y } from '../layout'
import {
  paramDefaults,
  parsePackageGateway,
  renderPortTemplate,
} from './Products'

// RouteRow unifies custom (registered GatewayRoute) and package-declared
// routes (aggregated from installed products' component packages).
interface RouteRow {
  key: string
  name: string
  sub: string
  host: string
  path: string
  port: string
  upstream: string
  source: 'custom' | 'package'
  from: string
  snippet: string
}

// normPath mirrors the design's normalization: leading + trailing slash.
function normPath(p: string): string {
  let t = (p || '').trim()
  if (t && !t.startsWith('/')) t = `/${t}`
  if (t && !t.endsWith('/')) t = `${t}/`
  return t
}

// yamlScalar quotes a string for safe inclusion in the generated manifest.
function yamlScalar(v: string): string {
  const t = v.trim()
  if (t === '') return '""'
  if (/^-?\d+(\.\d+)?$/.test(t)) return t
  if (/^[A-Za-z0-9_][A-Za-z0-9_.\-/]*$/.test(t) && !/^(true|false|null|yes|no|~)$/i.test(t)) return t
  return JSON.stringify(t)
}

const YAML_TEMPLATE = `apiVersion: opsx.suaniao.tech/v1alpha1
kind: GatewayRoute
metadata:
  name: custom-report
host: ""
path: /report/
port: 9100
upstream: 10.20.0.30:9100
`

type ConflictLevel = 'idle' | 'green' | 'yellow' | 'red'

interface ConflictState {
  level: ConflictLevel
  title: string
  desc: string
  loading: boolean
  error: string
}

const IDLE_CONFLICT: ConflictState = {
  level: 'idle',
  title: '',
  desc: '填写主机与路径后自动执行冲突检查（D-32）。',
  loading: false,
  error: '',
}

export default function GatewayRoutes() {
  const navigate = useNavigate()
  const [customRoutes, setCustomRoutes] = useState<GatewayRouteView[]>([])
  const [pkgRoutes, setPkgRoutes] = useState<RouteRow[]>([])
  const [loading, setLoading] = useState(false)
  const [lastRefresh, setLastRefresh] = useState<Date | null>(null)

  // Filters (design: gateway-routes.html filter bar).
  const [search, setSearch] = useState('')
  const [sourceFilter, setSourceFilter] = useState<string>()

  // Register modal.
  const [regOpen, setRegOpen] = useState(false)
  const [regMode, setRegMode] = useState<'form' | 'yaml'>('form')
  const [rName, setRName] = useState('')
  const [rHost, setRHost] = useState('')
  const [rPath, setRPath] = useState('')
  const [rPort, setRPort] = useState('')
  const [rUpstream, setRUpstream] = useState('')
  const [rYaml, setRYaml] = useState(YAML_TEMPLATE)
  const [regBusy, setRegBusy] = useState(false)
  const [conflict, setConflict] = useState<ConflictState>(IDLE_CONFLICT)
  const [nestConfirmed, setNestConfirmed] = useState(false)

  // Package route detail modal.
  const [viewRow, setViewRow] = useState<RouteRow | null>(null)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const res = await listGatewayRoutes()
      setCustomRoutes(res.data.gateway_routes ?? res.data.routes ?? [])
      setLastRefresh(new Date())
    } catch (err) {
      message.error(apiErrorMessage(err, '加载网关路由失败'))
    }
    // Package-declared routes: aggregate the gateway block of every
    // installed product component's package (read-only summary).
    try {
      const pres = await listProducts()
      const products = pres.data.products ?? []
      const depCache = new Map<string, DeploymentView>()
      const pkgCache = new Map<string, PackageDetail>()
      const rows: RouteRow[] = []
      for (const p of products) {
        for (const c of p.components ?? []) {
          if (!c.deployment_id) continue
          let dep = depCache.get(c.deployment_id)
          if (!dep) {
            dep = await getDeployment(c.deployment_id)
              .then((r) => r.data)
              .catch(() => undefined)
            if (!dep) continue
            depCache.set(c.deployment_id, dep)
          }
          let pkg = pkgCache.get(dep.package_id)
          if (!pkg) {
            pkg = await getPackage(dep.package_id)
              .then((r) => r.data)
              .catch(() => undefined)
            if (!pkg) continue
            pkgCache.set(dep.package_id, pkg)
          }
          const routes = parsePackageGateway(pkg.manifest)
          if (routes.length === 0) continue
          const values = { ...paramDefaults(pkg.manifest), ...(dep.values ?? {}) }
          for (const r of routes) {
            rows.push({
              key: `${p.name}/${c.component}/${r.path}`,
              name: c.component,
              sub: p.name,
              host: '',
              path: r.path,
              port: renderPortTemplate(r.port, values),
              upstream: '由网关包渲染',
              source: 'package',
              from: pkg.package.name,
              snippet: r.snippet,
            })
          }
        }
      }
      setPkgRoutes(rows)
    } catch {
      // products API unavailable (501 before Task 9): custom list still works
    }
    setLoading(false)
  }, [])

  useEffect(() => {
    void load()
  }, [load])

  const rows = useMemo<RouteRow[]>(() => {
    const custom: RouteRow[] = customRoutes.map((r) => ({
      key: `custom:${r.name}`,
      name: r.name,
      sub: 'GatewayRoute',
      host: r.host,
      path: r.path,
      port: String(r.port),
      upstream: r.upstream,
      source: 'custom',
      from: 'GatewayRoute',
      snippet: '',
    }))
    return [...pkgRoutes, ...custom]
  }, [customRoutes, pkgRoutes])

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase()
    return rows.filter((r) => {
      if (sourceFilter && r.source !== sourceFilter) return false
      if (q && !`${r.name} ${r.host} ${r.path}`.toLowerCase().includes(q)) return false
      return true
    })
  }, [rows, search, sourceFilter])

  const stats = useMemo(() => {
    const pkg = rows.filter((r) => r.source === 'package').length
    return { pkg, custom: rows.length - pkg }
  }, [rows])

  // ---- register modal ----

  const openRegister = () => {
    setRegMode('form')
    setRName('')
    setRHost('')
    setRPath('')
    setRPort('')
    setRUpstream('')
    setRYaml(YAML_TEMPLATE)
    setConflict(IDLE_CONFLICT)
    setNestConfirmed(false)
    setRegOpen(true)
  }

  // candidate is the route being registered, derived from the form fields
  // or parsed out of the YAML text (best-effort, for the live conflict check).
  const candidate = useMemo(() => {
    if (regMode === 'form') {
      return {
        name: rName.trim(),
        host: rHost.trim(),
        path: rPath.trim(),
        port: rPort.trim(),
        upstream: rUpstream.trim(),
      }
    }
    try {
      const rec = asRecord(parseYamlMini(rYaml))
      if (!rec) return null
      const meta = asRecord(rec.metadata)
      return {
        name: typeof meta?.name === 'string' ? meta.name.trim() : '',
        host: typeof rec.host === 'string' ? rec.host.trim() : '',
        path: typeof rec.path === 'string' ? rec.path.trim() : '',
        port: rec.port === undefined || rec.port === null ? '' : String(rec.port),
        upstream: typeof rec.upstream === 'string' ? rec.upstream.trim() : '',
      }
    } catch {
      return null
    }
  }, [regMode, rName, rHost, rPath, rPort, rUpstream, rYaml])

  // Live conflict check (debounced): existing routes + candidate are sent
  // to the backend check-conflicts endpoint; only conflicts involving the
  // candidate drive the three-state panel (D-32).
  useEffect(() => {
    if (!regOpen) return
    if (!candidate || !candidate.path) {
      setConflict(IDLE_CONFLICT)
      return
    }
    const cand = candidate
    const t = window.setTimeout(async () => {
      const src = cand.name || '(待登记)'
      const entries: RouteEntry[] = rows.map((r) => ({ host: r.host, path: r.path, source: r.name }))
      entries.push({ host: cand.host, path: cand.path, source: src })
      setConflict((prev) => ({ ...prev, loading: true, error: '' }))
      try {
        const res = await checkRouteConflicts(entries)
        const mine = (res.data.conflicts ?? []).filter((c) => c.a === src || c.b === src)
        const blocking = mine.filter((c) => !c.nested)
        const nested = mine.filter((c) => c.nested)
        const pathOf = (source: string) => rows.find((r) => r.name === source)?.path ?? source
        if (blocking.length > 0) {
          const others = blocking.map((c) => {
            const other = c.a === src ? c.b : c.a
            return `${other}（${pathOf(other)}）`
          })
          setConflict({
            level: 'red',
            title: '冲突 · 阻止部署',
            desc: `主机与路径完全相同：${others.join('、')}。相同主机和路径为冲突，阻止部署，请修改路径。`,
            loading: false,
            error: '',
          })
        } else if (nested.length > 0) {
          const candPath = normPath(cand.path)
          const rel = nested.map((c) => {
            const other = c.a === src ? c.b : c.a
            const otherPath = normPath(pathOf(other))
            return otherPath !== '/' && candPath.startsWith(otherPath)
              ? `${otherPath} ⊃ ${candPath}`
              : `${candPath} ⊃ ${otherPath}`
          })
          setConflict({
            level: 'yellow',
            title: '前缀嵌套 · 需确认',
            desc: `路径前缀嵌套：${rel.join('；')}。允许部署，但预检提示，需操作人确认后方可登记。`,
            loading: false,
            error: '',
          })
        } else {
          setConflict({
            level: 'green',
            title: '无冲突 · 可登记',
            desc: `主机 ${cand.host || '默认'} 与路径 ${cand.path} 均不与既有路由重叠，可直接登记。`,
            loading: false,
            error: '',
          })
        }
      } catch (err) {
        setConflict({
          level: 'idle',
          title: '',
          desc: '',
          loading: false,
          error: apiErrorMessage(err, '冲突检查失败'),
        })
      }
    }, 400)
    return () => window.clearTimeout(t)
  }, [regOpen, candidate, rows])

  useEffect(() => {
    if (conflict.level !== 'yellow') setNestConfirmed(false)
  }, [conflict.level])

  const nameOk = Boolean(candidate?.name)
  const pathOk = Boolean(candidate?.path)
  const portOk = Boolean(candidate && /^\d+$/.test(candidate.port) && Number(candidate.port) >= 1 && Number(candidate.port) <= 65535)
  const upstreamOk = regMode === 'yaml' || Boolean(candidate?.upstream)
  const baseOk = nameOk && pathOk && portOk && upstreamOk
  const canSubmit =
    baseOk &&
    !conflict.loading &&
    !conflict.error &&
    (conflict.level === 'green' || (conflict.level === 'yellow' && nestConfirmed))

  const regHint = conflict.error
    ? '冲突检查失败，请重试'
    : conflict.level === 'red'
      ? '存在相同路径冲突，无法登记'
      : conflict.level === 'yellow'
        ? nestConfirmed
          ? '已确认嵌套，可登记'
          : '需勾选确认后方可登记'
        : baseOk
          ? '预检通过，可登记'
          : '请填写名称、路径与有效端口'

  const buildManifest = (): string => {
    if (!candidate) return ''
    const lines = [
      'apiVersion: opsx.suaniao.tech/v1alpha1',
      'kind: GatewayRoute',
      'metadata:',
      `  name: ${yamlScalar(candidate.name)}`,
    ]
    if (candidate.host) lines.push(`host: ${yamlScalar(candidate.host)}`)
    lines.push(
      `path: ${yamlScalar(normPath(candidate.path))}`,
      `port: ${Number(candidate.port)}`,
      `upstream: ${yamlScalar(candidate.upstream)}`,
    )
    return lines.join('\n')
  }

  const doRegister = async () => {
    if (!canSubmit || !candidate) return
    setRegBusy(true)
    try {
      const manifest = regMode === 'form' ? buildManifest() : rYaml
      const res = await registerGatewayRoute(manifest)
      message.success(`路由 ${candidate.name} 已登记为 GatewayRoute`)
      const warnings = res.data?.warnings
      if (warnings && warnings.length > 0) message.warning(warnings.join('；'))
      setRegOpen(false)
      void load()
    } catch (err) {
      message.error(apiErrorMessage(err, '登记路由失败'))
    } finally {
      setRegBusy(false)
    }
  }

  // loadExample fills the form against the current route set so the three
  // conflict states can be reproduced (design: segmented example loader).
  const loadExample = (kind: 'exact' | 'nested' | 'clear') => {
    const base = rows[0]
    const host = base?.host ?? ''
    setRegMode('form')
    if (kind === 'exact') {
      setRName(base ? `${base.name}-copy` : 'system-api-copy')
      setRHost(host)
      setRPath(base?.path ?? '/system-api/')
      setRPort(base?.port || '48085')
      setRUpstream('10.20.0.40:48085')
    } else if (kind === 'nested') {
      setRName(base ? `${base.name}-v2` : 'system-api-v2')
      setRHost(host)
      setRPath(`${normPath(base?.path ?? '/system-api/')}v2/`)
      setRPort(base?.port || '48085')
      setRUpstream('10.20.0.41:48085')
    } else {
      setRName('custom-grafana')
      setRHost(host)
      setRPath('/grafana/')
      setRPort('3000')
      setRUpstream('10.20.0.32:3000')
    }
  }

  const doDelete = async (name: string) => {
    try {
      await deleteGatewayRoute(name)
      message.success(`路由 ${name} 已删除`)
      void load()
    } catch (err) {
      message.error(apiErrorMessage(err, '删除路由失败'))
    }
  }

  // ---- table ----

  const columns: TableProps<RouteRow>['columns'] = [
    {
      title: '名称',
      dataIndex: 'name',
      render: (name: string, r) => (
        <div>
          <Typography.Text strong style={{ fontFamily: 'var(--mono)' }}>
            {name}
          </Typography.Text>
          <div style={{ fontSize: 11, color: '#9ca3af', fontFamily: 'var(--mono)' }}>{r.sub}</div>
        </div>
      ),
    },
    {
      title: '主机',
      dataIndex: 'host',
      width: 180,
      render: (h: string) =>
        h ? (
          <span style={{ fontFamily: 'var(--mono)', fontSize: 12 }}>{h}</span>
        ) : (
          <span style={{ fontSize: 12, color: '#9ca3af' }}>默认</span>
        ),
    },
    {
      title: '路径',
      dataIndex: 'path',
      render: (p: string, r) => (
        <div>
          <span style={{ fontFamily: 'var(--mono)' }}>{p}</span>
          {r.snippet && (
            <div style={{ fontSize: 11, color: '#9ca3af', fontFamily: 'var(--mono)', marginTop: 4 }}>
              snippet: {r.snippet}
            </div>
          )}
        </div>
      ),
    },
    {
      title: '端口',
      dataIndex: 'port',
      width: 110,
      render: (p: string) => <span style={{ fontFamily: 'var(--mono)', fontSize: 12 }}>{p}</span>,
    },
    {
      title: 'upstream',
      dataIndex: 'upstream',
      render: (u: string) => (
        <span style={{ fontFamily: 'var(--mono)', fontSize: 12, color: '#6b7280' }}>{u || '-'}</span>
      ),
    },
    {
      title: '来源',
      key: 'source',
      width: 140,
      render: (_: unknown, r) => (
        <div>
          {r.source === 'package' ? <Tag color="blue">包声明</Tag> : <Tag color="purple">自定义</Tag>}
          <div style={{ fontSize: 11, color: '#9ca3af', fontFamily: 'var(--mono)', marginTop: 4 }}>
            {r.from}
          </div>
        </div>
      ),
    },
    {
      title: '操作',
      key: 'actions',
      width: 150,
      render: (_: unknown, r) =>
        r.source === 'custom' ? (
          <Popconfirm title={`确认删除路由 ${r.name}？`} onConfirm={() => doDelete(r.name)}>
            <Button type="link" size="small" danger icon={<Trash2 size={13} />}>
              删除
            </Button>
          </Popconfirm>
        ) : (
          <Button type="link" size="small" icon={<FileText size={13} />} onClick={() => setViewRow(r)}>
            查看
          </Button>
        ),
    },
  ]

  const conflictAlert = () => {
    if (conflict.error) {
      return <Alert type="error" showIcon message="冲突检查失败" description={conflict.error} />
    }
    if (conflict.loading) {
      return <Alert type="info" showIcon message="正在执行冲突检查…" />
    }
    if (conflict.level === 'idle') {
      return <Alert type="info" showIcon message={conflict.desc} />
    }
    const type = conflict.level === 'red' ? 'error' : conflict.level === 'yellow' ? 'warning' : 'success'
    return <Alert type={type} showIcon message={conflict.title} description={conflict.desc} />
  }

  return (
    <div>
      {/* Page head (design: gateway-routes.html). */}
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
          共 {rows.length} 条路由 · 包声明 {stats.pkg} · 自定义 {stats.custom}
        </Typography.Text>
        <Space>
          <Button icon={<Package size={14} />} onClick={() => navigate('/products')}>
            产品版本
          </Button>
          <Button type="primary" icon={<Plus size={14} />} onClick={openRegister}>
            登记路由
          </Button>
        </Space>
      </div>

      <Alert
        style={{ marginBottom: 16 }}
        type="info"
        showIcon
        message={
          <span>
            agora 统一网关只做 <span style={{ fontFamily: 'var(--mono)' }}>proxy_pass</span>
            ，由网关包（<span style={{ fontFamily: 'var(--mono)' }}>agora-edge</span>，
            <span style={{ fontFamily: 'var(--mono)' }}>role: gateway</span>）汇总同站点所有路由，渲染{' '}
            <span style={{ fontFamily: 'var(--mono)' }}>conf.d</span> 配置。
            <strong>冲突检查在预检阶段执行（D-32）</strong>；
            <span style={{ fontFamily: 'var(--mono)' }}>nginx -t</span>{' '}
            作为最后一道防线保留，执行层见 P6。手工写进网关目录的片段会被漂移检测发现。
          </span>
        }
      />

      {/* Filter bar. */}
      <Card size="small" style={{ marginBottom: 16 }} styles={{ body: { padding: 12 } }}>
        <Space wrap>
          <Input
            allowClear
            placeholder="搜索名称 / 主机 / 路径"
            style={{ width: 260 }}
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
          <Select
            allowClear
            placeholder="全部来源"
            style={{ width: 150 }}
            value={sourceFilter}
            onChange={setSourceFilter}
            options={[
              { value: 'package', label: '包声明' },
              { value: 'custom', label: '自定义' },
            ]}
          />
          <Button onClick={() => load()}>刷新</Button>
          {lastRefresh && (
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
              上次刷新 {lastRefresh.toLocaleTimeString('zh-CN', { hour12: false })}
            </Typography.Text>
          )}
          <Typography.Text type="secondary" style={{ fontSize: 12 }}>
            客户自定义路由必须登记为 <span style={{ fontFamily: 'var(--mono)' }}>kind: GatewayRoute</span>
            ，参与同样的冲突检查
          </Typography.Text>
        </Space>
      </Card>

      <Table
        rowKey="key"
        size="small"
        loading={loading}
        columns={columns}
        dataSource={filtered}
        scroll={{ y: TABLE_SCROLL_Y }}
        pagination={{ pageSize: 20, showSizeChanger: false }}
      />

      {/* Conflict check three-state examples (design: D-32 card). */}
      <Card
        size="small"
        style={{ marginTop: 16 }}
        title={
          <span>
            <GitBranch size={14} style={{ verticalAlign: '-2px', marginRight: 6 }} />
            路由冲突检查 · 三态示例（D-32）
          </span>
        }
      >
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 14 }}>
          <div style={{ border: '1px solid #fecaca', borderRadius: 9, padding: '12px 14px', background: '#fef2f2' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 7, fontSize: 12, fontWeight: 600, marginBottom: 6, color: '#dc2626' }}>
              <AlertCircle size={14} /> 相同路径 · 阻止部署
            </div>
            <div style={{ fontFamily: 'var(--mono)', fontSize: 12, color: '#6b7280', marginBottom: 6 }}>
              agora.example.com /system-api/
            </div>
            <div style={{ fontSize: 12, lineHeight: 1.6 }}>
              主机与路径与既有路由 <span style={{ fontFamily: 'var(--mono)' }}>system-api</span> 完全相同 →{' '}
              <strong>冲突，阻止部署</strong>，登记按钮禁用。
            </div>
          </div>
          <div style={{ border: '1px solid #fde68a', borderRadius: 9, padding: '12px 14px', background: '#fffbeb' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 7, fontSize: 12, fontWeight: 600, marginBottom: 6, color: '#d97706' }}>
              <AlertTriangle size={14} /> 前缀嵌套 · 需确认
            </div>
            <div style={{ fontFamily: 'var(--mono)', fontSize: 12, color: '#6b7280', marginBottom: 6 }}>
              /system-api/ ⊃ /system-api/v2/
            </div>
            <div style={{ fontSize: 12, lineHeight: 1.6 }}>
              路径前缀嵌套 → <strong>允许，预检提示</strong>，由操作人勾选确认后方可登记。
            </div>
          </div>
          <div style={{ border: '1px solid #bbf7d0', borderRadius: 9, padding: '12px 14px', background: '#ecfdf3' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 7, fontSize: 12, fontWeight: 600, marginBottom: 6, color: '#16a34a' }}>
              <CheckCircle2 size={14} /> 无冲突 · 可登记
            </div>
            <div style={{ fontFamily: 'var(--mono)', fontSize: 12, color: '#6b7280', marginBottom: 6 }}>
              agora.example.com /grafana/
            </div>
            <div style={{ fontSize: 12, lineHeight: 1.6 }}>
              主机与路径均不与既有路由重叠（根路由 <span style={{ fontFamily: 'var(--mono)' }}>/</span>{' '}
              为静态 fallback，不计入嵌套）→ <strong>无冲突</strong>，可直接登记。
            </div>
          </div>
        </div>
      </Card>

      {/* Drift detection + gateway snippet (design: bottom info cards). */}
      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 14, marginTop: 16 }}>
        <Card
          size="small"
          title={
            <span>
              <RefreshCw size={14} style={{ verticalAlign: '-2px', marginRight: 6 }} />
              漂移检测
            </span>
          }
        >
          <Typography.Text type="secondary" style={{ fontSize: 12, lineHeight: 1.8 }}>
            每次渲染记录配置哈希，agent 定期比对。发现手工改动时告警并展示差异，由操作人选择覆盖回去或接受现状（D-29）。接受时平台把手工改动转换为参数或补丁记录。
          </Typography.Text>
        </Card>
        <Card
          size="small"
          title={
            <span>
              <Terminal size={14} style={{ verticalAlign: '-2px', marginRight: 6 }} />
              网关配置片段（示意）
            </span>
          }
        >
          <pre
            style={{
              background: '#0f172a',
              color: '#e2e8f0',
              borderRadius: 9,
              padding: '12px 14px',
              fontFamily: 'var(--mono)',
              fontSize: 12,
              lineHeight: 1.7,
              overflow: 'auto',
              margin: 0,
            }}
          >
            <span style={{ color: '#64748b' }}># conf.d/system-api.conf（由平台渲染）</span>
            {'\n'}location /system-api/ {'{\n'}
            {'  '}proxy_pass http://system_server_upstream;{'\n'}
            {'}\n'}
            <span style={{ color: '#64748b' }}># nginx -t 通过后热加载</span>
          </pre>
        </Card>
      </div>

      <div style={{ marginTop: 12, display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
        <Typography.Text type="secondary" style={{ fontSize: 12 }}>
          显示 {filtered.length} 条，共 {rows.length} 条 · 自定义路由参与预检冲突检查
        </Typography.Text>
        <Button type="link" size="small" style={{ padding: 0 }} onClick={() => navigate('/external-services')}>
          查看外部服务 →
        </Button>
      </div>

      {/* Register modal (design: form + live conflict panel). */}
      <Modal
        title="登记自定义路由"
        open={regOpen}
        width={760}
        onCancel={() => setRegOpen(false)}
        styles={{ body: { maxHeight: 'calc(88vh - 170px)', overflowY: 'auto' } }}
        footer={
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <span style={{ fontSize: 12, color: '#9ca3af', marginRight: 'auto' }}>{regHint}</span>
            <Button onClick={() => setRegOpen(false)}>取消</Button>
            <Button type="primary" loading={regBusy} disabled={!canSubmit} onClick={doRegister}>
              登记路由
            </Button>
          </div>
        }
      >
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 16, gap: 12, flexWrap: 'wrap' }}>
          <span style={{ fontSize: 12, color: '#6b7280' }}>填写后实时执行冲突检查。也可载入示例：</span>
          <Space>
            <Segmented
              size="small"
              value={regMode}
              onChange={(v) => setRegMode(v as 'form' | 'yaml')}
              options={[
                { value: 'form', label: '表单' },
                { value: 'yaml', label: 'YAML' },
              ]}
            />
            <Segmented
              size="small"
              value={undefined}
              onChange={(v) => loadExample(v as 'exact' | 'nested' | 'clear')}
              options={[
                { value: 'exact', label: '相同路径' },
                { value: 'nested', label: '前缀嵌套' },
                { value: 'clear', label: '无冲突' },
              ]}
            />
          </Space>
        </div>
        {regMode === 'form' ? (
          <>
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 14 }}>
              <div>
                <div style={{ fontSize: 12, color: '#6b7280', marginBottom: 6 }}>
                  名称<span style={{ color: '#dc2626' }}>*</span>
                </div>
                <Input
                  style={{ fontFamily: 'var(--mono)' }}
                  placeholder="如 custom-report"
                  value={rName}
                  onChange={(e) => setRName(e.target.value)}
                />
              </div>
              <div>
                <div style={{ fontSize: 12, color: '#6b7280', marginBottom: 6 }}>主机（留空为默认主机）</div>
                <Input
                  style={{ fontFamily: 'var(--mono)' }}
                  placeholder="如 agora.example.com"
                  value={rHost}
                  onChange={(e) => setRHost(e.target.value)}
                />
              </div>
              <div>
                <div style={{ fontSize: 12, color: '#6b7280', marginBottom: 6 }}>
                  路径<span style={{ color: '#dc2626' }}>*</span>
                </div>
                <Input
                  style={{ fontFamily: 'var(--mono)' }}
                  placeholder="/report/"
                  value={rPath}
                  onChange={(e) => setRPath(e.target.value)}
                />
              </div>
              <div>
                <div style={{ fontSize: 12, color: '#6b7280', marginBottom: 6 }}>
                  端口<span style={{ color: '#dc2626' }}>*</span>
                </div>
                <Input
                  style={{ fontFamily: 'var(--mono)' }}
                  placeholder="9100"
                  value={rPort}
                  onChange={(e) => setRPort(e.target.value)}
                />
              </div>
            </div>
            <div style={{ marginTop: 14 }}>
              <div style={{ fontSize: 12, color: '#6b7280', marginBottom: 6 }}>
                upstream（地址:端口，多个用逗号分隔）<span style={{ color: '#dc2626' }}>*</span>
              </div>
              <Input
                style={{ fontFamily: 'var(--mono)' }}
                placeholder="10.20.0.30:9100"
                value={rUpstream}
                onChange={(e) => setRUpstream(e.target.value)}
              />
            </div>
          </>
        ) : (
          <div>
            <div style={{ fontSize: 12, color: '#6b7280', marginBottom: 6 }}>
              GatewayRoute manifest（apiVersion: opsx.suaniao.tech/v1alpha1 · kind: GatewayRoute）
            </div>
            <Input.TextArea
              rows={10}
              value={rYaml}
              onChange={(e) => setRYaml(e.target.value)}
              style={{ fontFamily: 'var(--mono)', fontSize: 12 }}
            />
          </div>
        )}

        <div style={{ fontSize: 13, fontWeight: 600, margin: '16px 0 8px' }}>
          <Shield size={14} style={{ verticalAlign: '-2px', marginRight: 6 }} />
          冲突检查面板
        </div>
        {conflictAlert()}
        {conflict.level === 'yellow' && (
          <div style={{ marginTop: 8 }}>
            <Checkbox checked={nestConfirmed} onChange={(e) => setNestConfirmed(e.target.checked)}>
              我已知晓路径前缀嵌套，确认允许该路由与既有路由共存
            </Checkbox>
          </div>
        )}
      </Modal>

      {/* Package route detail (read-only). */}
      <Modal
        title={viewRow ? `包声明路由 · ${viewRow.name}` : '包声明路由'}
        open={viewRow !== null}
        width={560}
        onCancel={() => setViewRow(null)}
        footer={[
          <Button key="products" type="primary" onClick={() => navigate('/products')}>
            前往产品版本
          </Button>,
          <Button key="close" onClick={() => setViewRow(null)}>
            关闭
          </Button>,
        ]}
      >
        {viewRow && (
          <>
            <Alert
              style={{ marginBottom: 16 }}
              type="info"
              showIcon
              message="包声明路由由安装包管理，请在产品版本中调整。"
            />
            <Descriptions
              bordered
              size="small"
              column={1}
              items={[
                { key: 'path', label: '路径', children: <span style={{ fontFamily: 'var(--mono)' }}>{viewRow.path}</span> },
                { key: 'port', label: '端口', children: <span style={{ fontFamily: 'var(--mono)' }}>{viewRow.port}</span> },
                {
                  key: 'snippet',
                  label: 'snippet',
                  children: viewRow.snippet ? <span style={{ fontFamily: 'var(--mono)' }}>{viewRow.snippet}</span> : '-',
                },
                { key: 'host', label: '主机', children: viewRow.host || '默认（同机网关）' },
                { key: 'product', label: '产品', children: viewRow.sub },
                { key: 'component', label: '组件', children: <span style={{ fontFamily: 'var(--mono)' }}>{viewRow.name}</span> },
                { key: 'package', label: '安装包', children: viewRow.from },
              ]}
            />
          </>
        )}
      </Modal>
    </div>
  )
}