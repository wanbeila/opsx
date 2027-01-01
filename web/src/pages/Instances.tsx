import { isAxiosError } from 'axios'
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  Alert,
  Button,
  Card,
  Checkbox,
  Collapse,
  Descriptions,
  Drawer,
  Input,
  InputNumber,
  Modal,
  Popconfirm,
  Radio,
  Select,
  Space,
  Spin,
  Switch,
  Table,
  Tag,
  Tooltip,
  Typography,
  message,
} from 'antd'
import type { TableProps } from 'antd'
import { useNavigate } from 'react-router-dom'
import {
  notifyError,
  approvalPending,
  createDeployment,
  deleteDeployment,
  deployDeployment,
  deploymentPreview,
  getDeployment,
  getPackage,
  getSSHComposeLogs,
  getSSHComposeStatus,
  listDeployments,
  listExternalServices,
  listMaintenance,
  listNodes,
  listPackages,
  retryWhenApproved,
  rollbackDeployment,
  submitDeploymentAction,
  setDeploymentMaintenance,
  clearDeploymentMaintenance,
  syncDeploymentStatus,
  upgradeDeployment,
  type DeploymentLifecycleAction,
  type DeploymentPreview,
  type DeploymentView,
  type ExternalServiceView,
  type NodeView,
  type PackageView,
  type SSHComposeContainerStatus,
  type SSHOneShotCredentials,
} from '../api/client'
import { asRecord, asStringList, yamlField } from '../lib/yamlmini'
import { TABLE_SCROLL_Y } from '../layout'
import AutoRefreshControl from '../components/AutoRefreshControl'
import { InstanceDriftPanel } from './Drift'

// Per-node rollout state (store.DeploymentNode.Status).
const nodeStatusMeta: Record<string, { label: string; color: string }> = {
  pending: { label: '等待中', color: 'default' },
  deploying: { label: '部署中', color: 'processing' },
  running: { label: '运行中', color: 'success' },
  stopped: { label: '已停止', color: 'default' },
  pushed: { label: '已推送包', color: 'cyan' },
  failed: { label: '失败', color: 'error' },
  rolled_back: { label: '已回滚', color: 'warning' },
  unknown: { label: '待核实', color: 'warning' },
}

const actionLabel: Record<DeploymentLifecycleAction, string> = {
  start: '启动', stop: '停止', restart: '重启', uninstall: '卸载',
}
const taskStatusLabel: Record<string, string> = {
  pending: '已提交', running: '执行中', succeeded: '已成功', failed: '失败', cancelled: '已取消', unknown: '结果未知',
}

function taskLink(id: string, label: string) {
  return <a href={`/tasks?task_id=${encodeURIComponent(id)}`}>{label}</a>
}

const statusFilterOptions = [
  { value: 'running', label: '运行中' },
  { value: 'stopped', label: '已停止' },
  { value: 'pushed', label: '已推送包' },
  { value: 'deploying', label: '部署中' },
  { value: 'failed', label: '失败' },
  { value: 'rolled_back', label: '已回滚' },
  { value: 'unknown', label: '待核实' },
  { value: 'pending', label: '等待中' },
  { value: 'none', label: '未部署' },
]

const runtimeColors: Record<string, string> = {
  systemd: 'blue',
  compose: 'purple',
}

// aggregateStatus folds per-node state into one list-level Tag: an active
// rollout wins, then failures, then rollbacks, then pending nodes.
// Exported for the config-group "affected deployments" panel.
export function aggregateStatus(dep: DeploymentView): { key: string; label: string; color: string } {
  const ns = dep.nodes ?? []
  if (ns.length === 0) return { key: 'none', label: '未部署', color: 'default' }
  const count = (s: string) => ns.filter((n) => n.status === s).length
  const deploying = count('deploying')
  const failed = count('failed')
  const unknown = count('unknown')
  const rolledBack = count('rolled_back')
  const pending = count('pending')
  const pushed = count('pushed')
  const stopped = count('stopped')
  if (deploying > 0) return { key: 'deploying', label: `部署中 ${deploying}/${ns.length}`, color: 'processing' }
  if (failed > 0) return { key: 'failed', label: `失败 ${failed}/${ns.length}`, color: 'error' }
  if (unknown > 0) return { key: 'unknown', label: unknown === ns.length ? '待核实' : `待核实 ${unknown}/${ns.length}`, color: 'warning' }
  if (rolledBack > 0) return { key: 'rolled_back', label: `已回滚 ${rolledBack}/${ns.length}`, color: 'warning' }
  if (pending > 0) return { key: 'pending', label: `等待中 ${pending}/${ns.length}`, color: 'default' }
  if (count('running') === ns.length) return { key: 'running', label: '运行中', color: 'success' }
  if (stopped > 0 && count('running') + stopped === ns.length) {
    return {
      key: 'stopped',
      label: stopped === ns.length ? '已停止' : `已停止 ${stopped}/${ns.length}`,
      color: 'default',
    }
  }
  if (pushed > 0 && count('running') + pushed + stopped === ns.length) {
    return {
      key: 'pushed',
      label: pushed === ns.length ? '已推送包' : `已推送 ${pushed}/${ns.length}`,
      color: 'cyan',
    }
  }
  return { key: 'unknown', label: '未知', color: 'default' }
}

function uniqueVersions(dep: DeploymentView): string[] {
  return Array.from(new Set((dep.nodes ?? []).map((n) => n.current_version).filter(Boolean)))
}

function uniquePendingVersions(dep: DeploymentView): string[] {
  return Array.from(new Set((dep.nodes ?? []).map((n) => n.pending_version).filter((v): v is string => Boolean(v))))
}

function canRollback(dep: DeploymentView): boolean {
  return (dep.nodes ?? []).some((n) => Boolean(n.previous_version))
}

function formatTime(iso: string): string {
  if (!iso) return '-'
  return new Date(iso).toLocaleString('zh-CN', { hour12: false })
}

// detectRuntimes extracts the runtime names declared under the top-level
// `runtimes:` mapping of a package.yaml manifest. The web bundle has no
// YAML parser; manifests are machine-generated with 2-space indentation,
// so a scoped line scan is enough. Best-effort: the create form always
// allows manual selection.
function detectRuntimes(manifest: string): string[] {
  const lines = manifest.split(/\r?\n/)
  const start = lines.findIndex((l) => /^runtimes:\s*(#.*)?$/.test(l))
  if (start < 0) return []
  const names: string[] = []
  for (let i = start + 1; i < lines.length; i++) {
    const line = lines[i]
    if (/^\S/.test(line)) break // next top-level key ends the mapping
    const m = /^ {2}([A-Za-z0-9_-]+):/.exec(line)
    if (m) names.push(m[1])
  }
  return names
}

// RequireSpec is one package dependency (requires block, spec 9.1): at
// deploy time the name is bound to a running deployment or an external
// service whose provides/version satisfy the declaration.
interface RequireSpec {
  name: string
  provides: string[]
  version: string
  optional: boolean
}

// detectRequires extracts the requires mapping from a package.yaml
// manifest with the scoped YAML-subset reader (best-effort, same
// philosophy as detectRuntimes).
function detectRequires(manifest: string): RequireSpec[] {
  let raw: unknown
  try {
    raw = yamlField(manifest, 'requires')
  } catch {
    return []
  }
  const rec = asRecord(raw)
  if (!rec) return []
  return Object.entries(rec).map(([name, v]) => {
    const spec = asRecord(v) ?? {}
    return {
      name,
      provides: asStringList(spec.provides),
      version: typeof spec.version === 'string' ? spec.version : '',
      optional: spec.optional === true,
    }
  })
}

// SecretParamSpec is one write-only secret parameter (params properties
// with secret: true, spec section 5).
interface SecretParamSpec {
  name: string
  title: string
  description: string
  generate: string
  scope: string
  siteKey: string
  required: boolean
}

function detectSecretParams(manifest: string): SecretParamSpec[] {
  let raw: unknown
  try {
    raw = yamlField(manifest, 'params')
  } catch {
    return []
  }
  const schema = asRecord(raw)
  if (!schema) return []
  const props = asRecord(schema.properties) ?? {}
  const required = asStringList(schema.required)
  const out: SecretParamSpec[] = []
  for (const [name, v] of Object.entries(props)) {
    const spec = asRecord(v)
    if (!spec || spec.secret !== true) continue
    out.push({
      name,
      title: typeof spec.title === 'string' ? spec.title : name,
      description: typeof spec.description === 'string' ? spec.description : '',
      generate: typeof spec.generate === 'string' ? spec.generate : '',
      scope: typeof spec.scope === 'string' ? spec.scope : '',
      siteKey: typeof spec.siteKey === 'string' ? spec.siteKey : '',
      required: required.includes(name),
    })
  }
  return out
}

// stripBindPrefix turns the editor's kind-prefixed Select values
// (dep:<name> / ext:<name>) back into the plain target names the bind
// contract expects.
function stripBindPrefix(bindings: Record<string, string>): Record<string, string> {
  const bind: Record<string, string> = {}
  for (const [k, v] of Object.entries(bindings)) {
    if (v) bind[k] = v.replace(/^(dep|ext):/, '')
  }
  return bind
}

// BindingEditor renders the package requires list (each dependency bound
// to a running deployment or an external service, optional may stay
// empty) plus write-only secret parameter inputs (M3-P2 Task 12).
function BindingEditor({
  requires,
  secrets,
  bindings,
  onBindings,
  secretValues,
  onSecretValues,
  deployments,
  externalServices,
  upgradeMode,
}: {
  requires: RequireSpec[]
  secrets: SecretParamSpec[]
  bindings: Record<string, string>
  onBindings: (next: Record<string, string>) => void
  secretValues: Record<string, string>
  onSecretValues: (next: Record<string, string>) => void
  deployments: DeploymentView[]
  externalServices: ExternalServiceView[]
  upgradeMode?: boolean
}) {
  if (requires.length === 0 && secrets.length === 0) return null
  const running = deployments.filter((d) => aggregateStatus(d).key === 'running')
  const options = [
    {
      label: '运行中部署',
      options: running.map((d) => ({ value: `dep:${d.name}`, label: d.name })),
    },
    {
      label: '外部服务',
      options: externalServices.map((s) => ({
        value: `ext:${s.name}`,
        label: `${s.name}（${s.provides}）`,
      })),
    },
  ]
  return (
    <>
      {requires.length > 0 && (
        <div>
          <Typography.Text type="secondary">依赖绑定（requires）</Typography.Text>
          <Space direction="vertical" style={{ width: '100%', marginTop: 6 }} size={8}>
            {requires.map((r) => (
              <div key={r.name}>
                <div
                  style={{
                    fontSize: 12,
                    marginBottom: 4,
                    display: 'flex',
                    alignItems: 'center',
                    gap: 6,
                    flexWrap: 'wrap',
                  }}
                >
                  <Typography.Text strong style={{ fontFamily: 'var(--mono)', fontSize: 12 }}>
                    {r.name}
                  </Typography.Text>
                  {r.provides.map((p) => (
                    <Tag key={p} color="blue">
                      {p}
                    </Tag>
                  ))}
                  {r.version && (
                    <Typography.Text code style={{ fontSize: 11 }}>
                      {r.version}
                    </Typography.Text>
                  )}
                  {r.optional ? (
                    <Tag>optional</Tag>
                  ) : (
                    <span style={{ color: '#dc2626' }}>*</span>
                  )}
                </div>
                <Select
                  allowClear
                  showSearch
                  optionFilterProp="label"
                  placeholder={r.optional ? '可选依赖，留空跳过' : '选择运行中部署或外部服务'}
                  style={{ width: '100%' }}
                  value={bindings[r.name] || undefined}
                  onChange={(v) => onBindings({ ...bindings, [r.name]: v ?? '' })}
                  options={options}
                />
              </div>
            ))}
          </Space>
        </div>
      )}
      {secrets.length > 0 && (
        <div>
          <Typography.Text type="secondary">密钥参数（secret · 只写）</Typography.Text>
          <Space direction="vertical" style={{ width: '100%', marginTop: 6 }} size={8}>
            {secrets.map((s) => (
              <div key={s.name}>
                <div
                  style={{
                    fontSize: 12,
                    marginBottom: 4,
                    display: 'flex',
                    alignItems: 'center',
                    gap: 6,
                    flexWrap: 'wrap',
                  }}
                >
                  <span style={{ fontWeight: 500 }}>{s.title}</span>
                  <Typography.Text type="secondary" style={{ fontFamily: 'var(--mono)', fontSize: 11 }}>
                    {s.name}
                  </Typography.Text>
                  {s.scope === 'site' && s.siteKey && <Tag color="purple">site: {s.siteKey}</Tag>}
                  {s.required && <span style={{ color: '#dc2626' }}>*</span>}
                </div>
                <Input.Password
                  placeholder={
                    upgradeMode
                      ? '留空沿用当前值（只写）'
                      : s.generate
                        ? `平台自动生成（${s.generate}），可留空`
                        : '只写：保存后不可读'
                  }
                  value={secretValues[s.name] ?? ''}
                  onChange={(e) => onSecretValues({ ...secretValues, [s.name]: e.target.value })}
                />
                {s.description && (
                  <div style={{ fontSize: 12, color: '#9ca3af', marginTop: 4 }}>{s.description}</div>
                )}
              </div>
            ))}
          </Space>
        </div>
      )}
    </>
  )
}

// PreviewView renders a deployment plan: change summary plus the same
// steps/files/preflight collapse used by the package deploy modal.
function PreviewView({ preview }: { preview: DeploymentPreview }) {
  const changes = preview.changes ?? []
  return (
    <Space direction="vertical" style={{ width: '100%' }} size={12}>
      {changes.length > 0 ? (
        <Alert
          type="info"
          message={`变更摘要（${changes.length}）`}
          description={
            <ul style={{ margin: 0, paddingLeft: 20 }}>
              {changes.map((c, i) => (
                <li key={i}>{c}</li>
              ))}
            </ul>
          }
        />
      ) : (
        <Alert type="success" message="与当前版本一致，无文件变更" />
      )}
      {(preview.overwritten_drift ?? []).length > 0 && (
        <Alert
          type="warning"
          showIcon
          message="将被覆盖的手工改动"
          description={
            <ul style={{ margin: 0, paddingLeft: 20 }}>
              {(preview.overwritten_drift ?? []).map((p) => (
                <li key={p}>
                  <Typography.Text code>{p}</Typography.Text>
                </li>
              ))}
            </ul>
          }
        />
      )}
      {(preview.applied_patches ?? []).length > 0 && (
        <Alert
          type="success"
          showIcon
          message="保留的补丁"
          description={
            <ul style={{ margin: 0, paddingLeft: 20 }}>
              {(preview.applied_patches ?? []).map((p) => (
                <li key={p}>
                  <Typography.Text code>{p}</Typography.Text>
                </li>
              ))}
            </ul>
          }
        />
      )}
      <Collapse
        size="small"
        items={[
          {
            key: 'steps',
            label: `步骤（${preview.steps.length}）`,
            children: (
              <ol style={{ margin: 0, paddingLeft: 20, fontSize: 12 }}>
                {preview.steps.map((s) => (
                  <li key={s.id}>
                    <Typography.Text code>{s.module}</Typography.Text> {s.id}
                  </li>
                ))}
              </ol>
            ),
          },
          {
            key: 'files',
            label: `渲染文件（${preview.files.length}）`,
            children: preview.files.map((f) => (
              <div key={f.path} style={{ marginBottom: 8 }}>
                <Typography.Text code style={{ fontSize: 12 }}>
                  {f.path}（{f.mode}）
                </Typography.Text>
                <pre style={{ fontSize: 12, whiteSpace: 'pre-wrap', margin: '4px 0' }}>{f.content}</pre>
              </div>
            )),
          },
          {
            key: 'preflight',
            label: `预检（${preview.preflight.length}）`,
            children: (
              <ul style={{ margin: 0, paddingLeft: 20, fontSize: 12 }}>
                {preview.preflight.map((p, i) => (
                  <li key={i}>
                    {p.type}: {JSON.stringify(p.args)}
                  </li>
                ))}
              </ul>
            ),
          },
        ]}
      />
    </Space>
  )
}

export default function Instances() {
  const navigate = useNavigate()
  const [deployments, setDeployments] = useState<DeploymentView[]>([])
  const [maintenance, setMaintenance] = useState<Record<string, string>>({})
  const [packages, setPackages] = useState<PackageView[]>([])
  const [nodes, setNodes] = useState<NodeView[]>([])
  const [loading, setLoading] = useState(false)
  const [lastRefresh, setLastRefresh] = useState<Date | null>(null)
  // After a 202 action the list keeps refreshing for a short window so
  // rollout progress is visible even with the drawer closed.
  const [pollUntil, setPollUntil] = useState(0)
  const [busy, setBusy] = useState(false)

  // Filters (design: instances.html filter bar).
  const [search, setSearch] = useState('')
  const [pkgFilter, setPkgFilter] = useState<string>()
  const [groupFilter, setGroupFilter] = useState<string>()
  const [statusFilter, setStatusFilter] = useState<string>()

  // Create modal.
  const [createOpen, setCreateOpen] = useState(false)
  const [cName, setCName] = useState('')
  const [cPkgId, setCPkgId] = useState<string>()
  const [cRuntime, setCRuntime] = useState<string>()
  const [runtimeOptions, setRuntimeOptions] = useState<string[]>([])
  const [cTargetMode, setCTargetMode] = useState<'nodes' | 'group'>('nodes')
  const [cNodes, setCNodes] = useState<string[]>([])
  const [cGroup, setCGroup] = useState('')
  const [cReplicas, setCReplicas] = useState(1)
  const [cBatch, setCBatch] = useState(1)
  const [cMaxFailures, setCMaxFailures] = useState(0)
  const [cValues, setCValues] = useState('{}')
  const createPkgRef = useRef<string>()
  // Binding editor state (create): requires/secret specs come from the
  // picked package manifest; bindings keep dep:/ext: prefixes until submit.
  const [cRequires, setCRequires] = useState<RequireSpec[]>([])
  const [cSecrets, setCSecrets] = useState<SecretParamSpec[]>([])
  const [cBindings, setCBindings] = useState<Record<string, string>>({})
  const [cSecretValues, setCSecretValues] = useState<Record<string, string>>({})

  // External services available as binding targets.
  const [extServices, setExtServices] = useState<ExternalServiceView[]>([])

  // Detail drawer.
  const [detail, setDetail] = useState<DeploymentView | null>(null)
  const [changeOverride, setChangeOverride] = useState(false)
  const [detailOpen, setDetailOpen] = useState(false)

  // Upgrade modal.
  const [upgradeDep, setUpgradeDep] = useState<DeploymentView | null>(null)
  const [uPkgId, setUPkgId] = useState<string>()
  const [uPreview, setUPreview] = useState<DeploymentPreview | null>(null)
  // Binding editor state (upgrade), prefilled from the stored bind map.
  const [uRequires, setURequires] = useState<RequireSpec[]>([])
  const [uSecrets, setUSecrets] = useState<SecretParamSpec[]>([])
  const [uBindings, setUBindings] = useState<Record<string, string>>({})
  const [uSecretValues, setUSecretValues] = useState<Record<string, string>>({})
  const upgradePkgRef = useRef<string>()

  // Preview modal.
  const [previewDep, setPreviewDep] = useState<DeploymentView | null>(null)
  const [pPkgId, setPPkgId] = useState<string>()
  const [pData, setPData] = useState<DeploymentPreview | null>(null)
  const [pLoading, setPLoading] = useState(false)

  // SSH agentless compose status & logs inspector modal.
  const [sshInspectOpen, setSSHInspectOpen] = useState(false)
  const [sshInspectNodeId, setSSHInspectNodeId] = useState<string>('')
  const [sshInspectInstance, setSSHInspectInstance] = useState<string>('')
  const [sshInspectTail, setSSHInspectTail] = useState<number>(100)
  const [sshAuthType, setSSHAuthType] = useState<'key' | 'password'>('key')
  const [sshPassword, setSSHPassword] = useState('')
  const [sshPrivateKey, setSSHPrivateKey] = useState('')
  const [sshPassphrase, setSSHPassphrase] = useState('')
  const [sshContainers, setSSHContainers] = useState<SSHComposeContainerStatus[] | null>(null)
  const [sshInstanceDir, setSSHInstanceDir] = useState('')
  const [sshLogs, setSSHLogs] = useState<string | null>(null)
  const [sshStatusLoading, setSSHStatusLoading] = useState(false)
  const [sshLogsLoading, setSSHLogsLoading] = useState(false)

  const refresh = useCallback(async (quiet = false) => {
    if (!quiet) setLoading(true)
    try {
      const res = await listDeployments()
      setDeployments(res.data.deployments ?? [])
      const maint = await listMaintenance()
      const next: Record<string, string> = {}
      for (const row of maint.data.maintenance ?? []) {
        if (row.target_type === 'deployment') next[row.target_id] = row.until
      }
      setMaintenance(next)
      setLastRefresh(new Date())
    } catch (err) {
      if (!quiet) notifyError(message, err, '加载实例列表失败')
    } finally {
      if (!quiet) setLoading(false)
    }
  }, [])

  useEffect(() => {
    void refresh()
    listPackages()
      .then((res) => setPackages(res.data.packages ?? []))
      .catch(() => undefined)
    listNodes()
      .then((res) => setNodes(res.data.nodes ?? []))
      .catch(() => undefined)
    // Binding targets: registered external services (501 before the
    // M3-P2 API lands is tolerated silently).
    listExternalServices()
      .then((res) => setExtServices(res.data.external_services ?? []))
      .catch(() => undefined)
  }, [refresh])

  // loadBindingSpecs reads requires/secret params out of a package manifest.
  const loadBindingSpecs = useCallback(
    (pkgId: string): Promise<{ requires: RequireSpec[]; secrets: SecretParamSpec[] }> =>
      getPackage(pkgId)
        .then((res) => ({
          requires: detectRequires(res.data.manifest),
          secrets: detectSecretParams(res.data.manifest),
        }))
        .catch(() => ({ requires: [], secrets: [] })),
    [],
  )

  // Short list-polling window after an async action (deploy/upgrade/rollback).
  useEffect(() => {
    if (!pollUntil) return
    const t = window.setInterval(() => {
      if (Date.now() >= pollUntil) {
        setPollUntil(0)
        return
      }
      void refresh(true)
    }, 3000)
    return () => window.clearInterval(t)
  }, [pollUntil, refresh])

  // Ignore responses from a previous drawer, including stale 404s.
  const activeDetail = useRef<string>()
  const closeDetail = useCallback(() => {
    activeDetail.current = undefined
    setDetailOpen(false)
    setDetail(null)
  }, [])
  const refreshDetail = useCallback(async (id: string) => {
    if (activeDetail.current !== id) return
    try {
      const res = await getDeployment(id)
      if (activeDetail.current !== id) return
      setDetail(res.data)
      setDeployments((prev) => prev.map((d) => (d.id === id ? res.data : d)))
    } catch (err) {
      // Keep the last known state on transient errors.
      if (activeDetail.current === id && isAxiosError(err) && err.response?.status === 404) {
        closeDetail()
        message.info('实例不存在或不可见')
        void refresh(true)
      }
    }
  }, [closeDetail, refresh])
  const detailId = detail?.id
  useEffect(() => {
    if (!detailOpen || !detailId) return
    const t = window.setInterval(() => void refreshDetail(detailId), 3000)
    return () => window.clearInterval(t)
  }, [detailOpen, detailId, refreshDetail])

  const trackAsyncAction = () => {
    void refresh()
    setPollUntil(Date.now() + 30_000)
  }

  const pkgById = useMemo(() => new Map(packages.map((p) => [p.id, p])), [packages])
  const nodeById = useMemo(() => new Map(nodes.map((n) => [n.id, n])), [nodes])
  const sshNodes = useMemo(() => nodes.filter((n) => n.access_mode === 'ssh'), [nodes])
  const agentNodes = useMemo(() => nodes.filter((n) => n.access_mode !== 'ssh'), [nodes])

  const openSSHInspector = useCallback(
    (nodeId: string, instanceName: string) => {
      const target = nodeById.get(nodeId)
      setSSHInspectNodeId(nodeId)
      setSSHInspectInstance(instanceName)
      setSSHInspectTail(100)
      setSSHAuthType(target?.ssh?.auth_type ?? 'key')
      setSSHPassword('')
      setSSHPrivateKey('')
      setSSHPassphrase('')
      setSSHContainers(null)
      setSSHInstanceDir('')
      setSSHLogs(null)
      setSSHInspectOpen(true)
    },
    [nodeById],
  )

  const buildSSHInspectCreds = (): SSHOneShotCredentials | undefined | null => {
    const target = nodeById.get(sshInspectNodeId)
    const needsOneShot =
      target?.access_mode === 'ssh' &&
      (target.ssh?.credential_mode === 'ephemeral' || !target.ssh?.has_credential)
    if (!needsOneShot && !sshPassword && !sshPrivateKey.trim()) {
      return undefined
    }
    if (sshAuthType === 'password') {
      if (!sshPassword) {
        message.warning('该 SSH 节点为临时凭据模式，请输入 SSH 密码')
        return null
      }
      return { auth_type: 'password', password: sshPassword }
    }
    if (!sshPrivateKey.trim()) {
      message.warning('该 SSH 节点为临时凭据模式，请粘贴 SSH 私钥 PEM')
      return null
    }
    return {
      auth_type: 'key',
      private_key_pem: sshPrivateKey,
      ...(sshPassphrase ? { passphrase: sshPassphrase } : {}),
    }
  }

  const loadSSHComposeStatus = async () => {
    if (!sshInspectNodeId) {
      message.warning('请选择 SSH 节点')
      return
    }
    if (!sshInspectInstance.trim()) {
      message.warning('请输入实例名')
      return
    }
    const creds = buildSSHInspectCreds()
    if (creds === null) return
    setSSHStatusLoading(true)
    try {
      const res = await getSSHComposeStatus(sshInspectNodeId, sshInspectInstance.trim(), creds)
      setSSHContainers(res.data.containers ?? [])
      setSSHInstanceDir(res.data.instance_dir ?? '')
    } catch (err) {
      notifyError(message, err, '获取 SSH 容器状态失败')
    } finally {
      setSSHStatusLoading(false)
    }
  }

  const loadSSHComposeLogs = async () => {
    if (!sshInspectNodeId) {
      message.warning('请选择 SSH 节点')
      return
    }
    if (!sshInspectInstance.trim()) {
      message.warning('请输入实例名')
      return
    }
    const creds = buildSSHInspectCreds()
    if (creds === null) return
    setSSHLogsLoading(true)
    try {
      const res = await getSSHComposeLogs(
        sshInspectNodeId,
        sshInspectInstance.trim(),
        sshInspectTail,
        creds,
      )
      setSSHLogs(res.data.logs ?? '')
      setSSHInstanceDir(res.data.instance_dir ?? '')
    } catch (err) {
      notifyError(message, err, '获取 SSH 容器日志失败')
    } finally {
      setSSHLogsLoading(false)
    }
  }

  const nodeLabel = useCallback(
    (id: string) => {
      const n = nodeById.get(id)
      return n ? `${n.hostname} (${id.slice(0, 8)})` : id
    },
    [nodeById],
  )

  const groups = useMemo(
    () =>
      Array.from(
        new Set(deployments.map((d) => d.targets?.group).filter((g): g is string => Boolean(g))),
      ).sort(),
    [deployments],
  )

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase()
    return deployments.filter((d) => {
      if (pkgFilter && d.package_id !== pkgFilter) return false
      if (groupFilter && d.targets?.group !== groupFilter) return false
      if (statusFilter && aggregateStatus(d).key !== statusFilter) return false
      if (q) {
        const matchesNode = (id: string) =>
          id.toLowerCase().includes(q) ||
          (nodeById.get(id)?.hostname ?? '').toLowerCase().includes(q)
        const hit =
          d.name.toLowerCase().includes(q) ||
          (d.nodes ?? []).some((n) => matchesNode(n.node_id)) ||
          (d.targets?.nodes ?? []).some(matchesNode)
        if (!hit) return false
      }
      return true
    })
  }, [deployments, search, pkgFilter, groupFilter, statusFilter, nodeById])

  const stats = useMemo(() => {
    let running = 0
    let deploying = 0
    let failed = 0
    for (const d of deployments) {
      const k = aggregateStatus(d).key
      if (k === 'running') running++
      else if (k === 'deploying') deploying++
      else if (k === 'failed') failed++
    }
    return { running, deploying, failed }
  }, [deployments])

  // ---- actions ----

  const openDetail = async (id: string) => {
    activeDetail.current = id
    try {
      const res = await getDeployment(id)
      if (activeDetail.current !== id) return
      setDetail(res.data)
      setDetailOpen(true)
    } catch (err) {
      if (activeDetail.current !== id) return
      activeDetail.current = undefined
      notifyError(message, err, '加载实例详情失败')
    }
  }

  const doDeploy = async (dep: DeploymentView) => {
    try {
      const started = await retryWhenApproved((id) => deployDeployment(dep.id, changeOverride, id))
      if (approvalPending(started)) {
        message.info('已提交审批，等待另一位有权限的人')
        return
      }
      message.success('部署任务已提交，节点状态将自动刷新')
      trackAsyncAction()
    } catch (err) {
      notifyError(message, err, '提交部署失败')
    }
  }

  const [lifecycleBusy, setLifecycleBusy] = useState(false)
  const [uninstallPurge, setUninstallPurge] = useState(false)
  const [ephemeralOp, setEphemeralOp] = useState<{
    title: string
    nodes: NodeView[]
    onConfirm: (creds: Record<string, SSHOneShotCredentials>) => Promise<void>
  } | null>(null)
  const [ephemeralCreds, setEphemeralCreds] = useState<Record<string, SSHOneShotCredentials>>({})

  const ephemeralSSHNodesOf = (dep: DeploymentView): NodeView[] => {
    const ids = new Set<string>([...(dep.targets?.nodes ?? []), ...(dep.nodes ?? []).map((n) => n.node_id)])
    const out: NodeView[] = []
    for (const id of ids) {
      const n = nodeById.get(id)
      if (n && n.access_mode === 'ssh' && (n.ssh?.credential_mode === 'ephemeral' || !n.ssh?.has_credential)) {
        out.push(n)
      }
    }
    return out
  }

  const runWithOptionalSSHCreds = (
    dep: DeploymentView,
    title: string,
    exec: (creds?: Record<string, SSHOneShotCredentials>) => Promise<void>,
  ) => {
    const ephem = ephemeralSSHNodesOf(dep)
    if (ephem.length === 0) {
      void exec()
      return
    }
    const init: Record<string, SSHOneShotCredentials> = {}
    for (const n of ephem) {
      init[n.id] = { auth_type: n.ssh?.auth_type || 'key' }
    }
    setEphemeralCreds(init)
    setEphemeralOp({
      title,
      nodes: ephem,
      onConfirm: async (creds) => {
        await exec(creds)
      },
    })
  }

  const doRollback = (dep: DeploymentView) => {
    runWithOptionalSSHCreds(dep, `回滚实例 · ${dep.name}`, async (creds) => {
      setLifecycleBusy(true)
      try {
        const res = await rollbackDeployment(dep.id, changeOverride, creds)
        if (res.data.status === 'rolled_back') {
          const errs = (res.data.results ?? []).filter((r) => r.error || (r.status && r.status !== 'rolled_back'))
          if (errs.length > 0) {
            message.warning(`部分节点回滚失败：${errs.map((e) => e.error || e.status).join('；')}`)
          } else {
            message.success('SSH 实例已回滚到上一版本')
          }
          await refresh()
          if (detail?.id === dep.id) {
            const refreshed = await getDeployment(dep.id)
            setDetail(refreshed.data)
          }
        } else if (res.data.status === 'rolling_back') {
          message.success('回滚任务已提交，节点状态将自动刷新')
          trackAsyncAction()
        } else {
          const errs = (res.data.results ?? []).filter((r) => r.error || r.status === 'failed' || r.status === 'unknown')
          const detailText = errs.map((e) => e.error || (e.status === 'unknown' ? '待核实' : e.status)).filter(Boolean).join('；')
          message.warning(detailText ? `部分节点回滚失败或待核实：${detailText}` : '部分节点回滚失败或待核实')
          await refresh()
          if (detail?.id === dep.id) {
            const refreshed = await getDeployment(dep.id)
            setDetail(refreshed.data)
          }
        }
      } catch (err) {
        notifyError(message, err, '提交回滚失败')
      } finally {
        setLifecycleBusy(false)
      }
    })
  }

  const doLifecycleAction = (dep: DeploymentView, action: DeploymentLifecycleAction, removeVolumes = false) => {
    const label = actionLabel[action]
    runWithOptionalSSHCreds(dep, `${label}实例 · ${dep.name}`, async (creds) => {
      setLifecycleBusy(true)
      try {
        const res = await submitDeploymentAction(dep.id, {
          action,
          remove_volumes: removeVolumes,
          ...(creds && Object.keys(creds).length > 0 ? { ssh_credentials: creds } : {}),
        })
        if (res.pending) {
          message.info('卸载待审批，等待另一位有权限的人批准后，请再次确认卸载')
          return
        }
        const { results } = res
        if (!results.length) {
          message.warning(`${label}结果未知，请核查任务和实例状态`)
          return
        }
        const submitted = results.some((r) => r.outcome === 'submitted')
        const uncertain = results.some((r) => r.outcome === 'unknown' || r.outcome === 'failed')
        const labels = { submitted: '已提交', succeeded: '成功', failed: '失败', unknown: '结果未知' }
        if (!submitted && !uncertain) {
          message.success(`实例 ${dep.name} ${label}成功`)
        } else {
          message.open({
            type: uncertain ? 'warning' : 'info',
            duration: 8,
            content: (
              <div style={{ textAlign: 'left' }}>
                <strong>{dep.name} · {label}</strong>
                {results.map((r) => (
                  <div key={r.node_id}>
                    {nodeLabel(r.node_id)} · {r.task_id ? taskLink(r.task_id, labels[r.outcome]) : labels[r.outcome]}
                  </div>
                ))}
                {uncertain && <div>请核查任务和实例状态</div>}
              </div>
            ),
          })
        }
        if (res.deleted) {
          if (activeDetail.current === dep.id) closeDetail()
        } else {
          void refreshDetail(dep.id)
        }
        if (submitted) trackAsyncAction()
        else void refresh()
      } catch (err) {
        if (isAxiosError(err) && err.response && err.response.status < 500) {
          notifyError(message, err, `${label}请求被拒绝`)
        } else {
          message.warning(`${label}结果未知，请核查任务和实例状态`)
        }
      } finally {
        setLifecycleBusy(false)
      }
    })
  }

  const doSyncSSHStatus = (dep: DeploymentView) => {
    runWithOptionalSSHCreds(dep, `探测容器状态 · ${dep.name}`, async (creds) => {
      setLifecycleBusy(true)
      try {
        const res = await syncDeploymentStatus(dep.id, {
          ...(creds && Object.keys(creds).length > 0 ? { ssh_credentials: creds } : {}),
        })
        const errs = (res.data.results ?? []).filter((r) => r.error)
        if (errs.length > 0) {
          message.warning(`部分节点探测失败：${errs.map((e) => e.error).join('；')}`)
        } else {
          message.success('已同步目标主机容器运行状态')
        }
        await refresh()
        if (detail?.id === dep.id) {
          const refreshed = await getDeployment(dep.id)
          setDetail(refreshed.data)
        }
      } catch (err) {
        notifyError(message, err, '探测状态失败')
      } finally {
        setLifecycleBusy(false)
      }
    })
  }

  const doDelete = async (dep: DeploymentView) => {
    try {
      const deleted = await retryWhenApproved((id) => deleteDeployment(dep.id, id))
      if (approvalPending(deleted)) {
        message.info('已提交审批，等待另一位有权限的人')
        return
      }
      message.success('实例已删除')
      if (activeDetail.current === dep.id) closeDetail()
      void refresh()
    } catch (err) {
      notifyError(message, err, '删除实例失败')
    }
  }

  // ---- create ----

  const openCreate = () => {
    setCName('')
    setCPkgId(undefined)
    setCRuntime(undefined)
    setRuntimeOptions([])
    setCTargetMode('nodes')
    setCNodes([])
    setCGroup('')
    setCReplicas(1)
    setCBatch(1)
    setCMaxFailures(0)
    setCValues('{}')
    setCRequires([])
    setCSecrets([])
    setCBindings({})
    setCSecretValues({})
    createPkgRef.current = undefined
    setCreateOpen(true)
  }

  // Runtime follows the selected package: read its manifest and preselect
  // the first declared runtime (manual override stays possible). The same
  // manifest feeds the binding editor (requires + secret params).
  const onPickCreatePackage = (pkgId: string) => {
    setCPkgId(pkgId)
    setCRuntime(undefined)
    setRuntimeOptions([])
    setCRequires([])
    setCSecrets([])
    setCBindings({})
    setCSecretValues({})
    createPkgRef.current = pkgId
    getPackage(pkgId)
      .then((res) => {
        if (createPkgRef.current !== pkgId) return // a newer pick won
        const rts = detectRuntimes(res.data.manifest)
        if (rts.length > 0) {
          setRuntimeOptions(rts)
          setCRuntime(rts[0])
        }
        setCRequires(detectRequires(res.data.manifest))
        setCSecrets(detectSecretParams(res.data.manifest))
      })
      .catch(() => undefined)
  }

  const doCreate = async () => {
    if (!cName.trim()) {
      message.warning('请输入实例名称')
      return
    }
    if (!cPkgId) {
      message.warning('请选择安装包')
      return
    }
    if (!cRuntime) {
      message.warning('请选择运行时')
      return
    }
    if (cTargetMode === 'nodes' && cNodes.length === 0) {
      message.warning('请选择目标节点')
      return
    }
    if (cTargetMode === 'group' && !cGroup.trim()) {
      message.warning('请输入分组名')
      return
    }
    let values: Record<string, unknown>
    try {
      const parsed = JSON.parse(cValues)
      if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
        message.error('参数必须是 JSON 对象')
        return
      }
      values = parsed as Record<string, unknown>
    } catch {
      message.error('参数 JSON 格式错误')
      return
    }
    // Required dependencies must be bound; optional ones may stay empty.
    for (const r of cRequires) {
      if (!r.optional && !cBindings[r.name]) {
        message.warning(`请为依赖 ${r.name} 选择绑定目标`)
        return
      }
    }
    // Required secrets without a generator need a user value; generated
    // ones may stay empty (the control plane generates them).
    for (const s of cSecrets) {
      if (s.required && !s.generate && !(cSecretValues[s.name] ?? '').trim()) {
        message.warning(`请填写密钥参数 ${s.name}`)
        return
      }
    }
    // Secret inputs are write-only: merge non-empty values into values.
    for (const [k, v] of Object.entries(cSecretValues)) {
      if (v) values[k] = v
    }
    const bind = stripBindPrefix(cBindings)
    setBusy(true)
    try {
      await createDeployment({
        name: cName.trim(),
        package_id: cPkgId,
        runtime: cRuntime,
        targets: cTargetMode === 'nodes' ? { nodes: cNodes } : { group: cGroup.trim() },
        values,
        ...(Object.keys(bind).length > 0 ? { bind } : {}),
        rollout: { batch: cBatch, max_failures: cMaxFailures },
        replicas: cReplicas,
      })
      message.success('实例已创建')
      setCreateOpen(false)
      void refresh()
    } catch (err) {
      notifyError(message, err, '创建实例失败')
    } finally {
      setBusy(false)
    }
  }

  // ---- upgrade ----

  const openUpgrade = (dep: DeploymentView) => {
    setUpgradeDep(dep)
    setUPreview(null)
    setUSecretValues({})
    // Prefill the binding editor from the stored bind map; external
    // service targets get the ext: prefix, everything else dep:.
    const pre: Record<string, string> = {}
    for (const [k, v] of Object.entries(dep.bind ?? {})) {
      pre[k] = extServices.some((s) => s.name === v) ? `ext:${v}` : `dep:${v}`
    }
    setUBindings(pre)
    // Default to the newest other revision of the same package, if any.
    const current = pkgById.get(dep.package_id)
    const candidates = current
      ? packages.filter((p) => p.name === current.name && p.id !== dep.package_id)
      : []
    const target = candidates.length > 0 ? candidates[candidates.length - 1].id : dep.package_id
    setUPkgId(target)
    setURequires([])
    setUSecrets([])
    upgradePkgRef.current = target
    void loadBindingSpecs(target).then((specs) => {
      if (upgradePkgRef.current !== target) return
      setURequires(specs.requires)
      setUSecrets(specs.secrets)
    })
  }

  // onPickUpgradePackage reloads requires/secret specs for the new target
  // package, keeping bindings whose dependency is still declared.
  const onPickUpgradePackage = (pkgId: string) => {
    setUPkgId(pkgId)
    setUPreview(null)
    setUSecretValues({})
    upgradePkgRef.current = pkgId
    void loadBindingSpecs(pkgId).then((specs) => {
      if (upgradePkgRef.current !== pkgId) return
      setURequires(specs.requires)
      setUSecrets(specs.secrets)
      setUBindings((prev) => {
        const next: Record<string, string> = {}
        for (const r of specs.requires) {
          if (prev[r.name]) next[r.name] = prev[r.name]
        }
        return next
      })
    })
  }

  const doUpgradePreview = async () => {
    if (!upgradeDep || !uPkgId) return
    setBusy(true)
    try {
      const res = await deploymentPreview(upgradeDep.id, uPkgId)
      setUPreview(res.data)
    } catch (err) {
      notifyError(message, err, '预览失败')
    } finally {
      setBusy(false)
    }
  }

  const doUpgrade = async () => {
    if (!upgradeDep || !uPkgId) {
      message.warning('请选择目标版本')
      return
    }
    const targetDep = upgradeDep
    const targetPkgId = uPkgId
    for (const r of uRequires) {
      if (!r.optional && !uBindings[r.name]) {
        message.warning(`请为依赖 ${r.name} 选择绑定目标`)
        return
      }
    }
    const bind = stripBindPrefix(uBindings)
    // Write-only secrets: only non-empty inputs are submitted, empty keys
    // keep their current value.
    const secretValues: Record<string, unknown> = {}
    for (const [k, v] of Object.entries(uSecretValues)) {
      if (v) secretValues[k] = v
    }
    runWithOptionalSSHCreds(targetDep, `切换版本 · ${targetDep.name}`, async (creds) => {
      setBusy(true)
      try {
        const started = await retryWhenApproved((id) =>
          upgradeDeployment(targetDep.id, targetPkgId, {
            bind,
            values: secretValues,
            sshCredentials: creds,
            override: changeOverride,
            approvalId: id,
          }),
        )
        if (approvalPending(started)) {
          message.info('已提交审批，等待另一位有权限的人')
          return
        }
        message.success('版本切换任务已提交，节点状态将自动刷新')
        setUpgradeDep(null)
        trackAsyncAction()
      } catch (err) {
        notifyError(message, err, '提交版本切换失败')
      } finally {
        setBusy(false)
      }
    })
  }

  // ---- preview ----

  const loadPreview = async (dep: DeploymentView, pkgId: string) => {
    setPLoading(true)
    try {
      const res = await deploymentPreview(dep.id, pkgId)
      setPData(res.data)
    } catch (err) {
      notifyError(message, err, '预览失败')
      setPData(null)
    } finally {
      setPLoading(false)
    }
  }

  const openPreview = (dep: DeploymentView) => {
    setPreviewDep(dep)
    setPPkgId(dep.package_id)
    setPData(null)
    void loadPreview(dep, dep.package_id)
  }

  // ---- table columns ----

  const columns: TableProps<DeploymentView>['columns'] = [
    {
      title: '实例名',
      dataIndex: 'name',
      render: (name: string, d) => (
        <div>
          <Typography.Text strong>{name}</Typography.Text>
          <div style={{ fontSize: 12, color: '#9ca3af', fontFamily: 'var(--mono)' }}>
            {d.id.length > 16 ? `${d.id.slice(0, 16)}…` : d.id}
          </div>
        </div>
      ),
    },
    {
      title: '安装包',
      dataIndex: 'package_id',
      render: (id: string) => {
        const p = pkgById.get(id)
        return p ? (
          <div>
            <div>{p.name}</div>
            <div style={{ fontSize: 12, color: '#9ca3af' }}>
              {p.version}-{p.revision}
            </div>
          </div>
        ) : (
          <Typography.Text code style={{ fontSize: 12 }}>
            {id}
          </Typography.Text>
        )
      },
    },
    {
      title: '运行时',
      dataIndex: 'runtime',
      width: 100,
      render: (r: string) => <Tag color={runtimeColors[r] ?? 'default'}>{r}</Tag>,
    },
    {
      title: '目标',
      key: 'targets',
      width: 140,
      render: (_: unknown, d) =>
        d.targets?.group ? (
          <Tag color="blue">分组 {d.targets.group}</Tag>
        ) : (
          <Tooltip title={(d.targets?.nodes ?? []).map(nodeLabel).join('、')}>
            <Tag>{(d.targets?.nodes ?? []).length} 个节点</Tag>
          </Tooltip>
        ),
    },
    { title: '副本', dataIndex: 'replicas', width: 70 },
    {
      title: '状态',
      key: 'status',
      width: 130,
      render: (_: unknown, d) => {
        const s = aggregateStatus(d)
        return <Tag color={s.color}>{s.label}</Tag>
      },
    },
    {
      title: '当前版本',
      key: 'version',
      width: 130,
      render: (_: unknown, d) => {
        const vs = uniqueVersions(d)
        const pending = uniquePendingVersions(d)
        const current =
          vs.length === 0 ? (
            <span style={{ color: '#9ca3af' }}>-</span>
          ) : vs.length === 1 ? (
            <Typography.Text code style={{ fontSize: 12 }}>
              {vs[0]}
            </Typography.Text>
          ) : (
            <Tooltip title={vs.join('、')}>
              <Tag color="purple">{vs.length} 个版本</Tag>
            </Tooltip>
          )
        return (
          <Space size={4} wrap>
            {current}
            {pending.length > 0 && (
              <Tag color="gold" style={{ margin: 0 }}>
                待装 {pending.join('、')}
              </Tag>
            )}
          </Space>
        )
      },
    },
    {
      title: '维护',
      key: 'maintenance',
      width: 150,
      render: (_: unknown, d) => (
        <span onClick={(e) => e.stopPropagation()}>
          <Space size={6}>
            <Switch
              size="small"
              checked={Boolean(maintenance[d.id])}
              onChange={(on) => {
                const run = async () => {
                  if (on) {
                    const until = new Date(Date.now() + 60 * 60 * 1000).toISOString()
                    await setDeploymentMaintenance(d.id, until, 'manual')
                    message.success('已开启 1 小时维护')
                  } else {
                    await clearDeploymentMaintenance(d.id)
                    message.success('已关闭维护')
                  }
                  void refresh(true)
                }
                void run().catch((err) => notifyError(message, err, '更新维护模式失败'))
              }}
            />
            <span style={{ fontSize: 12, color: '#6b7280' }}>
              {maintenance[d.id]
                ? `至 ${new Date(maintenance[d.id]).toLocaleTimeString('zh-CN', { hour12: false })}`
                : '关闭'}
            </span>
          </Space>
        </span>
      ),
    },
    {
      title: '操作',
      key: 'actions',
      width: 280,
      render: (_: unknown, d) => {
        const agg = aggregateStatus(d)
        const deploying = agg.key === 'deploying'
        const rollbackable = canRollback(d)
        const targetIds = new Set<string>([
          ...(d.targets?.nodes ?? []),
          ...(d.nodes ?? []).map((n) => n.node_id),
        ])
        const hasSSH = Array.from(targetIds).some((id) => nodeById.get(id)?.access_mode === 'ssh')
        const isStopped = agg.key === 'stopped'
        return (
          <span onClick={(e) => e.stopPropagation()}>
            <Space size={0} wrap>
              {hasSSH ? (
                <>
                  <Button
                    type="link"
                    size="small"
                    loading={lifecycleBusy}
                    onClick={() => doSyncSSHStatus(d)}
                  >
                    探测
                  </Button>
                  <Button
                    type="link"
                    size="small"
                    loading={lifecycleBusy}
                    onClick={() => doLifecycleAction(d, isStopped ? 'start' : 'stop')}
                  >
                    {isStopped ? '启动' : '停止'}
                  </Button>
                  <Button type="link" size="small" onClick={() => openUpgrade(d)}>
                    切换版本
                  </Button>
                  <Popconfirm
                    title="确认回滚到上一版本？"
                    okText="确认"
                    onConfirm={() => doRollback(d)}
                    disabled={!rollbackable}
                  >
                    <Button type="link" size="small" disabled={!rollbackable}>
                      回滚
                    </Button>
                  </Popconfirm>
                </>
              ) : (
                <>
                  <Popconfirm
                    title="确认向目标节点发起部署？"
                    onConfirm={() => doDeploy(d)}
                    disabled={deploying}
                  >
                    <Button type="link" size="small" disabled={deploying}>
                      部署
                    </Button>
                  </Popconfirm>
                  <Button type="link" size="small" onClick={() => openUpgrade(d)}>
                    切换版本
                  </Button>
                  <Popconfirm
                    title="确认回滚到上一版本？"
                    okText="确认"
                    onConfirm={() => doRollback(d)}
                    disabled={!rollbackable}
                  >
                    <Button type="link" size="small" disabled={!rollbackable}>
                      回滚
                    </Button>
                  </Popconfirm>
                  <Button type="link" size="small" onClick={() => openPreview(d)}>
                    预览
                  </Button>
                </>
              )}
              <Popconfirm
                title={`卸载实例 ${d.name}？`}
                description={
                  <Space direction="vertical" size={6}>
                    <span>卸载成功后移除对应节点的记录，默认保留数据卷。</span>
                    <Checkbox
                      checked={uninstallPurge}
                      onChange={(e) => setUninstallPurge(e.target.checked)}
                    >
                      同时删除数据卷和目录
                    </Checkbox>
                  </Space>
                }
                okText="确认卸载"
                okButtonProps={{ danger: true, loading: lifecycleBusy }}
                cancelText="取消"
                onOpenChange={(open) => {
                  if (open) setUninstallPurge(false)
                }}
                onConfirm={() => doLifecycleAction(d, 'uninstall', uninstallPurge)}
              >
                <Button type="link" size="small" danger>
                  卸载
                </Button>
              </Popconfirm>
              <Popconfirm
                title={`仅删除控制面台账记录 ${d.name}？`}
                description="仅清除控制面记录，不会停止或移除目标主机上正在运行的容器。"
                okText="仅删记录"
                okButtonProps={{ danger: true }}
                cancelText="取消"
                onConfirm={() => doDelete(d)}
              >
                <Button type="link" size="small" style={{ color: '#71717a' }}>
                  删记录
                </Button>
              </Popconfirm>
            </Space>
          </span>
        )
      },
    },
  ]

  const nodeColumns: TableProps<DeploymentView['nodes'][number]>['columns'] = [
    {
      title: '节点',
      dataIndex: 'node_id',
      render: (id: string) => {
        const n = nodeById.get(id)
        return (
          <Space size={6}>
            <span>{nodeLabel(id)}</span>
            {n?.access_mode === 'ssh' && <Tag color="cyan">SSH 无 Agent</Tag>}
          </Space>
        )
      },
    },
    {
      title: '当前版本',
      dataIndex: 'current_version',
      render: (v: string, row: DeploymentView['nodes'][number]) => (
        <Space size={4} wrap>
          {v ? (
            <Typography.Text code style={{ fontSize: 12 }}>
              {v}
            </Typography.Text>
          ) : (
            '-'
          )}
          {row.pending_version ? (
            <Tag color="gold" style={{ margin: 0 }}>
              待装 {row.pending_version}
            </Tag>
          ) : null}
        </Space>
      ),
    },
    {
      title: '上一版本',
      dataIndex: 'previous_version',
      render: (v: string) =>
        v ? (
          <Typography.Text code style={{ fontSize: 12 }}>
            {v}
          </Typography.Text>
        ) : (
          '-'
        ),
    },
    {
      title: '状态',
      dataIndex: 'status',
      width: 100,
      render: (s: string, row) => {
        const meta = nodeStatusMeta[s] ?? { label: s, color: 'default' }
        const action = row.lifecycle_action && actionLabel[row.lifecycle_action]
        const status = taskStatusLabel[row.lifecycle_status ?? ''] ?? '结果未知'
        return (
          <Space direction="vertical" size={2}>
            <Tag color={meta.color}>{meta.label}</Tag>
            {row.lifecycle_task_id && taskLink(row.lifecycle_task_id, `${action || '任务'} · ${status}`)}
          </Space>
        )
      },
    },
    {
      title: 'release 目录',
      dataIndex: 'release_dir',
      render: (v: string) =>
        v ? (
          <Typography.Text code style={{ fontSize: 12 }}>
            {v}
          </Typography.Text>
        ) : (
          '-'
        ),
    },
    { title: '更新时间', dataIndex: 'updated_at', width: 160, render: formatTime },
    {
      title: 'SSH 容器',
      key: 'ssh_ops',
      width: 120,
      render: (_: unknown, row) => {
        const n = nodeById.get(row.node_id)
        if (n?.access_mode !== 'ssh' || !detail) return '-'
        return (
          <Button
            type="link"
            size="small"
            style={{ padding: 0 }}
            onClick={() => openSSHInspector(row.node_id, detail.name)}
          >
            状态 / 日志
          </Button>
        )
      },
    },
  ]

  const detailAgg = detail ? aggregateStatus(detail) : null
  const detailSSHNodes = useMemo(() => {
    if (!detail) return []
    const ids = new Set<string>()
    for (const n of detail.nodes ?? []) ids.add(n.node_id)
    for (const id of detail.targets?.nodes ?? []) ids.add(id)
    if (detail.targets?.group) {
      for (const n of nodes) {
        if (n.group === detail.targets.group) ids.add(n.id)
      }
    }
    return Array.from(ids)
      .map((id) => nodeById.get(id))
      .filter((n): n is NodeView => Boolean(n && n.access_mode === 'ssh'))
  }, [detail, nodes, nodeById])
  const sshInspectNode = sshInspectNodeId ? nodeById.get(sshInspectNodeId) : undefined
  const sshInspectNeedsCred = Boolean(
    sshInspectNode &&
      (sshInspectNode.ssh?.credential_mode === 'ephemeral' || !sshInspectNode.ssh?.has_credential),
  )
  const upgradeCurrent = upgradeDep ? uniqueVersions(upgradeDep) : []
  const upgradeTargetPkg = uPkgId ? pkgById.get(uPkgId) : undefined

  return (
    <div>
      {/* Page head: summary line + primary action (design: instances.html). */}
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
          共 {deployments.length} 个实例 · 运行中 {stats.running} · 部署中 {stats.deploying} · 失败{' '}
          {stats.failed}
        </Typography.Text>
        <Space>
          <Checkbox checked={changeOverride} onChange={(e) => setChangeOverride(e.target.checked)}>
            窗口外仍要变更
          </Checkbox>
          {sshNodes.length > 0 && (
            <Button onClick={() => openSSHInspector(sshNodes[0].id, '')}>
              SSH 容器状态 / 日志
            </Button>
          )}
          <Button type="primary" onClick={openCreate}>
            新建实例
          </Button>
        </Space>
      </div>

      {/* Filter bar. */}
      <Card size="small" style={{ marginBottom: 16 }} styles={{ body: { padding: 12 } }}>
        <Space wrap>
          <Input
            allowClear
            placeholder="搜索实例名 / 节点"
            style={{ width: 240 }}
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
          <Select
            allowClear
            placeholder="全部分组"
            style={{ width: 140 }}
            value={groupFilter}
            onChange={setGroupFilter}
            options={groups.map((g) => ({ value: g, label: g }))}
          />
          <Select
            allowClear
            showSearch
            optionFilterProp="label"
            placeholder="全部包"
            style={{ width: 200 }}
            value={pkgFilter}
            onChange={setPkgFilter}
            options={packages.map((p) => ({
              value: p.id,
              label: `${p.name} ${p.version}-${p.revision}`,
            }))}
          />
          <Select
            allowClear
            placeholder="全部状态"
            style={{ width: 140 }}
            value={statusFilter}
            onChange={setStatusFilter}
            options={statusFilterOptions}
          />
          <AutoRefreshControl
            onRefresh={refresh}
            loading={loading}
            updatedAt={lastRefresh}
            storageKey="opsx.refresh.instances"
            defaultIntervalMs={15_000}
          />
        </Space>
      </Card>

      <Table
        rowKey="id"
        size="small"
        loading={loading}
        columns={columns}
        dataSource={filtered}
        onRow={(d) => ({ onClick: () => openDetail(d.id), style: { cursor: 'pointer' } })}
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
          显示 {filtered.length} 条，共 {deployments.length} 条
        </Typography.Text>
        <Button type="link" size="small" style={{ padding: 0 }} onClick={() => navigate('/packages')}>
          查看安装包 →
        </Button>
      </div>

      {/* Create modal. */}
      <Modal
        title="新建实例"
        open={createOpen}
        width={640}
        onCancel={() => setCreateOpen(false)}
        footer={[
          <Button key="cancel" onClick={() => setCreateOpen(false)}>
            取消
          </Button>,
          <Button key="ok" type="primary" loading={busy} onClick={doCreate}>
            创建
          </Button>,
        ]}
      >
        <Space direction="vertical" style={{ width: '100%' }} size={12}>
          <div>
            <Typography.Text type="secondary">实例名称</Typography.Text>
            <Input
              placeholder="如 redis-prod（scope:node 包建议与包同名）"
              value={cName}
              onChange={(e) => setCName(e.target.value)}
            />
          </div>
          <div>
            <Typography.Text type="secondary">安装包</Typography.Text>
            <Select
              showSearch
              optionFilterProp="label"
              placeholder="选择安装包"
              style={{ width: '100%' }}
              value={cPkgId}
              onChange={onPickCreatePackage}
              options={packages.map((p) => ({
                value: p.id,
                label: `${p.name} ${p.version}-${p.revision}`,
              }))}
            />
          </div>
          <div>
            <Typography.Text type="secondary">运行时（随包自动识别，可手动调整）</Typography.Text>
            <Select
              placeholder="选择安装包后自动识别"
              style={{ width: '100%' }}
              value={cRuntime}
              onChange={setCRuntime}
              options={(runtimeOptions.length > 0 ? runtimeOptions : ['systemd', 'compose']).map(
                (r) => ({ value: r, label: r }),
              )}
            />
          </div>
          <div>
            <Typography.Text type="secondary">目标</Typography.Text>
            <Space direction="vertical" style={{ width: '100%' }} size={8}>
              <Radio.Group
                value={cTargetMode}
                onChange={(e) => setCTargetMode(e.target.value)}
                options={[
                  { value: 'nodes', label: '指定节点' },
                  { value: 'group', label: '按分组' },
                ]}
                optionType="button"
              />
              {cTargetMode === 'nodes' ? (
                <Select
                  mode="multiple"
                  placeholder="选择目标节点（仅常驻 Agent 节点）"
                  style={{ width: '100%' }}
                  value={cNodes}
                  onChange={setCNodes}
                  options={agentNodes.map((n) => ({
                    value: n.id,
                    label: `${n.hostname} (${n.id.slice(0, 8)})`,
                  }))}
                />
              ) : (
                <Input
                  placeholder="分组名（如 prod，分组内节点须为常驻 Agent 节点）"
                  value={cGroup}
                  onChange={(e) => setCGroup(e.target.value)}
                />
              )}
              <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                {sshNodes.length > 0
                  ? `仅展示常驻 Agent 节点（已过滤 ${sshNodes.length} 台 SSH 无 Agent 主机）；SSH 无 Agent 主机请直接前往「应用商店」部署，或先安装监控 Agent。`
                  : '托管部署实例仅支持常驻 Agent 节点；SSH 无 Agent 主机请直接前往「应用商店」部署。'}
              </Typography.Text>
            </Space>
          </div>
          <Space size={12} style={{ width: '100%' }} styles={{ item: { flex: 1 } }}>
            <div>
              <Typography.Text type="secondary">副本数</Typography.Text>
              <InputNumber min={1} style={{ width: '100%' }} value={cReplicas} onChange={(v) => setCReplicas(v ?? 1)} />
            </div>
            <div>
              <Typography.Text type="secondary">每批节点数</Typography.Text>
              <InputNumber min={1} style={{ width: '100%' }} value={cBatch} onChange={(v) => setCBatch(v ?? 1)} />
            </div>
            <div>
              <Typography.Text type="secondary">容忍失败数</Typography.Text>
              <InputNumber min={0} style={{ width: '100%' }} value={cMaxFailures} onChange={(v) => setCMaxFailures(v ?? 0)} />
            </div>
          </Space>
          <div>
            <Typography.Text type="secondary">参数 values（JSON 对象，可选）</Typography.Text>
            <Input.TextArea
              rows={4}
              value={cValues}
              onChange={(e) => setCValues(e.target.value)}
              style={{ fontFamily: 'var(--mono)', fontSize: 12 }}
            />
          </div>
          <BindingEditor
            requires={cRequires}
            secrets={cSecrets}
            bindings={cBindings}
            onBindings={setCBindings}
            secretValues={cSecretValues}
            onSecretValues={setCSecretValues}
            deployments={deployments}
            externalServices={extServices}
          />
        </Space>
      </Modal>

      {/* Version switch modal (upgrade / downgrade): current → target plus optional plan preview. */}
      <Modal
        title={upgradeDep ? `切换版本（升/降级）· ${upgradeDep.name}` : '切换版本'}
        open={upgradeDep !== null}
        width={680}
        onCancel={() => setUpgradeDep(null)}
        footer={[
          ...(() => {
            if (!upgradeDep) return []
            const ids = new Set<string>([
              ...(upgradeDep.targets?.nodes ?? []),
              ...(upgradeDep.nodes ?? []).map((n) => n.node_id),
            ])
            const isSSHOnly =
              ids.size > 0 && Array.from(ids).every((id) => nodeById.get(id)?.access_mode === 'ssh')
            return isSSHOnly
              ? []
              : [
                  <Button key="preview" onClick={doUpgradePreview} loading={busy}>
                    预览变更
                  </Button>,
                ]
          })(),
          <Button key="cancel" onClick={() => setUpgradeDep(null)}>
            取消
          </Button>,
          <Button key="ok" type="primary" loading={busy} onClick={doUpgrade}>
            确认切换
          </Button>,
        ]}
      >
        <Space direction="vertical" style={{ width: '100%' }} size={12}>
          <div
            style={{
              display: 'flex',
              justifyContent: 'center',
              alignItems: 'center',
              gap: 16,
            }}
          >
            <div style={{ textAlign: 'center' }}>
              <div style={{ fontSize: 12, color: 'var(--text-3)', marginBottom: 8 }}>当前版本</div>
              <Tag style={{ fontSize: 14, padding: '4px 12px', fontFamily: 'var(--mono)' }}>
                {upgradeCurrent.length === 1
                  ? upgradeCurrent[0]
                  : upgradeCurrent.length > 1
                    ? '多版本'
                    : '未部署'}
              </Tag>
            </div>
            <span style={{ fontSize: 20, color: 'var(--text-3)' }}>→</span>
            <div style={{ textAlign: 'center' }}>
              <div style={{ fontSize: 12, color: 'var(--text-3)', marginBottom: 8 }}>目标版本</div>
              <Tag color="blue" style={{ fontSize: 14, padding: '4px 12px', fontFamily: 'var(--mono)' }}>
                {upgradeTargetPkg ? `${upgradeTargetPkg.version}-${upgradeTargetPkg.revision}` : '-'}
              </Tag>
            </div>
          </div>
          <div>
            <Typography.Text type="secondary">目标安装包（支持升/降级）</Typography.Text>
            <Select
              showSearch
              optionFilterProp="label"
              placeholder="选择目标版本"
              style={{ width: '100%', marginTop: 4 }}
              value={uPkgId}
              onChange={onPickUpgradePackage}
              options={(() => {
                const curPkg = upgradeDep ? pkgById.get(upgradeDep.package_id) : undefined
                const sorted = [...packages].sort((a, b) => {
                  const aSame = curPkg && a.name === curPkg.name ? 0 : 1
                  const bSame = curPkg && b.name === curPkg.name ? 0 : 1
                  if (aSame !== bSame) return aSame - bSame
                  return b.version.localeCompare(a.version, undefined, { numeric: true })
                })
                return sorted.map((p) => ({
                  value: p.id,
                  label: `${p.name} v${p.version}-${p.revision}${
                    upgradeDep && p.id === upgradeDep.package_id ? '（当前）' : ''
                  }`,
                }))
              })()}
            />
          </div>
          <BindingEditor
            requires={uRequires}
            secrets={uSecrets}
            bindings={uBindings}
            onBindings={setUBindings}
            secretValues={uSecretValues}
            onSecretValues={setUSecretValues}
            deployments={deployments}
            externalServices={extServices}
            upgradeMode
          />
          {uPreview && <PreviewView preview={uPreview} />}
        </Space>
      </Modal>

      {/* Preview modal: rendered files + change list for a chosen package. */}
      <Modal
        title={previewDep ? `部署预览 · ${previewDep.name}` : '部署预览'}
        open={previewDep !== null}
        width={720}
        onCancel={() => setPreviewDep(null)}
        footer={[
          <Button key="close" onClick={() => setPreviewDep(null)}>
            关闭
          </Button>,
        ]}
      >
        <Space direction="vertical" style={{ width: '100%' }} size={12}>
          <div>
            <Typography.Text type="secondary">预览目标包</Typography.Text>
            <Select
              showSearch
              optionFilterProp="label"
              style={{ width: '100%' }}
              value={pPkgId}
              onChange={(v) => {
                setPPkgId(v)
                if (previewDep) void loadPreview(previewDep, v)
              }}
              options={packages.map((p) => ({
                value: p.id,
                label: `${p.name} ${p.version}-${p.revision}`,
              }))}
            />
          </div>
          <Spin spinning={pLoading}>
            {pData ? (
              <PreviewView preview={pData} />
            ) : (
              !pLoading && <Typography.Text type="secondary">暂无预览数据</Typography.Text>
            )}
          </Spin>
        </Space>
      </Modal>

      {/* Detail drawer: info + per-node state, polled every 3s. */}
      <Drawer
        title={
          detail && detailAgg ? (
            <Space>
              <span>{detail.name}</span>
              <Tag color={detailAgg.color}>{detailAgg.label}</Tag>
            </Space>
          ) : (
            '实例详情'
          )
        }
        width={760}
        open={detailOpen}
        onClose={closeDetail}
      >
        {detail && (
          <>
            <Space style={{ marginBottom: 16 }} wrap>
              {detailSSHNodes.length === 0 ? (
                <>
                  <Button
                    type="primary"
                    size="small"
                    disabled={detailAgg?.key === 'deploying'}
                    onClick={() => doDeploy(detail)}
                  >
                    部署
                  </Button>
                  <Button size="small" onClick={() => openUpgrade(detail)}>
                    升级
                  </Button>
                  <Button size="small" onClick={() => openPreview(detail)}>
                    预览
                  </Button>
                </>
              ) : (
                <>
                  <Button size="small" type="primary" onClick={() => navigate('/catalog')}>
                    前往商店升级
                  </Button>
                  <Button
                    size="small"
                    loading={lifecycleBusy}
                    onClick={() => doSyncSSHStatus(detail)}
                  >
                    探测状态
                  </Button>
                </>
              )}
              <Button
                size="small"
                loading={lifecycleBusy}
                onClick={() => doLifecycleAction(detail, 'start')}
              >
                启动
              </Button>
              <Button
                size="small"
                loading={lifecycleBusy}
                onClick={() => doLifecycleAction(detail, 'stop')}
              >
                停止
              </Button>
              <Button
                size="small"
                loading={lifecycleBusy}
                onClick={() => doLifecycleAction(detail, 'restart')}
              >
                重启
              </Button>
              <Popconfirm
                title="确认回滚到上一版本？"
                okText="确认"
                onConfirm={() => doRollback(detail)}
                disabled={!canRollback(detail)}
              >
                <Button size="small" loading={lifecycleBusy} disabled={!canRollback(detail)}>
                  回滚
                </Button>
              </Popconfirm>
              <Popconfirm
                title={`卸载实例 ${detail.name}？`}
                description={
                  <Space direction="vertical" size={6}>
                    <span>卸载成功后移除对应节点的记录，默认保留数据卷。</span>
                    <Checkbox
                      checked={uninstallPurge}
                      onChange={(e) => setUninstallPurge(e.target.checked)}
                    >
                      同时删除数据卷和部署目录（不可恢复）
                    </Checkbox>
                  </Space>
                }
                okText="确认卸载"
                okButtonProps={{ danger: true, loading: lifecycleBusy }}
                cancelText="取消"
                onOpenChange={(open) => {
                  if (open) setUninstallPurge(false)
                }}
                onConfirm={() => doLifecycleAction(detail, 'uninstall', uninstallPurge)}
              >
                <Button size="small" danger loading={lifecycleBusy}>
                  卸载
                </Button>
              </Popconfirm>
              <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                节点状态每 3 秒自动刷新
              </Typography.Text>
            </Space>
            <Descriptions
              bordered
              size="small"
              column={2}
              style={{ marginBottom: 16 }}
              items={[
                {
                  key: 'id',
                  label: '实例 ID',
                  children: (
                    <Typography.Text code style={{ fontSize: 12 }}>
                      {detail.id}
                    </Typography.Text>
                  ),
                },
                {
                  key: 'package',
                  label: '安装包',
                  children: (() => {
                    const p = pkgById.get(detail.package_id)
                    return p ? `${p.name} ${p.version}-${p.revision}` : detail.package_id
                  })(),
                },
                {
                  key: 'runtime',
                  label: '运行时',
                  children: <Tag color={runtimeColors[detail.runtime] ?? 'default'}>{detail.runtime}</Tag>,
                },
                {
                  key: 'targets',
                  label: '目标',
                  children: detail.targets?.group
                    ? `分组 ${detail.targets.group}`
                    : (detail.targets?.nodes ?? []).map(nodeLabel).join('、') || '-',
                },
                { key: 'replicas', label: '副本数', children: detail.replicas },
                {
                  key: 'rollout',
                  label: '分批策略',
                  children: `每批 ${detail.rollout?.batch ?? 1} 个节点 · 容忍失败 ${detail.rollout?.max_failures ?? 0}`,
                },
                { key: 'created', label: '创建时间', children: formatTime(detail.created_at) },
                { key: 'updated', label: '更新时间', children: formatTime(detail.updated_at) },
              ]}
            />
            <Card size="small" title="节点状态" style={{ marginBottom: 16 }}>
              <Table
                rowKey="node_id"
                size="small"
                pagination={false}
                dataSource={detail.nodes ?? []}
                columns={nodeColumns}
                scroll={{ y: 320 }}
              />
            </Card>
            {detailSSHNodes.length > 0 && (
              <Card size="small" title="SSH 无 Agent 容器状态与日志" style={{ marginBottom: 16 }}>
                <Space wrap>
                  {detailSSHNodes.map((n) => (
                    <Button
                      key={n.id}
                      size="small"
                      onClick={() => openSSHInspector(n.id, detail.name)}
                    >
                      查看 {n.hostname} 容器状态 / 日志
                    </Button>
                  ))}
                </Space>
              </Card>
            )}
            <InstanceDriftPanel deploymentId={detail.id} />
            <Card size="small" title="参数（values）">
              <pre style={{ margin: 0, fontSize: 12, whiteSpace: 'pre-wrap' }}>
                {JSON.stringify(detail.values ?? {}, null, 2)}
              </pre>
            </Card>
          </>
        )}
      </Drawer>

      {/* One-shot SSH credentials prompt for ephemeral SSH lifecycle actions */}
      <Modal
        title={ephemeralOp?.title || '输入临时 SSH 凭据'}
        open={ephemeralOp !== null}
        width={560}
        onCancel={() => setEphemeralOp(null)}
        confirmLoading={lifecycleBusy}
        okText="确认执行"
        cancelText="取消"
        onOk={async () => {
          if (!ephemeralOp) return
          for (const n of ephemeralOp.nodes) {
            const c = ephemeralCreds[n.id] ?? {}
            const authType = c.auth_type ?? n.ssh?.auth_type ?? 'key'
            if (authType === 'password' && !c.password) {
              message.warning(`请输入 ${n.hostname} 的 SSH 密码`)
              return
            }
            if (authType === 'key' && !c.private_key_pem?.trim()) {
              message.warning(`请输入 ${n.hostname} 的 SSH 私钥`)
              return
            }
          }
          const op = ephemeralOp
          setEphemeralOp(null)
          await op.onConfirm(ephemeralCreds)
        }}
      >
        <Space direction="vertical" style={{ width: '100%' }} size={12}>
          <Alert
            type="info"
            showIcon
            message="目标包含未托管凭据的临时 SSH 主机，请输入一次性凭据（仅用于本次操作，不保存、不入审计）。"
          />
          {(ephemeralOp?.nodes ?? []).map((n) => {
            const c = ephemeralCreds[n.id] ?? {}
            const authType = c.auth_type ?? n.ssh?.auth_type ?? 'key'
            const patchCred = (p: Partial<SSHOneShotCredentials>) =>
              setEphemeralCreds((prev) => ({
                ...prev,
                [n.id]: { ...(prev[n.id] ?? {}), ...p },
              }))
            return (
              <Card key={n.id} size="small" title={`${n.hostname} (${n.ssh?.user}@${n.ssh?.host}:${n.ssh?.port || 22})`}>
                <Space direction="vertical" style={{ width: '100%' }} size={8}>
                  <Radio.Group
                    size="small"
                    value={authType}
                    onChange={(e) => patchCred({ auth_type: e.target.value })}
                    options={[
                      { value: 'key', label: 'SSH 私钥' },
                      { value: 'password', label: '密码' },
                    ]}
                  />
                  {authType === 'password' ? (
                    <Input.Password
                      placeholder="输入 SSH 密码"
                      value={c.password ?? ''}
                      onChange={(e) => patchCred({ password: e.target.value })}
                    />
                  ) : (
                    <>
                      <Input.TextArea
                        rows={3}
                        placeholder="粘贴 SSH 私钥 PEM"
                        value={c.private_key_pem ?? ''}
                        onChange={(e) => patchCred({ private_key_pem: e.target.value })}
                        style={{ fontFamily: 'var(--mono)', fontSize: 12 }}
                      />
                      <Input.Password
                        placeholder="私钥口令（无口令留空）"
                        value={c.passphrase ?? ''}
                        onChange={(e) => patchCred({ passphrase: e.target.value })}
                      />
                    </>
                  )}
                  {n.ssh?.jump_host && (
                    <div style={{ paddingTop: 6, borderTop: '1px dashed #e4e4e7' }}>
                      <Typography.Text type="secondary" style={{ fontSize: 12, display: 'block', marginBottom: 4 }}>
                        跳板机 {n.ssh.jump_user || n.ssh.user}@{n.ssh.jump_host}:{n.ssh.jump_port || 22} 独立凭据（可选，留空复用目标主机凭据）
                      </Typography.Text>
                      {n.ssh.jump_auth_type === 'password' ? (
                        <Input.Password
                          size="small"
                          placeholder="跳板机密码（留空复用）"
                          value={c.jump_password ?? ''}
                          onChange={(e) => patchCred({ jump_password: e.target.value })}
                        />
                      ) : (
                        <Space direction="vertical" style={{ width: '100%' }} size={4}>
                          <Input.TextArea
                            rows={2}
                            placeholder="跳板机私钥 PEM（留空复用）"
                            value={c.jump_private_key_pem ?? ''}
                            onChange={(e) => patchCred({ jump_private_key_pem: e.target.value })}
                            style={{ fontFamily: 'var(--mono)', fontSize: 12 }}
                          />
                          <Input.Password
                            size="small"
                            placeholder="跳板机私钥口令（可选）"
                            value={c.jump_passphrase ?? ''}
                            onChange={(e) => patchCred({ jump_passphrase: e.target.value })}
                          />
                        </Space>
                      )}
                    </div>
                  )}
                </Space>
              </Card>
            )
          })}
        </Space>
      </Modal>

      {/* SSH agentless Compose status & logs modal. */}
      <Modal
        title="SSH 无 Agent · Docker Compose 状态与日志"
        open={sshInspectOpen}
        width={820}
        onCancel={() => setSSHInspectOpen(false)}
        footer={[
          <Button key="status" type="primary" loading={sshStatusLoading} onClick={() => void loadSSHComposeStatus()}>
            刷新容器状态
          </Button>,
          <Button key="logs" loading={sshLogsLoading} onClick={() => void loadSSHComposeLogs()}>
            拉取最近日志
          </Button>,
          <Button key="close" onClick={() => setSSHInspectOpen(false)}>
            关闭
          </Button>,
        ]}
      >
        <Space direction="vertical" style={{ width: '100%' }} size={12}>
          <Space wrap style={{ width: '100%' }}>
            <Select
              placeholder="选择 SSH 节点"
              style={{ width: 280 }}
              value={sshInspectNodeId || undefined}
              onChange={(val) => {
                setSSHInspectNodeId(val)
                const n = nodeById.get(val)
                if (n?.ssh?.auth_type) setSSHAuthType(n.ssh.auth_type)
                setSSHContainers(null)
                setSSHLogs(null)
              }}
              options={sshNodes.map((n) => ({
                value: n.id,
                label: `${n.hostname} (${n.ssh?.host ?? n.last_addr})`,
              }))}
            />
            <Input
              placeholder="实例名（如 nginx-prod）"
              style={{ width: 220 }}
              value={sshInspectInstance}
              onChange={(e) => setSSHInspectInstance(e.target.value)}
            />
            <InputNumber
              min={10}
              max={2000}
              addonBefore="日志行数"
              style={{ width: 170 }}
              value={sshInspectTail}
              onChange={(v) => setSSHInspectTail(v ?? 100)}
            />
          </Space>

          {sshInspectNeedsCred && (
            <div
              style={{
                padding: 10,
                borderRadius: 6,
                border: '1px solid #bfdbfe',
                background: '#eff6ff',
              }}
            >
              <Space direction="vertical" style={{ width: '100%' }} size={8}>
                <Space style={{ width: '100%', justifyContent: 'space-between' }} wrap>
                  <Typography.Text strong style={{ fontSize: 12 }}>
                    一次性 SSH 凭据（临时模式节点必填，仅用于本次查询，不落盘不入审计）
                  </Typography.Text>
                  <Radio.Group
                    size="small"
                    optionType="button"
                    value={sshAuthType}
                    onChange={(e) => setSSHAuthType(e.target.value)}
                    options={[
                      { value: 'key', label: '私钥' },
                      { value: 'password', label: '密码' },
                    ]}
                  />
                </Space>
                {sshAuthType === 'password' ? (
                  <Input.Password
                    placeholder="输入 SSH 密码"
                    value={sshPassword}
                    onChange={(e) => setSSHPassword(e.target.value)}
                  />
                ) : (
                  <Space direction="vertical" style={{ width: '100%' }} size={6}>
                    <Input.TextArea
                      rows={3}
                      placeholder="粘贴 SSH 私钥 PEM"
                      value={sshPrivateKey}
                      onChange={(e) => setSSHPrivateKey(e.target.value)}
                      style={{ fontFamily: 'var(--mono)', fontSize: 12 }}
                    />
                    <Input.Password
                      placeholder="私钥口令 Passphrase（可选）"
                      value={sshPassphrase}
                      onChange={(e) => setSSHPassphrase(e.target.value)}
                    />
                  </Space>
                )}
              </Space>
            </div>
          )}

          {sshInstanceDir && (
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
              远端目录：<Typography.Text code>{sshInstanceDir}</Typography.Text>
            </Typography.Text>
          )}

          {sshContainers !== null && (
            <Table
              rowKey={(r) => r.name || r.service}
              size="small"
              pagination={false}
              dataSource={sshContainers}
              locale={{ emptyText: '该实例目录下暂无容器' }}
              columns={[
                { title: '容器名', dataIndex: 'name' },
                { title: '服务', dataIndex: 'service', width: 120 },
                {
                  title: '状态',
                  dataIndex: 'state',
                  width: 100,
                  render: (s: string) => (
                    <Tag color={s === 'running' ? 'success' : s === 'exited' ? 'error' : 'default'}>
                      {s || '-'}
                    </Tag>
                  ),
                },
                { title: '详情', dataIndex: 'status' },
                { title: '端口映射', dataIndex: 'ports', render: (v: string) => v || '-' },
              ]}
            />
          )}

          {sshLogs !== null && (
            <Card size="small" title={`docker compose logs --tail ${sshInspectTail}`}>
              <pre
                style={{
                  margin: 0,
                  maxHeight: 320,
                  overflow: 'auto',
                  fontSize: 12,
                  whiteSpace: 'pre-wrap',
                  fontFamily: 'var(--mono)',
                  background: '#0f172a',
                  color: '#e2e8f0',
                  padding: 12,
                  borderRadius: 6,
                }}
              >
                {sshLogs.trim() || '(无日志输出)'}
              </pre>
            </Card>
          )}
        </Space>
      </Modal>
    </div>
  )
}
