import { useEffect, useMemo, useState } from 'react'
import {
  Alert,
  App,
  Button,
  Checkbox,
  Col,
  Collapse,
  Input,
  InputNumber,
  Modal,
  Radio,
  Row,
  Segmented,
  Select,
  Space,
  Switch,
  Table,
  Tag,
  Typography,
} from 'antd'
import { useNavigate } from 'react-router-dom'
import {
  notifyError,
  approvalPending,
  deployPackage,
  retryWhenApproved,
  deployPreview,
  exportDeliveryBundle,
  getSettings,
  listNodes,
  pushDeliveryBundle,
  type CatalogInstalledNode,
  type DeliveryMode,
  type DeployPreview,
  type DeployTargetResult,
  type NodeView,
  type PushBundleNodeResult,
  type RuntimeReadiness,
  type SSHOneShotCredentials,
} from '../api/client'

interface SchemaProperty {
  type?: string
  default?: unknown
  enum?: unknown[]
  description?: string
}

interface ExportBundleSummary {
  filename: string
  filesCount: number
  imagesCount: number
  instance: string
  arch: string
}

const ALL_DELIVERY_MODES: DeliveryMode[] = ['direct', 'push_bundle', 'export_bundle']

const DELIVERY_MODE_LABELS: Record<DeliveryMode, string> = {
  direct: '直接部署',
  push_bundle: '仅推送部署包',
  export_bundle: '导出离线交付包',
}

const ARCH_OPTIONS = [
  { value: 'amd64', label: 'amd64 (linux/amd64)' },
  { value: 'arm64', label: 'arm64 (linux/arm64)' },
  { value: 'loong64', label: 'loong64 (linux/loong64)' },
]

const PARAM_LABELS: Record<string, string> = {
  image: '容器镜像地址',
  port: '监听端口',
  http_port: 'HTTP 端口',
  bind: '绑定地址',
  data_dir: '数据持久化目录',
  data_root: 'Docker 数据目录',
  password: '访问密码',
  root_password: 'Root 密码',
  username: '用户名',
  database: '初始数据库名',
  server_name: '站点域名（server_name）',
  install_mode: '安装模式',
  mirror: '下载镜像源',
  registry_mirrors: '镜像加速地址（registry-mirrors）',
  log_max_size: '单日志文件上限',
  log_max_file: '日志文件保留份数',
}

const ENUM_LABELS: Record<string, Record<string, string>> = {
  install_mode: {
    online: '在线安装（镜像源）',
    offline: '离线安装（静态包）',
  },
  mirror: {
    huaweicloud: '华为云镜像源',
    aliyun: '阿里云镜像源',
    tencent: '腾讯云镜像源',
    official: 'Docker 官方源',
  },
}

function parseAllowedDeliveryModes(raw?: string): DeliveryMode[] {
  if (!raw) return [...ALL_DELIVERY_MODES]
  const parsed = raw
    .split(',')
    .map((s) => s.trim())
    .filter((s): s is DeliveryMode => ALL_DELIVERY_MODES.includes(s as DeliveryMode))
  if (parsed.length === 0) return [...ALL_DELIVERY_MODES]
  return ALL_DELIVERY_MODES.filter((m) => parsed.includes(m))
}

function parseDefaultDeliveryMode(raw: string | undefined, allowed: DeliveryMode[]): DeliveryMode {
  const trimmed = raw?.trim() as DeliveryMode | undefined
  if (trimmed && allowed.includes(trimmed)) return trimmed
  return allowed[0] ?? 'direct'
}

function extractSchemaProps(schema?: Record<string, unknown>): [string, SchemaProperty][] {
  if (!schema || typeof schema !== 'object') return []
  const props = schema.properties
  if (!props || typeof props !== 'object' || Array.isArray(props)) return []
  return Object.entries(props as Record<string, SchemaProperty>)
}

function buildDefaultParams(props: [string, SchemaProperty][]): Record<string, unknown> {
  const out: Record<string, unknown> = {}
  for (const [k, def] of props) {
    if (def.default !== undefined) {
      out[k] = def.default
    } else if (def.type === 'boolean') {
      out[k] = false
    } else if (def.type === 'array') {
      out[k] = []
    }
  }
  return out
}

function preflightRemediation(type: string, detail?: string): string {
  const low = (detail ?? '').toLowerCase()
  if (
    low.includes('parse args') ||
    low.includes('invalid port') ||
    low.includes('invalid size') ||
    low.includes('unknown probe')
  ) {
    return '预检参数或格式校验异常，请检查应用包的预检配置（编辑应用）或确认控制面与 Agent 版本兼容。'
  }
  switch (type) {
    case 'docker_ready':
      if (low.includes('compose')) {
        return '目标主机已安装 Docker，但缺少 docker compose v2 插件，请安装 docker-compose-plugin 后重试。'
      }
      return '目标主机未安装 Docker 或服务未运行。请先从应用商店安装「Docker 引擎」。'
    case 'policy_manage':
      return '目标节点未开启部署管理模式（mode: manage）或本地策略未放行所需模块，请通过 SSH 纳管重新启用或编辑 /etc/opsx/policy.yaml。'
    case 'disk_free':
      if (low.includes('低于') || low.includes('insufficient') || low.includes('below')) {
        return '目标挂载分区剩余磁盘空间不足。可尝试修改上方数据目录到空闲磁盘，或在目标主机清理空间后重新预检。'
      }
      return '磁盘空间检测异常，请确认上方数据目录路径有效且 Agent 具备访问权限。'
    case 'port_free':
      if (low.includes('in use') || low.includes('already in use') || low.includes('占用')) {
        return '目标端口已被占用。请直接修改上方监听端口参数后点击「环境预检」重新校验。'
      }
      return '端口检测异常，请根据上方错误信息检查监听端口配置或主机网络状态。'
    case 'conflicts':
      return '检测到冲突的系统软件包，请在目标主机卸载冲突旧包后重试。'
    case 'kernel':
      return '主机 Linux 内核版本低于应用最低要求，请升级系统内核或更换目标主机。'
    case 'cgroup':
      return '主机未检测到兼容的 cgroup 挂载环境，请检查系统容器运行时配置。'
    default:
      return '请根据上述错误信息在目标主机或上方参数中修正后重新预检。'
  }
}

function isSecretKey(key: string): boolean {
  const low = key.toLowerCase()
  return low.includes('password') || low.includes('secret') || low.includes('token')
}

function hasSSHConfig(n: NodeView): boolean {
  return Boolean(n.ssh?.host?.trim() && n.ssh?.user?.trim())
}

function needsEphemeralSSH(n: NodeView, mode: DeliveryMode): boolean {
  if (mode === 'push_bundle') {
    return hasSSHConfig(n) && (n.ssh?.credential_mode === 'ephemeral' || !n.ssh?.has_credential)
  }
  return n.access_mode === 'ssh' && (n.ssh?.credential_mode === 'ephemeral' || !n.ssh?.has_credential)
}

async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text)
    return true
  } catch {
    try {
      const ta = document.createElement('textarea')
      ta.value = text
      ta.style.position = 'fixed'
      ta.style.opacity = '0'
      document.body.appendChild(ta)
      ta.select()
      const ok = document.execCommand('copy')
      ta.remove()
      return ok
    } catch {
      return false
    }
  }
}

const INSTALLED_STATUS_LABELS: Record<string, string> = {
  running: '运行中',
  deploying: '部署中',
  pushed: '已推送包',
  failed: '失败',
  rolled_back: '已回滚',
  unknown: '待核实',
  pending: '等待中',
}

// DeployPackageModal is the unified 3-mode application delivery dialog:
// direct deploy, SSH push-only bundle, and offline delivery bundle export.
export default function DeployPackageModal({
  packageID,
  packageName,
  scope,
  initialRuntime,
  availableRuntimes,
  paramsSchema,
  runtimeStatus,
  installedNodes,
  onDeployed,
  onInstallDocker,
  onClose,
}: {
  packageID: string | null
  packageName?: string
  scope?: string
  initialRuntime?: string
  availableRuntimes?: string[]
  paramsSchema?: Record<string, unknown>
  runtimeStatus?: Record<string, RuntimeReadiness>
  installedNodes?: CatalogInstalledNode[]
  onDeployed?: () => void
  onInstallDocker?: () => void
  onClose: () => void
}) {
  const { message } = App.useApp()
  const navigate = useNavigate()
  const schemaProps = useMemo(() => extractSchemaProps(paramsSchema), [paramsSchema])
  const hasComposeRuntime = useMemo(
    () => !availableRuntimes || availableRuntimes.length === 0 || availableRuntimes.includes('compose'),
    [availableRuntimes],
  )

  const [allowedDeliveryModes, setAllowedDeliveryModes] = useState<DeliveryMode[]>([...ALL_DELIVERY_MODES])
  const [deliveryMode, setDeliveryMode] = useState<DeliveryMode>('direct')

  const [nodes, setNodes] = useState<NodeView[]>([])
  const [targetMode, setTargetMode] = useState<'nodes' | 'group'>('nodes')
  const [selectedNodes, setSelectedNodes] = useState<string[]>([])
  const [group, setGroup] = useState('')
  const [runtime, setRuntime] = useState<string>(initialRuntime ?? '')
  const [editMode, setEditMode] = useState<'form' | 'json'>('form')
  const [paramsObj, setParamsObj] = useState<Record<string, unknown>>({})
  const [paramsText, setParamsText] = useState('{}')
  const [paramsTouched, setParamsTouched] = useState(false)
  const [inheritedInstance, setInheritedInstance] = useState<string | null>(null)
  const [instance, setInstance] = useState('')
  const [preview, setPreview] = useState<DeployPreview | null>(null)
  const [results, setResults] = useState<DeployTargetResult[] | null>(null)
  const [checkingEnv, setCheckingEnv] = useState(false)
  const [previewing, setPreviewing] = useState(false)
  const [deploying, setDeploying] = useState(false)
  const [ignoreSoftPreflight, setIgnoreSoftPreflight] = useState(false)
  const [sshCreds, setSSHCreds] = useState<Record<string, SSHOneShotCredentials>>({})

  // Push-bundle & export-bundle state.
  const [pushSelectedNodes, setPushSelectedNodes] = useState<string[]>([])
  const [pushTargetDir, setPushTargetDir] = useState('')
  const [deliverArch, setDeliverArch] = useState('amd64')
  const [includeImages, setIncludeImages] = useState(true)
  const [pushing, setPushing] = useState(false)
  const [pushResults, setPushResults] = useState<PushBundleNodeResult[] | null>(null)
  const [exporting, setExporting] = useState(false)
  const [exportResult, setExportResult] = useState<ExportBundleSummary | null>(null)

  const nodeNameById = useMemo(() => {
    const map: Record<string, string> = {}
    for (const n of nodes) map[n.id] = n.hostname
    return map
  }, [nodes])

  const deployableNodes = useMemo(
    () => nodes.filter((n) => n.access_mode === 'ssh' || n.status === 'online'),
    [nodes],
  )

  const sshConfiguredNodes = useMemo(() => nodes.filter(hasSSHConfig), [nodes])

  const targetedNodes = useMemo(() => {
    if (deliveryMode === 'push_bundle') {
      const selected = new Set(pushSelectedNodes)
      return sshConfiguredNodes.filter((n) => selected.has(n.id))
    }
    if (targetMode === 'nodes') {
      const selected = new Set(selectedNodes)
      return nodes.filter((n) => selected.has(n.id))
    }
    const g = group.trim()
    return g ? nodes.filter((n) => n.group === g) : []
  }, [deliveryMode, pushSelectedNodes, sshConfiguredNodes, nodes, targetMode, selectedNodes, group])

  const ephemeralTargetNodes = useMemo(() => {
    if (deliveryMode === 'export_bundle') return []
    return targetedNodes.filter((n) => needsEphemeralSSH(n, deliveryMode))
  }, [targetedNodes, deliveryMode])

  useEffect(() => {
    if (!packageID) return
    let cancelled = false
    const defaults = buildDefaultParams(schemaProps)
    setAllowedDeliveryModes([...ALL_DELIVERY_MODES])
    setDeliveryMode('direct')
    setTargetMode('nodes')
    setSelectedNodes([])
    setPushSelectedNodes([])
    setGroup('')
    setRuntime(initialRuntime ?? '')
    setEditMode(schemaProps.length > 0 ? 'form' : 'json')
    setParamsObj(defaults)
    setParamsText(JSON.stringify(defaults, null, 2))
    setParamsTouched(false)
    setInheritedInstance(null)
    setInstance(scope === 'instance' && packageName ? packageName : '')
    setPreview(null)
    setResults(null)
    setIgnoreSoftPreflight(false)
    setSSHCreds({})
    setPushTargetDir('')
    setDeliverArch('amd64')
    setIncludeImages(true)
    setPushResults(null)
    setExportResult(null)

    listNodes()
      .then((res) => {
        if (cancelled) return
        const list = res.data.nodes ?? []
        setNodes(list)
        const ready = list.filter((n) => n.access_mode === 'ssh' || n.status === 'online')
        if (ready.length === 1) {
          setSelectedNodes([ready[0].id])
        }
        const sshReady = list.filter(hasSSHConfig)
        if (sshReady.length === 1) {
          setPushSelectedNodes([sshReady[0].id])
        }
      })
      .catch(() => undefined)

    getSettings()
      .then((res) => {
        if (cancelled) return
        const settings = res.data.settings ?? {}
        const allowed = parseAllowedDeliveryModes(settings.allowed_delivery_modes)
        const defMode = parseDefaultDeliveryMode(settings.default_delivery_mode, allowed)
        setAllowedDeliveryModes(allowed)
        if (!hasComposeRuntime) {
          setDeliveryMode(allowed.includes('direct') ? 'direct' : defMode)
        } else {
          setDeliveryMode(defMode)
        }
      })
      .catch(() => undefined)

    return () => {
      cancelled = true
    }
  }, [packageID, packageName, scope, initialRuntime, schemaProps, hasComposeRuntime])

  const handleDeliveryModeChange = (nextMode: DeliveryMode) => {
    if (nextMode !== 'direct' && !hasComposeRuntime) return
    if (nextMode === 'push_bundle' && pushSelectedNodes.length === 0 && selectedNodes.length > 0) {
      const sshIds = new Set(sshConfiguredNodes.map((n) => n.id))
      const carry = selectedNodes.filter((id) => sshIds.has(id))
      if (carry.length > 0) setPushSelectedNodes(carry)
    }
    setDeliveryMode(nextMode)
  }

  const updateFormParam = (key: string, value: unknown) => {
    setParamsObj((prev) => {
      const next = { ...prev, [key]: value }
      setParamsText(JSON.stringify(next, null, 2))
      return next
    })
    setParamsTouched(true)
    setPreview(null)
  }

  const handleEditModeChange = (nextMode: 'form' | 'json') => {
    if (nextMode === 'form') {
      try {
        const parsed = JSON.parse(paramsText)
        if (typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)) {
          setParamsObj(parsed as Record<string, unknown>)
        }
      } catch {
        message.error('当前 JSON 格式有误，请修正后再切回表单模式')
        return
      }
    } else {
      setParamsText(JSON.stringify(paramsObj, null, 2))
    }
    setEditMode(nextMode)
  }

  const parseParams = (): Record<string, unknown> | null => {
    if (editMode === 'form') return paramsObj
    try {
      const parsed = JSON.parse(paramsText)
      if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
        message.error('参数必须是 JSON 对象')
        return null
      }
      return parsed as Record<string, unknown>
    } catch {
      message.error('参数 JSON 格式错误')
      return null
    }
  }

  const updateSSHCred = (nodeID: string, patch: Partial<SSHOneShotCredentials>) => {
    setSSHCreds((prev) => ({
      ...prev,
      [nodeID]: { ...(prev[nodeID] ?? {}), ...patch },
    }))
  }

  const collectSSHCredentials = (
    checkNodes: NodeView[],
    mode: DeliveryMode,
  ): { creds: Record<string, SSHOneShotCredentials>; missing: NodeView[] } => {
    const creds: Record<string, SSHOneShotCredentials> = {}
    const missing: NodeView[] = []
    for (const n of checkNodes) {
      if (!needsEphemeralSSH(n, mode)) continue
      const entry = sshCreds[n.id] ?? {}
      const authType = entry.auth_type ?? n.ssh?.auth_type ?? 'key'
      const jumpExtras: Partial<SSHOneShotCredentials> = {}
      if (n.ssh?.jump_host) {
        if (entry.jump_password) jumpExtras.jump_password = entry.jump_password
        if (entry.jump_private_key_pem?.trim()) {
          jumpExtras.jump_private_key_pem = entry.jump_private_key_pem.trim()
          if (entry.jump_passphrase) jumpExtras.jump_passphrase = entry.jump_passphrase
        }
      }
      if (authType === 'password') {
        if (!entry.password) {
          missing.push(n)
          continue
        }
        creds[n.id] = { auth_type: 'password', password: entry.password, ...jumpExtras }
      } else {
        if (!entry.private_key_pem?.trim()) {
          missing.push(n)
          continue
        }
        creds[n.id] = {
          auth_type: 'key',
          private_key_pem: entry.private_key_pem,
          ...(entry.passphrase ? { passphrase: entry.passphrase } : {}),
          ...jumpExtras,
        }
      }
    }
    return { creds, missing }
  }

  const doPreview = async (checkEnv: boolean) => {
    if (!packageID) return
    const params = parseParams()
    if (!params) return
    const nodeID =
      targetMode === 'nodes'
        ? selectedNodes[0]
        : targetedNodes.find((n) => n.access_mode === 'ssh' || n.status === 'online')?.id ??
          deployableNodes[0]?.id ??
          nodes[0]?.id
    if (!nodeID) {
      message.warning('预检与预览需要至少一个可用节点（在线 Agent 或 SSH 节点）')
      return
    }
    const targetNode = nodes.find((n) => n.id === nodeID)
    let sshCredentials: Record<string, SSHOneShotCredentials> | undefined
    if (checkEnv && targetNode && needsEphemeralSSH(targetNode, 'direct')) {
      const { creds, missing } = collectSSHCredentials([targetNode], 'direct')
      if (missing.length > 0) {
        message.warning(`请先填写 SSH 临时凭据：${missing.map((n) => n.hostname).join('、')}`)
        return
      }
      sshCredentials = creds
    }
    if (checkEnv) setCheckingEnv(true)
    else setPreviewing(true)
    try {
      const res = await deployPreview(packageID, nodeID, params, {
        instance: instance.trim() || undefined,
        runtime: runtime || undefined,
        checkEnv,
        sshCredentials,
      })
      setPreview(res.data)
      if (checkEnv) {
        if (res.data.preflight_ok) {
          message.success('目标节点环境预检全部通过')
        } else {
          message.warning('目标节点环境预检未通过，请先处理下方提示项')
        }
      }
    } catch (err) {
      notifyError(message, err, checkEnv ? '环境预检失败' : '预览失败')
    } finally {
      if (checkEnv) setCheckingEnv(false)
      else setPreviewing(false)
    }
  }

  const doDeploy = async () => {
    if (!packageID) return
    const params = parseParams()
    if (!params) return
    if (targetMode === 'nodes' && selectedNodes.length === 0) {
      message.warning('请选择目标节点')
      return
    }
    if (targetMode === 'group' && !group.trim()) {
      message.warning('请输入分组名')
      return
    }
    if (scope === 'instance' && !instance.trim()) {
      message.warning('该应用支持多实例部署，请填写实例名')
      return
    }
    const { creds: sshCredentials, missing } = collectSSHCredentials(ephemeralTargetNodes, 'direct')
    if (missing.length > 0) {
      message.warning(`请先填写 SSH 临时凭据：${missing.map((n) => n.hostname).join('、')}`)
      return
    }
    setDeploying(true)
    try {
      const res = await retryWhenApproved((id) =>
        deployPackage(
          {
            package_id: packageID,
            ...(targetMode === 'nodes' ? { node_ids: selectedNodes } : { group: group.trim() }),
            params,
            ...(instance.trim() ? { instance: instance.trim() } : {}),
            ...(runtime ? { runtime } : {}),
            ...(ignoreSoftPreflight ? { ignore_soft_preflight: true } : {}),
            ...(Object.keys(sshCredentials).length > 0 ? { ssh_credentials: sshCredentials } : {}),
          },
          id,
        ),
      )
      if (approvalPending(res)) {
        message.info('已提交审批，等待另一位有权限的人批准')
        return
      }
      setResults(res.data.tasks ?? [])
      onDeployed?.()
      message.success('部署任务已下发，可点击下方任务链接查看实时日志')
    } catch (err) {
      notifyError(message, err, '部署失败')
    } finally {
      setDeploying(false)
    }
  }

  const doPushBundle = async () => {
    if (!packageID) return
    const params = parseParams()
    if (!params) return
    if (pushSelectedNodes.length === 0) {
      message.warning('请至少选择一个已配置 SSH 的目标节点')
      return
    }
    const { creds: sshCredentials, missing } = collectSSHCredentials(ephemeralTargetNodes, 'push_bundle')
    if (missing.length > 0) {
      message.warning(`请先填写 SSH 临时凭据：${missing.map((n) => n.hostname).join('、')}`)
      return
    }
    setPushing(true)
    setPushResults(null)
    try {
      const res = await pushDeliveryBundle({
        package_id: packageID,
        node_ids: pushSelectedNodes,
        ...(instance.trim() ? { instance: instance.trim() } : {}),
        arch: deliverArch,
        params,
        include_images: includeImages,
        ...(pushTargetDir.trim() ? { target_dir: pushTargetDir.trim() } : {}),
        ...(Object.keys(sshCredentials).length > 0 ? { ssh_credentials: sshCredentials } : {}),
      })
      const list = res.data.results ?? []
      setPushResults(list)
      const okCount = list.filter((r) => !r.error).length
      const failCount = list.length - okCount
      if (okCount > 0) {
        onDeployed?.()
      }
      if (failCount === 0) {
        message.success(`已成功推送部署包到 ${okCount} 台主机`)
      } else if (okCount > 0) {
        message.warning(`推送完成：${okCount} 台成功，${failCount} 台失败`)
      } else {
        message.error(`推送失败：${failCount} 台主机均未成功`)
      }
    } catch (err) {
      notifyError(message, err, '推送部署包失败')
    } finally {
      setPushing(false)
    }
  }

  const doExportBundle = async () => {
    if (!packageID) return
    const params = parseParams()
    if (!params) return
    setExporting(true)
    setExportResult(null)
    try {
      const { blob, filename, filesCount, imagesCount } = await exportDeliveryBundle(packageID, {
        ...(instance.trim() ? { instance: instance.trim() } : {}),
        arch: deliverArch,
        params,
        include_images: includeImages,
      })
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = filename
      document.body.appendChild(a)
      a.click()
      a.remove()
      URL.revokeObjectURL(url)
      setExportResult({
        filename,
        filesCount,
        imagesCount,
        instance: instance.trim() || packageName || 'app',
        arch: deliverArch,
      })
      message.success(`离线交付包 ${filename} 已导出`)
    } catch (err) {
      notifyError(message, err, '导出离线交付包失败')
    } finally {
      setExporting(false)
    }
  }

  const handleCopyCommand = async (cmd: string) => {
    const ok = await copyText(cmd)
    if (ok) message.success('已复制执行命令')
    else message.warning('浏览器阻止了剪贴板访问，请手动选中复制')
  }

  const anyBusy = checkingEnv || previewing || deploying || pushing || exporting
  const modeAllowed = allowedDeliveryModes.includes(deliveryMode)
  const runtimeChoices = (availableRuntimes ?? []).filter((r) => r === 'compose' || r === 'systemd')
  const activeRuntime = runtime || initialRuntime || runtimeChoices[0] || ''
  const activeReadiness = activeRuntime && runtimeStatus ? runtimeStatus[activeRuntime] : undefined
  const missingDocker = Boolean(
    preview?.preflight_results?.some((r) => r.type === 'docker_ready' && !r.ok),
  )
  const failedPreflights = (preview?.preflight_results ?? []).filter((r) => !r.ok)
  const softTypes = new Set(['disk_free', 'clock', 'kernel'])
  const hardFails = failedPreflights.filter((r) => !softTypes.has(r.type))
  const onlySoftFails = failedPreflights.length > 0 && hardFails.length === 0
  const preflightBlocked = Boolean(
    preview &&
      preview.preflight_results &&
      preview.preflight_results.length > 0 &&
      !preview.preflight_ok &&
      !(onlySoftFails && ignoreSoftPreflight),
  )
  const hasPolicyIssue = failedPreflights.some((r) => r.type === 'policy_manage')
  const firstTaskID = results?.find((r) => r.task_id)?.task_id

  const jumpToTask = (taskID: string) => {
    onClose()
    navigate(`/tasks?task_id=${encodeURIComponent(taskID)}`)
  }

  const deliverySegmentedOptions = allowedDeliveryModes.map((m) => ({
    value: m,
    label: DELIVERY_MODE_LABELS[m],
    disabled: m !== 'direct' && !hasComposeRuntime,
  }))

  const renderFooter = () => {
    if (deliveryMode === 'push_bundle') {
      return [
        <Button
          key="push"
          type="primary"
          onClick={() => void doPushBundle()}
          loading={pushing}
          disabled={!hasComposeRuntime || !modeAllowed || pushSelectedNodes.length === 0}
        >
          推送部署包
        </Button>,
        <Button key="close" onClick={onClose} disabled={anyBusy}>
          关闭
        </Button>,
      ]
    }
    if (deliveryMode === 'export_bundle') {
      return [
        <Button
          key="export"
          type="primary"
          onClick={() => void doExportBundle()}
          loading={exporting}
          disabled={!hasComposeRuntime || !modeAllowed}
        >
          导出交付包 (.tar.gz)
        </Button>,
        <Button key="close" onClick={onClose} disabled={anyBusy}>
          关闭
        </Button>,
      ]
    }
    return [
      <Button
        key="check-env"
        onClick={() => void doPreview(true)}
        loading={checkingEnv}
        disabled={!modeAllowed || previewing || deploying}
      >
        环境预检
      </Button>,
      <Button
        key="preview"
        onClick={() => void doPreview(false)}
        loading={previewing}
        disabled={!modeAllowed || checkingEnv || deploying}
      >
        预览渲染
      </Button>,
      <Button
        key="deploy"
        type="primary"
        onClick={doDeploy}
        loading={deploying}
        disabled={!modeAllowed || activeReadiness?.ready === false || preflightBlocked || checkingEnv || previewing}
        title={preflightBlocked ? '环境预检存在未通过项，请先修复后重新预检' : undefined}
      >
        {preflightBlocked
          ? '预检未通过（待修复）'
          : onlySoftFails && ignoreSoftPreflight
            ? '忽略建议项并部署'
            : '立即部署'}
      </Button>,
      <Button key="close" onClick={onClose} disabled={anyBusy}>
        关闭
      </Button>,
    ]
  }

  const targetVersion = useMemo(() => {
    if (!packageID) return ''
    const idx = packageID.indexOf('@')
    return idx >= 0 ? packageID.slice(idx + 1) : ''
  }, [packageID])

  const matchedInstalled = useMemo(() => {
    if (!installedNodes || installedNodes.length === 0) return []
    let targetIds: Set<string>
    if (deliveryMode === 'push_bundle') {
      targetIds = new Set(pushSelectedNodes)
    } else if (targetMode === 'nodes') {
      targetIds = new Set(selectedNodes)
    } else {
      const g = group.trim()
      if (!g) return []
      targetIds = new Set(nodes.filter((n) => n.group === g).map((n) => n.id))
    }
    if (targetIds.size === 0) return []
    return installedNodes.filter((row) => targetIds.has(row.node_id))
  }, [installedNodes, deliveryMode, pushSelectedNodes, targetMode, selectedNodes, group, nodes])

  // Auto-inherit the previous instance name & non-secret params when upgrading
  // an already-installed target node (preserving the new package's default
  // container image when crossing versions so upgrades don't stay on the old tag).
  useEffect(() => {
    if (!packageID || paramsTouched || matchedInstalled.length === 0) return
    const primary = matchedInstalled[0]
    if (!primary) return
    if (primary.instance && primary.instance !== instance) {
      setInstance(primary.instance)
    }
    if (primary.params && Object.keys(primary.params).length > 0) {
      const defaults = buildDefaultParams(schemaProps)
      const merged: Record<string, unknown> = { ...defaults, ...primary.params }
      if (targetVersion && primary.version && primary.version !== targetVersion && defaults.image !== undefined) {
        merged.image = defaults.image
      }
      setParamsObj(merged)
      setParamsText(JSON.stringify(merged, null, 2))
      setInheritedInstance(primary.instance)
    }
  }, [packageID, paramsTouched, matchedInstalled, schemaProps, targetVersion, instance])

  const applyInstalledRecord = (row: CatalogInstalledNode) => {
    if (row.instance) setInstance(row.instance)
    const defaults = buildDefaultParams(schemaProps)
    const merged: Record<string, unknown> =
      row.params && Object.keys(row.params).length > 0 ? { ...defaults, ...row.params } : { ...defaults }
    if (targetVersion && row.version && row.version !== targetVersion && defaults.image !== undefined) {
      merged.image = defaults.image
    }
    setParamsObj(merged)
    setParamsText(JSON.stringify(merged, null, 2))
    setInheritedInstance(row.instance)
    setParamsTouched(true)
    setPreview(null)
  }

  const startFreshInstance = () => {
    const defaults = buildDefaultParams(schemaProps)
    const existingNames = new Set(matchedInstalled.map((r) => r.instance))
    let idx = matchedInstalled.length + 1
    let candidate = `${packageName || 'app'}-${idx}`
    while (existingNames.has(candidate)) {
      idx++
      candidate = `${packageName || 'app'}-${idx}`
    }
    setInstance(candidate)
    setParamsObj(defaults)
    setParamsText(JSON.stringify(defaults, null, 2))
    setInheritedInstance(null)
    setParamsTouched(true)
    setPreview(null)
  }

  const resetToDefaultParams = () => {
    const defaults = buildDefaultParams(schemaProps)
    setParamsObj(defaults)
    setParamsText(JSON.stringify(defaults, null, 2))
    setInheritedInstance(null)
    setParamsTouched(true)
    setPreview(null)
  }

  const renderInstalledHint = () => {
    if (matchedInstalled.length === 0) return null
    return (
      <Alert
        type="info"
        showIcon
        message={
          targetVersion
            ? `所选目标中已有 ${matchedInstalled.length} 条该应用安装记录（本次目标版本 v${targetVersion}）`
            : `所选目标中已有 ${matchedInstalled.length} 条该应用安装记录`
        }
        description={
          <Space direction="vertical" size={4} style={{ width: '100%' }}>
            {matchedInstalled.map((row) => {
              const statusLabel = INSTALLED_STATUS_LABELS[row.status] ?? row.status
              const sameVersion = targetVersion && row.version === targetVersion
              const isSelected = inheritedInstance === row.instance && instance === row.instance
              return (
                <div
                  key={`${row.node_id}-${row.instance}`}
                  style={{ fontSize: 12, display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: 4 }}
                >
                  <Typography.Text strong>{row.hostname || row.node_id.slice(0, 8)}</Typography.Text>
                  <span>· 实例</span>
                  <Typography.Text code>{row.instance}</Typography.Text>
                  <span>· 当前版本</span>
                  <Tag style={{ margin: 0 }}>v{row.version || '-'}</Tag>
                  <Tag color={row.status === 'running' ? 'success' : row.status === 'pushed' ? 'cyan' : 'default'} style={{ margin: 0 }}>
                    {statusLabel}
                  </Tag>
                  {targetVersion && (
                    <Typography.Text type="secondary">
                      {sameVersion ? '（同版本重部署）' : `（升级至 v${targetVersion}）`}
                    </Typography.Text>
                  )}
                  <Button
                    type={isSelected ? 'primary' : 'link'}
                    size="small"
                    style={isSelected ? { height: 20, fontSize: 11, paddingInline: 6 } : { padding: 0, height: 'auto', fontSize: 12 }}
                    onClick={() => applyInstalledRecord(row)}
                  >
                    {isSelected ? '已选中此实例' : '选用此实例参数'}
                  </Button>
                </div>
              )
            })}
            <Space size={10} wrap>
              <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                {inheritedInstance
                  ? `已自动继承实例 ${inheritedInstance} 的上次非敏感部署参数（跨版本升级自动保留新版本默认镜像）。`
                  : '保持相同实例名将原地覆盖/升级并记录上一版本；如需同主机多开，可点击新开独立实例。'}
              </Typography.Text>
              {inheritedInstance && (
                <Button type="link" size="small" style={{ padding: 0, height: 'auto' }} onClick={resetToDefaultParams}>
                  恢复默认参数
                </Button>
              )}
              <Button type="link" size="small" style={{ padding: 0, height: 'auto' }} onClick={startFreshInstance}>
                新开独立实例
              </Button>
            </Space>
          </Space>
        }
      />
    )
  }

  const renderEphemeralSSHCreds = () => {
    if (ephemeralTargetNodes.length === 0) return null
    return (
      <div
        style={{
          padding: 12,
          borderRadius: 8,
          border: '1px solid #bfdbfe',
          background: '#eff6ff',
        }}
      >
        <Space direction="vertical" style={{ width: '100%' }} size={10}>
          <Typography.Text strong style={{ fontSize: 13 }}>
            SSH 一次性凭据（临时模式节点必填，仅用于本次请求，绝不保存或写入审计日志）
          </Typography.Text>
          {ephemeralTargetNodes.map((n) => {
            const entry = sshCreds[n.id] ?? {}
            const authType = entry.auth_type ?? n.ssh?.auth_type ?? 'key'
            return (
              <div
                key={n.id}
                style={{
                  padding: 10,
                  borderRadius: 6,
                  background: '#ffffff',
                  border: '1px solid #dbeafe',
                }}
              >
                <Space
                  style={{ width: '100%', justifyContent: 'space-between', marginBottom: 8 }}
                  wrap
                >
                  <Space size={6}>
                    <Typography.Text strong>{n.hostname}</Typography.Text>
                    <Tag color="blue">{n.access_mode === 'ssh' ? 'SSH 无 Agent' : 'SSH 通道'}</Tag>
                    {n.ssh && (
                      <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                        {n.ssh.user}@{n.ssh.host}:{n.ssh.port || 22}
                      </Typography.Text>
                    )}
                  </Space>
                  <Radio.Group
                    size="small"
                    optionType="button"
                    value={authType}
                    onChange={(e) => updateSSHCred(n.id, { auth_type: e.target.value })}
                    options={[
                      { value: 'key', label: '私钥' },
                      { value: 'password', label: '密码' },
                    ]}
                  />
                </Space>
                {authType === 'password' ? (
                  <Input.Password
                    placeholder={`输入 ${n.hostname} 的 SSH 密码`}
                    value={entry.password ?? ''}
                    onChange={(e) => updateSSHCred(n.id, { password: e.target.value })}
                  />
                ) : (
                  <Space direction="vertical" style={{ width: '100%' }} size={6}>
                    <Input.TextArea
                      rows={3}
                      placeholder={`粘贴 ${n.hostname} 的 SSH 私钥 PEM`}
                      value={entry.private_key_pem ?? ''}
                      onChange={(e) => updateSSHCred(n.id, { private_key_pem: e.target.value })}
                      style={{ fontFamily: "'Courier New', monospace", fontSize: 12 }}
                    />
                    <Input.Password
                      placeholder="私钥口令 Passphrase（若无留空）"
                      value={entry.passphrase ?? ''}
                      onChange={(e) => updateSSHCred(n.id, { passphrase: e.target.value })}
                    />
                  </Space>
                )}
                {n.ssh?.jump_host && (
                  <div style={{ marginTop: 8, paddingTop: 8, borderTop: '1px dashed #e4e4e7' }}>
                    <Typography.Text type="secondary" style={{ fontSize: 12, display: 'block', marginBottom: 6 }}>
                      跳板机 {n.ssh.jump_user || n.ssh.user}@{n.ssh.jump_host}:{n.ssh.jump_port || 22} 独立凭据（可选，留空则复用上方目标主机凭据）
                    </Typography.Text>
                    {n.ssh.jump_auth_type === 'password' ? (
                      <Input.Password
                        size="small"
                        placeholder="跳板机 SSH 密码（留空复用目标主机凭据）"
                        value={entry.jump_password ?? ''}
                        onChange={(e) => updateSSHCred(n.id, { jump_password: e.target.value })}
                      />
                    ) : (
                      <Space direction="vertical" style={{ width: '100%' }} size={4}>
                        <Input.TextArea
                          rows={2}
                          placeholder="跳板机 SSH 私钥 PEM（留空复用目标主机私钥）"
                          value={entry.jump_private_key_pem ?? ''}
                          onChange={(e) => updateSSHCred(n.id, { jump_private_key_pem: e.target.value })}
                          style={{ fontFamily: "'Courier New', monospace", fontSize: 12 }}
                        />
                        <Input.Password
                          size="small"
                          placeholder="跳板机私钥口令（若无留空）"
                          value={entry.jump_passphrase ?? ''}
                          onChange={(e) => updateSSHCred(n.id, { jump_passphrase: e.target.value })}
                        />
                      </Space>
                    )}
                  </div>
                )}
              </div>
            )
          })}
        </Space>
      </div>
    )
  }

  const renderParamsEditor = () =>
    editMode === 'form' && schemaProps.length > 0 ? (
      <div
        style={{
          padding: 12,
          borderRadius: 8,
          border: '1px solid #e4e4e7',
          background: '#fafafa',
        }}
      >
        <Row gutter={[12, 10]}>
          {schemaProps.map(([key, prop]) => {
            const label = PARAM_LABELS[key] ?? key
            const val = paramsObj[key]
            return (
              <Col xs={24} sm={prop.type === 'array' || key === 'image' ? 24 : 12} key={key}>
                <div style={{ fontSize: 12, color: '#27272a', marginBottom: 4, fontWeight: 500 }}>
                  {label}{' '}
                  <Typography.Text type="secondary" style={{ fontSize: 11 }}>
                    ({key})
                  </Typography.Text>
                </div>
                {Array.isArray(prop.enum) && prop.enum.length > 0 ? (
                  <Select
                    style={{ width: '100%' }}
                    value={val as string}
                    onChange={(v) => updateFormParam(key, v)}
                    options={prop.enum.map((ev) => {
                      const s = String(ev)
                      return { value: ev, label: ENUM_LABELS[key]?.[s] ?? s }
                    })}
                  />
                ) : prop.type === 'integer' || prop.type === 'number' ? (
                  <InputNumber
                    style={{ width: '100%' }}
                    value={typeof val === 'number' ? val : Number(val ?? 0)}
                    onChange={(v) => updateFormParam(key, v ?? 0)}
                  />
                ) : prop.type === 'boolean' ? (
                  <Switch checked={Boolean(val)} onChange={(v) => updateFormParam(key, v)} />
                ) : prop.type === 'array' ? (
                  <Select
                    mode="tags"
                    style={{ width: '100%' }}
                    placeholder="输入后按回车添加（可选）"
                    value={Array.isArray(val) ? (val as string[]) : []}
                    onChange={(v) => updateFormParam(key, v)}
                  />
                ) : isSecretKey(key) ? (
                  <Input.Password
                    value={String(val ?? '')}
                    onChange={(e) => updateFormParam(key, e.target.value)}
                  />
                ) : (
                  <Input
                    value={String(val ?? '')}
                    onChange={(e) => updateFormParam(key, e.target.value)}
                  />
                )}
                {prop.description && (
                  <div style={{ fontSize: 11, color: '#71717a', marginTop: 2 }}>{prop.description}</div>
                )}
              </Col>
            )
          })}
        </Row>
      </div>
    ) : (
      <div>
        <Typography.Text type="secondary">应用参数（JSON 对象）</Typography.Text>
        <Input.TextArea
          rows={6}
          value={paramsText}
          onChange={(e) => setParamsText(e.target.value)}
          style={{ fontFamily: "'Courier New', monospace", fontSize: 12, marginTop: 4 }}
        />
      </div>
    )

  const pushSucceededCount = pushResults ? pushResults.filter((r) => !r.error).length : 0
  const pushFailedCount = pushResults ? pushResults.length - pushSucceededCount : 0
  const exportDirName = exportResult
    ? exportResult.filename.replace(/\.tar\.gz$/i, '') || `${exportResult.instance}-delivery`
    : ''
  const exportInstallCmd = exportResult
    ? `mkdir -p ${exportDirName} && tar -xzf ${exportResult.filename} -C ${exportDirName} && cd ${exportDirName} && sudo ./install.sh`
    : ''

  return (
    <Modal
      title={packageID ? `安装 / 部署：${packageID}` : '部署'}
      open={packageID !== null}
      width={780}
      onCancel={onClose}
      footer={renderFooter()}
    >
      <Space direction="vertical" style={{ width: '100%' }} size={12}>
        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            flexWrap: 'wrap',
            gap: 8,
            padding: '10px 12px',
            borderRadius: 8,
            border: '1px solid #e4e4e7',
            background: '#f8fafc',
          }}
        >
          <Space size={8} align="center" wrap>
            <Typography.Text strong style={{ color: '#18181b', fontSize: 13 }}>
              交付模式
            </Typography.Text>
            <Segmented
              value={deliveryMode}
              disabled={anyBusy}
              onChange={(v) => handleDeliveryModeChange(v as DeliveryMode)}
              options={deliverySegmentedOptions}
            />
          </Space>
          {schemaProps.length > 0 && (
            <Segmented
              size="small"
              value={editMode}
              onChange={(v) => handleEditModeChange(v as 'form' | 'json')}
              options={[
                { value: 'form', label: '参数表单' },
                { value: 'json', label: '高级 JSON' },
              ]}
            />
          )}
        </div>

        {!hasComposeRuntime && (
          <Alert
            type={allowedDeliveryModes.includes('direct') ? 'info' : 'warning'}
            showIcon
            message={
              allowedDeliveryModes.includes('direct')
                ? '当前应用仅支持原生 systemd 运行时，推送部署包与导出离线交付包仅适用于 Docker (Compose) 应用。'
                : '当前策略已禁用「直接部署」，且该应用未提供 Docker (Compose) 运行时，暂不可生成交付包。'
            }
          />
        )}

        {deliveryMode === 'direct' && (
          <>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8 }}>
              <Space wrap>
                <Typography.Text strong>运行方式：</Typography.Text>
                {runtimeChoices.length > 1 ? (
                  <Radio.Group
                    value={activeRuntime}
                    onChange={(e) => {
                      setRuntime(e.target.value)
                      setPreview(null)
                    }}
                    optionType="button"
                    size="small"
                    options={runtimeChoices.map((r) => ({
                      value: r,
                      label: r === 'compose' ? 'Docker (Compose)' : '原生 (systemd)',
                    }))}
                  />
                ) : (
                  <Tag color={activeRuntime === 'compose' ? 'blue' : 'geekblue'}>
                    {activeRuntime === 'compose' ? 'Docker (Compose)' : '原生 (systemd)'}
                  </Tag>
                )}
                {activeReadiness && (
                  <Tag color={activeReadiness.ready ? (activeReadiness.mode === 'offline' ? 'green' : 'processing') : 'error'}>
                    {activeReadiness.ready
                      ? activeReadiness.mode === 'offline'
                        ? '离线制品已就绪'
                        : '在线拉取就绪'
                      : '缺少离线制品'}
                  </Tag>
                )}
              </Space>
            </div>

            {activeReadiness && !activeReadiness.ready && (
              <Alert
                type="warning"
                showIcon
                message={`当前所选运行方式（${activeRuntime}）缺少离线制品，暂不可直接部署`}
                description={
                  activeReadiness.missing_artifacts && activeReadiness.missing_artifacts.length > 0
                    ? `缺失制品：${activeReadiness.missing_artifacts.join('、')}。请切换到 Docker (Compose) 模式或先在安装包页面导入对应离线制品。`
                    : '请切换为 Docker (Compose) 运行方式或先上传对应离线制品。'
                }
              />
            )}

            <Row gutter={12}>
              <Col xs={24} md={8}>
                <Radio.Group
                  value={targetMode}
                  onChange={(e) => setTargetMode(e.target.value)}
                  options={[
                    { value: 'nodes', label: '指定节点' },
                    { value: 'group', label: '按分组' },
                  ]}
                  optionType="button"
                  style={{ width: '100%' }}
                />
              </Col>
              <Col xs={24} md={16}>
                {targetMode === 'nodes' ? (
                  <Select
                    mode="multiple"
                    placeholder={
                      deployableNodes.length === 0
                        ? '当前没有可用节点（请先接入在线 Agent 或登记 SSH 节点）'
                        : '选择目标节点（支持在线 Agent 与 SSH 无 Agent 节点）'
                    }
                    style={{ width: '100%' }}
                    value={selectedNodes}
                    onChange={(vals) => {
                      setSelectedNodes(vals)
                      setPreview(null)
                    }}
                    options={nodes.map((n) => {
                      const isSSH = n.access_mode === 'ssh'
                      const sshCredTag =
                        n.ssh?.credential_mode === 'stored' && n.ssh?.has_credential
                          ? '已存凭据'
                          : '临时凭据'
                      return {
                        value: n.id,
                        disabled: !isSSH && n.status !== 'online',
                        label: isSSH
                          ? `${n.hostname} (SSH 无 Agent · ${sshCredTag} · ${n.id.slice(0, 8)})`
                          : `${n.hostname} (${n.status === 'online' ? '在线' : '离线 · 不可部署'} · ${n.id.slice(0, 8)})`,
                      }
                    })}
                  />
                ) : (
                  <Input
                    placeholder="分组名（如 cloud / prod）"
                    value={group}
                    onChange={(e) => setGroup(e.target.value)}
                  />
                )}
              </Col>
            </Row>

            {renderInstalledHint()}
            {renderEphemeralSSHCreds()}

            {(scope === 'instance' || !scope) && (
              <Input
                addonBefore="实例名"
                placeholder={
                  scope === 'instance'
                    ? '必填（如 nginx-prod，同主机可部署多实例）'
                    : 'scope:instance 包必填，节点级包留空'
                }
                value={instance}
                onChange={(e) => setInstance(e.target.value)}
              />
            )}

            {renderParamsEditor()}

            {preview && preview.preflight_error && (
              <Alert type="error" showIcon message="环境预检未能完成" description={preview.preflight_error} />
            )}
            {preview && preview.preflight_results && preview.preflight_results.length > 0 && (
              <Alert
                type={preview.preflight_ok ? 'success' : 'warning'}
                showIcon
                message={
                  preview.preflight_ok
                    ? '环境预检全部通过，可以立即部署'
                    : `环境预检存在 ${failedPreflights.length} 项阻塞问题，修复后方可部署`
                }
                description={
                  <Space direction="vertical" size={8} style={{ width: '100%', marginTop: 4 }}>
                    {preview.preflight_results.map((item) => (
                      <div key={item.id} style={{ fontSize: 12 }}>
                        <div>
                          <Tag color={item.ok ? 'success' : 'error'}>{item.ok ? '通过' : '未通过'}</Tag>
                          <Typography.Text code>{item.type}</Typography.Text>{' '}
                          <span>{item.message}</span>
                        </div>
                        {!item.ok && (
                          <div style={{ color: '#b45309', marginTop: 2, paddingLeft: 52 }}>
                            建议：{preflightRemediation(item.type, item.message)}
                          </div>
                        )}
                      </div>
                    ))}
                    {onlySoftFails && (
                      <Checkbox
                        checked={ignoreSoftPreflight}
                        onChange={(e) => setIgnoreSoftPreflight(e.target.checked)}
                        style={{ marginTop: 2 }}
                      >
                        <Typography.Text style={{ fontSize: 12 }}>
                          我已了解风险，忽略磁盘 / 建议项警告并强制部署（本次忽略将记入审计日志）
                        </Typography.Text>
                      </Checkbox>
                    )}
                    {failedPreflights.length > 0 && (
                      <Space wrap style={{ marginTop: 4 }}>
                        {missingDocker && (
                          <Button
                            size="small"
                            type="primary"
                            onClick={() => {
                              if (onInstallDocker) {
                                onInstallDocker()
                              } else {
                                onClose()
                                navigate('/catalog')
                              }
                            }}
                          >
                            安装 Docker 引擎
                          </Button>
                        )}
                        {hasPolicyIssue && (
                          <Button
                            size="small"
                            type="primary"
                            onClick={() => {
                              onClose()
                              navigate('/port-forwards?tab=ssh&bootstrap=1')
                            }}
                          >
                            前往 SSH 开启管理模式
                          </Button>
                        )}
                        <Button size="small" loading={checkingEnv} onClick={() => void doPreview(true)}>
                          重新预检
                        </Button>
                      </Space>
                    )}
                  </Space>
                }
              />
            )}
            {preview && (
              <Collapse
                size="small"
                items={[
                  {
                    key: 'steps',
                    label: `执行步骤（${preview.steps.length}）`,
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
                    label: `声明预检项（${preview.preflight.length}）`,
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
            )}
            {results && (
              <>
                <Alert
                  type="success"
                  showIcon
                  message="部署任务已创建（每节点一个任务）"
                  action={
                    firstTaskID ? (
                      <Button size="small" type="primary" onClick={() => jumpToTask(firstTaskID)}>
                        查看实时部署日志 →
                      </Button>
                    ) : undefined
                  }
                />
                <Table
                  rowKey={(r) => r.node_id}
                  size="small"
                  pagination={false}
                  dataSource={results}
                  columns={[
                    {
                      title: '服务器',
                      dataIndex: 'node_id',
                      render: (v: string) => nodeNameById[v] ?? `${v.slice(0, 13)}…`,
                    },
                    {
                      title: '任务',
                      dataIndex: 'task_id',
                      render: (v: string) =>
                        v ? (
                          <Button type="link" size="small" onClick={() => jumpToTask(v)}>
                            {v.slice(0, 13)}…（看日志）
                          </Button>
                        ) : (
                          '-'
                        ),
                    },
                    { title: '状态', dataIndex: 'status', render: (v: string) => v || '-' },
                    { title: '错误', dataIndex: 'error', render: (v: string) => v || '-' },
                  ]}
                />
              </>
            )}
          </>
        )}

        {deliveryMode === 'push_bundle' && (
          <>
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
              仅通过 SSH 上传渲染后的部署目录、安装脚本及可选离线镜像，不在目标主机执行任何安装或 Docker 命令。
            </Typography.Text>

            {sshConfiguredNodes.length === 0 && (
              <Alert
                type="warning"
                showIcon
                message="当前没有已配置 SSH 信息的节点"
                description="请先在主机管理页面添加 SSH 主机或为现有节点补充 SSH 连接信息后再推送部署包。"
              />
            )}

            <Select
              mode="multiple"
              style={{ width: '100%' }}
              placeholder={
                sshConfiguredNodes.length === 0
                  ? '暂无已配置 SSH 的节点'
                  : '选择 1 台或多台已配置 SSH 的目标主机'
              }
              value={pushSelectedNodes}
              onChange={(vals) => {
                setPushSelectedNodes(vals)
                setPushResults(null)
              }}
              options={sshConfiguredNodes.map((n) => {
                const credTag =
                  n.ssh?.credential_mode === 'stored' && n.ssh?.has_credential
                    ? '已存凭据'
                    : '临时凭据'
                return {
                  value: n.id,
                  label: `${n.hostname} (${n.ssh!.user}@${n.ssh!.host}:${n.ssh!.port || 22} · ${credTag})`,
                }
              })}
            />

            <Row gutter={12}>
              <Col xs={24} md={14}>
                <Input
                  addonBefore="目标目录"
                  placeholder="默认使用节点部署根目录/<实例名>"
                  value={pushTargetDir}
                  onChange={(e) => setPushTargetDir(e.target.value)}
                />
              </Col>
              <Col xs={24} md={10}>
                <Select
                  style={{ width: '100%' }}
                  value={deliverArch}
                  onChange={setDeliverArch}
                  options={ARCH_OPTIONS}
                />
              </Col>
            </Row>

            <Row gutter={12} align="middle">
              <Col xs={24} md={12}>
                <Input
                  addonBefore="实例名"
                  placeholder={packageName ? `可选，留空默认使用 ${packageName}` : '可选，留空默认使用应用名'}
                  value={instance}
                  onChange={(e) => setInstance(e.target.value)}
                />
              </Col>
              <Col xs={24} md={12}>
                <Space size={8}>
                  <Switch checked={includeImages} onChange={setIncludeImages} />
                  <Typography.Text style={{ fontSize: 13 }}>
                    包含离线容器镜像（自动拉取并打包 images/*.tar）
                  </Typography.Text>
                </Space>
              </Col>
            </Row>

            {renderInstalledHint()}
            {renderEphemeralSSHCreds()}
            {renderParamsEditor()}

            {pushResults && (
              <Space direction="vertical" style={{ width: '100%' }} size={10}>
                <Alert
                  type={
                    pushFailedCount === 0
                      ? 'success'
                      : pushSucceededCount > 0
                        ? 'warning'
                        : 'error'
                  }
                  showIcon
                  message={`部署包推送完成：成功 ${pushSucceededCount} 台，失败 ${pushFailedCount} 台`}
                />
                {pushResults.map((item) => {
                  const uploadedCount = item.uploaded_files?.length ?? 0
                  const skippedCount = item.skipped_files?.length ?? 0
                  const runCmd = item.run_command || `cd ${item.remote_dir} && sudo ./install.sh`
                  return (
                    <div
                      key={item.node_id}
                      style={{
                        padding: 12,
                        borderRadius: 8,
                        border: `1px solid ${item.error ? '#fecaca' : '#e4e4e7'}`,
                        background: '#ffffff',
                      }}
                    >
                      <div
                        style={{
                          display: 'flex',
                          justifyContent: 'space-between',
                          alignItems: 'center',
                          flexWrap: 'wrap',
                          gap: 8,
                          marginBottom: 6,
                        }}
                      >
                        <Space size={8} wrap>
                          <Typography.Text strong style={{ color: '#18181b' }}>
                            {item.hostname || nodeNameById[item.node_id] || item.node_id}
                          </Typography.Text>
                          <Tag color={item.error ? 'error' : 'success'}>
                            {item.error ? '推送失败' : '推送成功'}
                          </Tag>
                          {item.remote_dir && (
                            <Typography.Text code style={{ fontSize: 12 }}>
                              {item.remote_dir}
                            </Typography.Text>
                          )}
                        </Space>
                        {!item.error && (
                          <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                            已上传 {uploadedCount} 个文件 / 跳过 {skippedCount} 个未变更文件
                          </Typography.Text>
                        )}
                      </div>
                      {item.error ? (
                        <Typography.Text type="danger" style={{ fontSize: 12 }}>
                          {item.error}
                        </Typography.Text>
                      ) : (
                        <div
                          style={{
                            display: 'flex',
                            justifyContent: 'space-between',
                            alignItems: 'center',
                            gap: 8,
                            padding: '8px 10px',
                            borderRadius: 6,
                            background: '#18181b',
                            color: '#f4f4f5',
                          }}
                        >
                          <code
                            style={{
                              fontSize: 12,
                              fontFamily: "'Consolas', 'Courier New', monospace",
                              wordBreak: 'break-all',
                            }}
                          >
                            {runCmd}
                          </code>
                          <Button
                            size="small"
                            style={{
                              background: '#2563eb',
                              borderColor: '#2563eb',
                              color: '#ffffff',
                              flexShrink: 0,
                            }}
                            onClick={() => void handleCopyCommand(runCmd)}
                          >
                            复制命令
                          </Button>
                        </div>
                      )}
                    </div>
                  )
                })}
              </Space>
            )}
          </>
        )}

        {deliveryMode === 'export_bundle' && (
          <>
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
              无需选择目标服务器，直接在本地导出自包含单应用离线交付包（.tar.gz），交由现场人员拷贝至目标主机执行安装。
            </Typography.Text>

            <Row gutter={12} align="middle">
              <Col xs={24} md={10}>
                <Select
                  style={{ width: '100%' }}
                  value={deliverArch}
                  onChange={setDeliverArch}
                  options={ARCH_OPTIONS}
                />
              </Col>
              <Col xs={24} md={14}>
                <Input
                  addonBefore="实例名"
                  placeholder={packageName ? `可选，留空默认使用 ${packageName}` : '可选，留空默认使用应用名'}
                  value={instance}
                  onChange={(e) => setInstance(e.target.value)}
                />
              </Col>
            </Row>

            <Space size={8}>
              <Switch checked={includeImages} onChange={setIncludeImages} />
              <Typography.Text style={{ fontSize: 13 }}>
                包含离线容器镜像（images/*.tar）
              </Typography.Text>
            </Space>

            {renderParamsEditor()}

            {exportResult && (
              <div
                style={{
                  padding: 12,
                  borderRadius: 8,
                  border: '1px solid #bfdbfe',
                  background: '#f8fafc',
                }}
              >
                <Space direction="vertical" style={{ width: '100%' }} size={8}>
                  <Space wrap size={8}>
                    <Tag color="success">导出成功</Tag>
                    <Typography.Text strong style={{ color: '#18181b' }}>
                      {exportResult.filename}
                    </Typography.Text>
                    <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                      共 {exportResult.filesCount} 个文件 · {exportResult.imagesCount} 个离线镜像 · {exportResult.arch}
                    </Typography.Text>
                  </Space>
                  <Typography.Text style={{ fontSize: 12, color: '#3f3f46' }}>
                    目标主机交付说明：解压后执行 sudo ./install.sh（可选运行 sha256sum -c SHA256SUMS 校验完整性）。
                  </Typography.Text>
                  <div
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'center',
                      gap: 8,
                      padding: '8px 10px',
                      borderRadius: 6,
                      background: '#18181b',
                      color: '#f4f4f5',
                    }}
                  >
                    <code
                      style={{
                        fontSize: 12,
                        fontFamily: "'Consolas', 'Courier New', monospace",
                        wordBreak: 'break-all',
                      }}
                    >
                      {exportInstallCmd}
                    </code>
                    <Button
                      size="small"
                      style={{
                        background: '#2563eb',
                        borderColor: '#2563eb',
                        color: '#ffffff',
                        flexShrink: 0,
                      }}
                      onClick={() => void handleCopyCommand(exportInstallCmd)}
                    >
                      复制命令
                    </Button>
                  </div>
                </Space>
              </div>
            )}
          </>
        )}
      </Space>
    </Modal>
  )
}
