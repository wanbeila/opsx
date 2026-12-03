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
  listNodes,
  type DeployPreview,
  type DeployTargetResult,
  type NodeView,
  type RuntimeReadiness,
  type SSHOneShotCredentials,
} from '../api/client'

interface SchemaProperty {
  type?: string
  default?: unknown
  enum?: unknown[]
  description?: string
}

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

function preflightRemediation(type: string): string {
  switch (type) {
    case 'docker_ready':
      return '目标主机未安装 Docker 或服务未运行。请先从应用商店安装「Docker 引擎」。'
    case 'policy_manage':
      return '目标节点未开启部署管理模式（mode: manage），请通过 SSH 纳管重新启用或手动编辑 /etc/opsx/policy.yaml。'
    case 'disk_free':
      return '目标挂载分区剩余磁盘空间不足。可尝试修改上方数据目录到空闲磁盘，或在目标主机清理空间后重新预检。'
    case 'port_free':
      return '目标端口已被占用。请直接修改上方监听端口参数后点击「环境预检」重新校验。'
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

// DeployPackageModal is the package deploy dialog. When paramsSchema is
// supplied (from the App Store), it renders a structured parameter form with
// defaults and a synchronized JSON toggle.
export default function DeployPackageModal({
  packageID,
  packageName,
  scope,
  initialRuntime,
  availableRuntimes,
  paramsSchema,
  runtimeStatus,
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
  onInstallDocker?: () => void
  onClose: () => void
}) {
  const { message } = App.useApp()
  const navigate = useNavigate()
  const schemaProps = useMemo(() => extractSchemaProps(paramsSchema), [paramsSchema])
  const [nodes, setNodes] = useState<NodeView[]>([])
  const [targetMode, setTargetMode] = useState<'nodes' | 'group'>('nodes')
  const [selectedNodes, setSelectedNodes] = useState<string[]>([])
  const [group, setGroup] = useState('')
  const [runtime, setRuntime] = useState<string>(initialRuntime ?? '')
  const [editMode, setEditMode] = useState<'form' | 'json'>('form')
  const [paramsObj, setParamsObj] = useState<Record<string, unknown>>({})
  const [paramsText, setParamsText] = useState('{}')
  const [instance, setInstance] = useState('')
  const [preview, setPreview] = useState<DeployPreview | null>(null)
  const [results, setResults] = useState<DeployTargetResult[] | null>(null)
  const [checkingEnv, setCheckingEnv] = useState(false)
  const [previewing, setPreviewing] = useState(false)
  const [deploying, setDeploying] = useState(false)
  const [ignoreSoftPreflight, setIgnoreSoftPreflight] = useState(false)
  const [sshCreds, setSSHCreds] = useState<Record<string, SSHOneShotCredentials>>({})

  const nodeNameById = useMemo(() => {
    const map: Record<string, string> = {}
    for (const n of nodes) map[n.id] = n.hostname
    return map
  }, [nodes])

  const deployableNodes = useMemo(
    () => nodes.filter((n) => n.access_mode === 'ssh' || n.status === 'online'),
    [nodes],
  )

  const needsEphemeralSSH = (n: NodeView): boolean =>
    n.access_mode === 'ssh' && (n.ssh?.credential_mode === 'ephemeral' || !n.ssh?.has_credential)

  const targetedNodes = useMemo(() => {
    if (targetMode === 'nodes') {
      const selected = new Set(selectedNodes)
      return nodes.filter((n) => selected.has(n.id))
    }
    const g = group.trim()
    return g ? nodes.filter((n) => n.group === g) : []
  }, [nodes, targetMode, selectedNodes, group])

  const ephemeralTargetNodes = useMemo(
    () => targetedNodes.filter(needsEphemeralSSH),
    [targetedNodes],
  )

  useEffect(() => {
    if (!packageID) return
    const defaults = buildDefaultParams(schemaProps)
    setTargetMode('nodes')
    setSelectedNodes([])
    setGroup('')
    setRuntime(initialRuntime ?? '')
    setEditMode(schemaProps.length > 0 ? 'form' : 'json')
    setParamsObj(defaults)
    setParamsText(JSON.stringify(defaults, null, 2))
    setInstance(scope === 'instance' && packageName ? packageName : '')
    setPreview(null)
    setResults(null)
    setIgnoreSoftPreflight(false)
    setSSHCreds({})
    listNodes()
      .then((res) => {
        const list = res.data.nodes ?? []
        setNodes(list)
        const ready = list.filter((n) => n.access_mode === 'ssh' || n.status === 'online')
        if (ready.length === 1) {
          setSelectedNodes([ready[0].id])
        }
      })
      .catch(() => undefined)
  }, [packageID, packageName, scope, initialRuntime, schemaProps])

  const updateFormParam = (key: string, value: unknown) => {
    setParamsObj((prev) => {
      const next = { ...prev, [key]: value }
      setParamsText(JSON.stringify(next, null, 2))
      return next
    })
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
  ): { creds: Record<string, SSHOneShotCredentials>; missing: NodeView[] } => {
    const creds: Record<string, SSHOneShotCredentials> = {}
    const missing: NodeView[] = []
    for (const n of checkNodes) {
      if (!needsEphemeralSSH(n)) continue
      const entry = sshCreds[n.id] ?? {}
      const authType = entry.auth_type ?? n.ssh?.auth_type ?? 'key'
      if (authType === 'password') {
        if (!entry.password) {
          missing.push(n)
          continue
        }
        creds[n.id] = { auth_type: 'password', password: entry.password }
      } else {
        if (!entry.private_key_pem?.trim()) {
          missing.push(n)
          continue
        }
        creds[n.id] = {
          auth_type: 'key',
          private_key_pem: entry.private_key_pem,
          ...(entry.passphrase ? { passphrase: entry.passphrase } : {}),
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
    if (checkEnv && targetNode && needsEphemeralSSH(targetNode)) {
      const { creds, missing } = collectSSHCredentials([targetNode])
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
    const { creds: sshCredentials, missing } = collectSSHCredentials(ephemeralTargetNodes)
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
      message.success('部署任务已下发，可点击下方任务链接查看实时日志')
    } catch (err) {
      notifyError(message, err, '部署失败')
    } finally {
      setDeploying(false)
    }
  }

  const anyBusy = checkingEnv || previewing || deploying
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

  return (
    <Modal
      title={packageID ? `安装 / 部署：${packageID}` : '部署'}
      open={packageID !== null}
      width={780}
      onCancel={onClose}
      footer={[
        <Button
          key="check-env"
          onClick={() => void doPreview(true)}
          loading={checkingEnv}
          disabled={previewing || deploying}
        >
          环境预检
        </Button>,
        <Button
          key="preview"
          onClick={() => void doPreview(false)}
          loading={previewing}
          disabled={checkingEnv || deploying}
        >
          预览渲染
        </Button>,
        <Button
          key="deploy"
          type="primary"
          onClick={doDeploy}
          loading={deploying}
          disabled={activeReadiness?.ready === false || preflightBlocked || checkingEnv || previewing}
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
      ]}
    >
      <Space direction="vertical" style={{ width: '100%' }} size={12}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8 }}>
          <Space wrap>
            <Typography.Text strong>部署方式：</Typography.Text>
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

        {activeReadiness && !activeReadiness.ready && (
          <Alert
            type="warning"
            showIcon
            message={`当前所选部署方式（${activeRuntime}）缺少离线制品，暂不可直接部署`}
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
              <Input placeholder="分组名（如 cloud / prod）" value={group} onChange={(e) => setGroup(e.target.value)} />
            )}
          </Col>
        </Row>

        {ephemeralTargetNodes.length > 0 && (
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
                        <Tag color="cyan">SSH 无 Agent</Tag>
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
                  </div>
                )
              })}
            </Space>
          </div>
        )}

        {(scope === 'instance' || !scope) && (
          <Input
            addonBefore="实例名"
            placeholder={scope === 'instance' ? '必填（如 nginx-prod，同主机可部署多实例）' : 'scope:instance 包必填，节点级包留空'}
            value={instance}
            onChange={(e) => setInstance(e.target.value)}
          />
        )}

        {editMode === 'form' && schemaProps.length > 0 ? (
          <div
            style={{
              padding: 12,
              borderRadius: 8,
              border: '1px solid #eef0f3',
              background: '#fafafa',
            }}
          >
            <Row gutter={[12, 10]}>
              {schemaProps.map(([key, prop]) => {
                const label = PARAM_LABELS[key] ?? key
                const val = paramsObj[key]
                return (
                  <Col xs={24} sm={prop.type === 'array' || key === 'image' ? 24 : 12} key={key}>
                    <div style={{ fontSize: 12, color: '#374151', marginBottom: 4, fontWeight: 500 }}>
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
                      <Switch
                        checked={Boolean(val)}
                        onChange={(v) => updateFormParam(key, v)}
                      />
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
                      <div style={{ fontSize: 11, color: '#6b7280', marginTop: 2 }}>{prop.description}</div>
                    )}
                  </Col>
                )
              })}
            </Row>
          </div>
        ) : (
          <div>
            <Typography.Text type="secondary">部署参数（JSON 对象）</Typography.Text>
            <Input.TextArea
              rows={6}
              value={paramsText}
              onChange={(e) => setParamsText(e.target.value)}
              style={{ fontFamily: "'Courier New', monospace", fontSize: 12, marginTop: 4 }}
            />
          </div>
        )}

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
                        建议：{preflightRemediation(item.type)}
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
      </Space>
    </Modal>
  )
}
