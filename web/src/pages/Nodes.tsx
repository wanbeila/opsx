import { useCallback, useEffect, useMemo, useState } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import {
  Alert,
  Badge,
  Button,
  Card,
  Checkbox,
  Col,
  Collapse,
  Empty,
  Form,
  Input,
  InputNumber,
  Modal,
  Popconfirm,
  Radio,
  Row,
  Segmented,
  Select,
  Space,
  Switch,
  Table,
  Tag,
  Tooltip,
  Typography,
  message,
} from 'antd'
import type { TableProps } from 'antd'
import {
  clearNodeMaintenance,
  createSSHNode,
  deleteNode,
  deleteRelayGroup,
  getSettings,
  installNodeAgent,
  listArtifacts,
  listMaintenance,
  listNodes,
  listRelayGroups,
  notifyError,
  setNodeMaintenance,
  testSSHNode,
  uninstallNodeAgent,
  updateSSHNode,
  upgradeAgents,
  upsertRelayGroup,
  type AgentUpgradeResponse,
  type ArtifactView,
  type InstallNodeAgentRequest,
  type NodeView,
  type RelayGroupView,
  type SSHOneShotCredentials,
  type UpsertSSHNodeRequest,
} from '../api/client'
import AutoRefreshControl from '../components/AutoRefreshControl'
import { TABLE_SCROLL_Y } from '../layout'

function nodePresence(
  status: string,
  accessMode?: string,
): { badge: 'success' | 'warning' | 'error' | 'default'; text: string } {
  switch (status) {
    case 'online':
      return { badge: 'success', text: '在线' }
    case 'stopped':
      return { badge: 'warning', text: '已停止' }
    case 'pending':
      return accessMode === 'ssh'
        ? { badge: 'default', text: '待测连通' }
        : { badge: 'error', text: '离线' }
    case 'offline':
    default:
      return { badge: 'error', text: '离线' }
  }
}

function relativeTime(iso: string | null): string {
  if (!iso) return '从未连接'
  const diff = Date.now() - new Date(iso).getTime()
  if (Number.isNaN(diff)) return '-'
  if (diff < 60_000) return '刚刚'
  const minutes = Math.floor(diff / 60_000)
  if (minutes < 60) return `${minutes} 分钟前`
  const hours = Math.floor(minutes / 60)
  if (hours < 24) return `${hours} 小时前`
  return `${Math.floor(hours / 24)} 天前`
}

interface RelayFormValues {
  name: string
  addressesText: string
}

interface UpgradeFormValues {
  artifact_id: string
  batch: number
  max_failures: number
}

interface SSHNodeFormValues {
  hostname: string
  group: string
  host: string
  port: number
  user: string
  auth_type: 'key' | 'password'
  credential_mode: 'stored' | 'ephemeral'
  password?: string
  private_key_pem?: string
  passphrase?: string
  deploy_root: string
  host_key_fp?: string
  jump_host?: string
  jump_port?: number
  jump_user?: string
  jump_auth_type?: 'key' | 'password'
  jump_password?: string
  jump_private_key_pem?: string
  jump_passphrase?: string
  jump_host_key_fp?: string
}

interface OneShotTestFormValues {
  auth_type: 'key' | 'password'
  password?: string
  private_key_pem?: string
  passphrase?: string
}

interface InstallAgentFormValues {
  use_reverse_tunnel: boolean
  server_url?: string
  remote_bind_port?: number
  enable_port_forward: boolean
  enable_manage: boolean
  auth_type: 'key' | 'password'
  password?: string
  private_key_pem?: string
  passphrase?: string
}

function defaultServerURL(): string {
  if (typeof window === 'undefined') return ''
  return window.location.origin
}

function parseAccessModes(raw: string | undefined): string[] {
  if (!raw) return ['ssh', 'agent']
  const modes = raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
  return modes.length > 0 ? modes : ['ssh', 'agent']
}

export default function Nodes() {
  const navigate = useNavigate()
  const [searchParams, setSearchParams] = useSearchParams()
  const [messageApi, contextHolder] = message.useMessage()
  const [relayForm] = Form.useForm<RelayFormValues>()
  const [upgradeForm] = Form.useForm<UpgradeFormValues>()
  const [sshForm] = Form.useForm<SSHNodeFormValues>()
  const [testCredForm] = Form.useForm<OneShotTestFormValues>()
  const [installForm] = Form.useForm<InstallAgentFormValues>()
  const [activeTab, setActiveTab] = useState('nodes')

  const [nodes, setNodes] = useState<NodeView[]>([])
  const [loading, setLoading] = useState(false)
  const [updatedAt, setUpdatedAt] = useState<Date | null>(null)
  const [searchQuery, setSearchQuery] = useState('')
  const [accessModeFilter, setAccessModeFilter] = useState('all')
  const [statusFilter, setStatusFilter] = useState('all')
  const [groupFilter, setGroupFilter] = useState('all')
  const [maintenance, setMaintenance] = useState<Record<string, string>>({})
  const [allowedAccessModes, setAllowedAccessModes] = useState<string[]>(['ssh', 'agent'])

  // SSH node add/edit modal state
  const [sshModalOpen, setSshModalOpen] = useState(false)
  const [sshEditingNode, setSshEditingNode] = useState<NodeView | null>(null)
  const [sshSaving, setSshSaving] = useState(false)

  // SSH connectivity test state
  const [testingNodeId, setTestingNodeId] = useState<string | null>(null)
  const [testCredNode, setTestCredNode] = useState<NodeView | null>(null)

  // Install monitoring Agent modal state
  const [installNode, setInstallNode] = useState<NodeView | null>(null)
  const [installingAgent, setInstallingAgent] = useState(false)

  // Remote uninstall Agent modal state
  const [uninstallNode, setUninstallNode] = useState<NodeView | null>(null)
  const [uninstallPurge, setUninstallPurge] = useState(false)
  const [uninstallDeleteNode, setUninstallDeleteNode] = useState(false)
  const [uninstallingAgent, setUninstallingAgent] = useState(false)

  const sshAuthType = Form.useWatch('auth_type', sshForm) ?? 'key'
  const sshCredMode = Form.useWatch('credential_mode', sshForm) ?? 'stored'
  const testCredAuthType = Form.useWatch('auth_type', testCredForm) ?? 'key'
  const installUseTunnel = Form.useWatch('use_reverse_tunnel', installForm) ?? false
  const installAuthType = Form.useWatch('auth_type', installForm) ?? 'key'

  const [relayGroups, setRelayGroups] = useState<RelayGroupView[]>([])
  const [relayLoading, setRelayLoading] = useState(false)
  const [relayModalOpen, setRelayModalOpen] = useState(false)
  const [relayEditing, setRelayEditing] = useState(false)
  const [relaySaving, setRelaySaving] = useState(false)

  const [artifacts, setArtifacts] = useState<ArtifactView[]>([])
  const [upgrading, setUpgrading] = useState(false)
  const [upgradeResult, setUpgradeResult] = useState<AgentUpgradeResponse | null>(null)

  const sshAllowed = allowedAccessModes.includes('ssh')
  const agentAllowed = allowedAccessModes.includes('agent')

  const load = useCallback(
    async (quiet = false) => {
      if (!quiet) setLoading(true)
      try {
        const res = await listNodes()
        setNodes(res.data.nodes)
        const maint = await listMaintenance()
        const next: Record<string, string> = {}
        for (const row of maint.data.maintenance ?? []) {
          if (row.target_type === 'node') next[row.target_id] = row.until
        }
        setMaintenance(next)
        setUpdatedAt(new Date())
      } catch (err) {
        if (!quiet) notifyError(messageApi, err, '加载服务器列表失败')
      } finally {
        if (!quiet) setLoading(false)
      }
    },
    [messageApi],
  )

  const loadRelays = useCallback(async () => {
    setRelayLoading(true)
    try {
      const res = await listRelayGroups()
      setRelayGroups(res.data.groups ?? [])
    } catch {
      // Non-admin roles without user.manage may get 403; keep list empty silently.
      setRelayGroups([])
    } finally {
      setRelayLoading(false)
    }
  }, [])

  const loadArtifacts = useCallback(async () => {
    try {
      const res = await listArtifacts()
      setArtifacts(res.data.artifacts ?? [])
    } catch {
      setArtifacts([])
    }
  }, [])

  const loadPolicy = useCallback(async () => {
    try {
      const res = await getSettings()
      setAllowedAccessModes(
        parseAccessModes(res.data.settings?.allowed_access_modes ?? res.data.defaults?.allowed_access_modes),
      )
    } catch {
      // Keep default policy if settings cannot be read.
    }
  }, [])

  useEffect(() => {
    void load()
    void loadPolicy()
    void loadRelays()
    void loadArtifacts()
  }, [load, loadPolicy, loadRelays, loadArtifacts])

  const groups = useMemo(
    () => Array.from(new Set(nodes.map((n) => n.group).filter(Boolean))).sort(),
    [nodes],
  )

  const filtered = useMemo(() => {
    const q = searchQuery.trim().toLowerCase()
    return nodes.filter((n) => {
      if (statusFilter !== 'all' && n.status !== statusFilter) return false
      if (groupFilter !== 'all' && n.group !== groupFilter) return false
      if (accessModeFilter !== 'all') {
        const mode = n.access_mode === 'ssh' ? 'ssh' : 'agent'
        if (mode !== accessModeFilter) return false
      }
      if (!q) return true
      return (
        n.hostname.toLowerCase().includes(q) ||
        n.id.toLowerCase().includes(q) ||
        (n.group || '').toLowerCase().includes(q) ||
        (n.last_addr || '').toLowerCase().includes(q) ||
        (n.ssh?.host || '').toLowerCase().includes(q)
      )
    })
  }, [nodes, searchQuery, accessModeFilter, statusFilter, groupFilter])

  const handleDelete = async (id: string) => {
    try {
      await deleteNode(id)
      messageApi.success('服务器已删除')
      void load()
    } catch (err) {
      notifyError(messageApi, err, '删除服务器失败')
    }
  }

  const openCreateSSH = useCallback(() => {
    setSshEditingNode(null)
    sshForm.resetFields()
    sshForm.setFieldsValue({
      hostname: '',
      group: 'default',
      host: '',
      port: 22,
      user: 'root',
      auth_type: 'key',
      credential_mode: 'stored',
      deploy_root: '/opt/apps',
      host_key_fp: '',
      jump_host: '',
      jump_port: 22,
      jump_user: '',
      jump_auth_type: 'key',
      jump_password: '',
      jump_private_key_pem: '',
      jump_passphrase: '',
      jump_host_key_fp: '',
    })
    setSshModalOpen(true)
  }, [sshForm])

  useEffect(() => {
    if (!agentAllowed && activeTab !== 'nodes') {
      setActiveTab('nodes')
    }
  }, [agentAllowed, activeTab])

  useEffect(() => {
    if (searchParams.get('add_ssh') === '1') {
      openCreateSSH()
      const next = new URLSearchParams(searchParams)
      next.delete('add_ssh')
      setSearchParams(next, { replace: true })
    }
  }, [searchParams, setSearchParams, openCreateSSH])

  const openEditSSH = (node: NodeView) => {
    setSshEditingNode(node)
    sshForm.resetFields()
    sshForm.setFieldsValue({
      hostname: node.hostname,
      group: node.group || 'default',
      host: node.ssh?.host || '',
      port: node.ssh?.port || 22,
      user: node.ssh?.user || 'root',
      auth_type: node.ssh?.auth_type || 'key',
      credential_mode: node.ssh?.credential_mode || 'ephemeral',
      password: '',
      private_key_pem: '',
      passphrase: '',
      deploy_root: node.ssh?.deploy_root || '/opt/apps',
      host_key_fp: node.ssh?.host_key_fp || '',
      jump_host: node.ssh?.jump_host || '',
      jump_port: node.ssh?.jump_port || 22,
      jump_user: node.ssh?.jump_user || '',
      jump_auth_type: node.ssh?.jump_auth_type || 'key',
      jump_password: '',
      jump_private_key_pem: '',
      jump_passphrase: '',
      jump_host_key_fp: node.ssh?.jump_host_key_fp || '',
    })
    setSshModalOpen(true)
  }

  const handleSaveSSH = async () => {
    let values: SSHNodeFormValues
    try {
      values = await sshForm.validateFields()
    } catch {
      return
    }
    const jumpHost = values.jump_host?.trim() || ''
    const payload: UpsertSSHNodeRequest = {
      host: values.host.trim(),
      port: values.port || 22,
      user: values.user.trim(),
      auth_type: values.auth_type,
      credential_mode: values.credential_mode,
      deploy_root: (values.deploy_root || '/opt/apps').trim(),
      host_key_fp: values.host_key_fp?.trim() || undefined,
      jump_host: jumpHost,
      ...(jumpHost
        ? {
            jump_port: values.jump_port || 22,
            jump_user: values.jump_user?.trim() || undefined,
            jump_auth_type: values.jump_auth_type || values.auth_type,
            jump_host_key_fp: values.jump_host_key_fp?.trim() || undefined,
          }
        : {}),
    }
    if (!sshEditingNode) {
      if (values.hostname?.trim()) payload.hostname = values.hostname.trim()
      if (values.group?.trim()) payload.group = values.group.trim()
    }
    if (values.credential_mode === 'stored') {
      if (values.auth_type === 'password' && values.password) {
        payload.password = values.password
      }
      if (values.auth_type === 'key' && values.private_key_pem?.trim()) {
        payload.private_key_pem = values.private_key_pem.trim()
        if (values.passphrase) payload.passphrase = values.passphrase
      }
      if (jumpHost) {
        if (values.jump_password) payload.jump_password = values.jump_password
        if (values.jump_private_key_pem?.trim()) {
          payload.jump_private_key_pem = values.jump_private_key_pem.trim()
          if (values.jump_passphrase) payload.jump_passphrase = values.jump_passphrase
        }
      }
    }
    setSshSaving(true)
    try {
      if (sshEditingNode) {
        await updateSSHNode(sshEditingNode.id, payload)
        messageApi.success('SSH 配置已更新')
      } else {
        await createSSHNode(payload)
        messageApi.success('SSH 主机已添加')
      }
      setSshModalOpen(false)
      void load()
    } catch (err) {
      notifyError(messageApi, err, sshEditingNode ? '更新 SSH 配置失败' : '添加 SSH 主机失败')
    } finally {
      setSshSaving(false)
    }
  }

  const runTestSSH = async (node: NodeView, creds?: SSHOneShotCredentials) => {
    setTestingNodeId(node.id)
    try {
      const res = await testSSHNode(node.id, creds)
      if (res.data.ok) {
        const archText = [res.data.os, res.data.arch].filter(Boolean).join('/') || '未知架构'
        const dockerText = res.data.docker_version ? `Docker ${res.data.docker_version}` : '未检测到 Docker'
        messageApi.success(`连通正常：${archText} · ${dockerText}`)
      } else {
        messageApi.error(res.data.message || 'SSH 连通性测试失败')
      }
      void load(true)
    } catch (err) {
      notifyError(messageApi, err, 'SSH 连通性测试失败')
    } finally {
      setTestingNodeId(null)
    }
  }

  const handleClickTestSSH = (node: NodeView) => {
    if (node.ssh?.credential_mode === 'stored' && node.ssh?.has_credential) {
      void runTestSSH(node)
      return
    }
    setTestCredNode(node)
    testCredForm.resetFields()
    testCredForm.setFieldsValue({
      auth_type: node.ssh?.auth_type || 'key',
      password: '',
      private_key_pem: '',
      passphrase: '',
    })
  }

  const handleSubmitTestCred = async () => {
    if (!testCredNode) return
    let values: OneShotTestFormValues
    try {
      values = await testCredForm.validateFields()
    } catch {
      return
    }
    const creds: SSHOneShotCredentials = { auth_type: values.auth_type }
    if (values.auth_type === 'password') {
      creds.password = values.password
    } else {
      creds.private_key_pem = values.private_key_pem?.trim()
      if (values.passphrase) creds.passphrase = values.passphrase
    }
    const target = testCredNode
    setTestCredNode(null)
    await runTestSSH(target, creds)
  }

  const openInstallAgent = (node: NodeView) => {
    setInstallNode(node)
    installForm.resetFields()
    installForm.setFieldsValue({
      use_reverse_tunnel: false,
      server_url: defaultServerURL(),
      remote_bind_port: undefined,
      enable_port_forward: false,
      enable_manage: true,
      auth_type: node.ssh?.auth_type || 'key',
      password: '',
      private_key_pem: '',
      passphrase: '',
    })
  }

  const handleInstallAgent = async () => {
    if (!installNode) return
    let values: InstallAgentFormValues
    try {
      values = await installForm.validateFields()
    } catch {
      return
    }
    const needsOneShot =
      installNode.ssh?.credential_mode === 'ephemeral' || !installNode.ssh?.has_credential
    const req: InstallNodeAgentRequest = {
      use_reverse_tunnel: values.use_reverse_tunnel,
      server_url: values.use_reverse_tunnel ? undefined : values.server_url?.trim(),
      remote_bind_port:
        values.use_reverse_tunnel && values.remote_bind_port ? values.remote_bind_port : undefined,
      enable_port_forward: values.enable_port_forward,
      enable_manage: values.enable_manage,
    }
    if (needsOneShot) {
      req.auth_type = values.auth_type
      if (values.auth_type === 'password') {
        req.password = values.password
      } else {
        req.private_key_pem = values.private_key_pem?.trim()
        if (values.passphrase) req.passphrase = values.passphrase
      }
    }
    setInstallingAgent(true)
    try {
      const res = await installNodeAgent(installNode.id, req)
      const archInfo = res.data.result?.arch ? `（${res.data.result.arch}）` : ''
      messageApi.success(`监控 Agent 安装完成${archInfo}，已切换为常驻 Agent 模式`)
      setInstallNode(null)
      void load()
    } catch (err) {
      notifyError(messageApi, err, '安装监控 Agent 失败')
    } finally {
      setInstallingAgent(false)
    }
  }

  const openUninstallAgent = (node: NodeView) => {
    setUninstallNode(node)
    setUninstallPurge(false)
    setUninstallDeleteNode(false)
  }

  const handleUninstallAgent = async () => {
    if (!uninstallNode) return
    const hasSSH = Boolean(uninstallNode.ssh?.host)
    setUninstallingAgent(true)
    try {
      const res = await uninstallNodeAgent(uninstallNode.id, {
        purge: uninstallPurge,
        delete_node: !hasSSH && uninstallDeleteNode,
      })
      if (res.data.deleted) {
        messageApi.success('已下发卸载任务并删除节点记录')
      } else if (hasSSH) {
        messageApi.success('已下发卸载任务，节点已切回 SSH 无 Agent 模式')
      } else {
        messageApi.success('已下发远程卸载任务，节点状态已更新为已停止')
      }
      setUninstallNode(null)
      void load()
    } catch (err) {
      notifyError(messageApi, err, '远程卸载 Agent 失败')
    } finally {
      setUninstallingAgent(false)
    }
  }

  const toggleMaintenance = async (id: string, on: boolean) => {
    try {
      if (on) {
        const until = new Date(Date.now() + 60 * 60 * 1000).toISOString()
        await setNodeMaintenance(id, until, 'manual')
        messageApi.success('已开启 1 小时维护')
      } else {
        await clearNodeMaintenance(id)
        messageApi.success('已关闭维护')
      }
      void load()
    } catch (err) {
      notifyError(messageApi, err, '更新维护模式失败')
    }
  }

  const openCreateRelay = () => {
    setRelayEditing(false)
    relayForm.setFieldsValue({ name: '', addressesText: '' })
    setRelayModalOpen(true)
  }

  const openEditRelay = (g: RelayGroupView) => {
    setRelayEditing(true)
    relayForm.setFieldsValue({
      name: g.name,
      addressesText: (g.addresses ?? []).join('\n'),
    })
    setRelayModalOpen(true)
  }

  const handleSaveRelay = async () => {
    let values: RelayFormValues
    try {
      values = await relayForm.validateFields()
    } catch {
      return
    }
    const addresses = values.addressesText
      .split(/[\n,]/)
      .map((s) => s.trim())
      .filter(Boolean)
    if (addresses.length === 0) {
      messageApi.error('请至少填写一个中继地址')
      return
    }
    setRelaySaving(true)
    try {
      await upsertRelayGroup(values.name.trim(), addresses)
      messageApi.success('中继组已保存，正在下发到在线节点')
      setRelayModalOpen(false)
      void loadRelays()
    } catch (err) {
      notifyError(messageApi, err, '保存中继组失败')
    } finally {
      setRelaySaving(false)
    }
  }

  const handleDeleteRelay = async (name: string) => {
    try {
      await deleteRelayGroup(name)
      messageApi.success('中继组已删除')
      void loadRelays()
    } catch (err) {
      notifyError(messageApi, err, '删除中继组失败')
    }
  }

  const handleUpgradeAgents = async () => {
    let values: UpgradeFormValues
    try {
      values = await upgradeForm.validateFields()
    } catch {
      return
    }
    setUpgrading(true)
    setUpgradeResult(null)
    try {
      const res = await upgradeAgents({
        artifact_id: values.artifact_id.trim(),
        batch: values.batch,
        max_failures: values.max_failures,
      })
      setUpgradeResult(res.data)
      if (res.data.stopped) {
        messageApi.warning(`升级在达到最大失败数后中止（失败 ${res.data.failed} 台）`)
      } else {
        messageApi.success('Agent 分批升级已执行完成')
      }
      void load()
    } catch (err) {
      notifyError(messageApi, err, '发起 Agent 升级失败')
    } finally {
      setUpgrading(false)
    }
  }

  const columns: TableProps<NodeView>['columns'] = [
    {
      title: 'ID',
      dataIndex: 'id',
      width: 115,
      render: (id: string) => (
        <Tooltip title={id}>
          <Typography.Text
            code
            copyable={{ text: id }}
            style={{ fontSize: 12, whiteSpace: 'nowrap' }}
          >
            {id.slice(0, 8)}
          </Typography.Text>
        </Tooltip>
      ),
    },
    {
      title: '主机名',
      dataIndex: 'hostname',
      width: 175,
      ellipsis: true,
      render: (hostname: string, node) => (
        <Tooltip title={hostname}>
          <Button
            type="link"
            style={{ padding: 0, height: 'auto', maxWidth: '100%' }}
            onClick={() => navigate(`/nodes/${node.id}`)}
          >
            <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', display: 'inline-block', maxWidth: 155 }}>
              {hostname}
            </span>
          </Button>
        </Tooltip>
      ),
    },
    { title: '分组', dataIndex: 'group', width: 95, ellipsis: true },
    {
      title: '接入方式',
      dataIndex: 'access_mode',
      width: 120,
      render: (mode: string, node) =>
        mode === 'ssh' ? (
          <Tooltip
            title={
              node.ssh
                ? `${node.ssh.user}@${node.ssh.host}:${node.ssh.port} · ${
                    node.ssh.credential_mode === 'stored' ? '加密托管' : '临时输入'
                  }`
                : undefined
            }
          >
            <Tag color="blue" style={{ margin: 0 }}>SSH 无 Agent</Tag>
          </Tooltip>
        ) : (
          <Tag color="green" style={{ margin: 0 }}>常驻 Agent</Tag>
        ),
    },
    {
      title: '状态',
      dataIndex: 'status',
      width: 92,
      render: (status: string, node) => {
        const presence = nodePresence(status, node.access_mode)
        return <Badge status={presence.badge} text={presence.text} />
      },
    },
    {
      title: '最近在线',
      dataIndex: 'last_seen',
      width: 105,
      render: (lastSeen: string | null) => relativeTime(lastSeen),
    },
    {
      title: 'Agent 版本',
      dataIndex: 'agent_version',
      width: 105,
      render: (ver: string, node) => (node.access_mode === 'ssh' ? '-' : ver || '-'),
    },
    {
      title: '标记',
      key: 'flags',
      width: 110,
      render: (_, node) => {
        const flags = []
        if (node.outdated)
          flags.push(
            <Tag key="outdated" color="warning">
              版本过旧
            </Tag>,
          )
        if (node.suspected_copy)
          flags.push(
            <Tag key="copy" color="error">
              疑似克隆
            </Tag>,
          )
        return flags.length > 0 ? <Space size={4}>{flags}</Space> : '-'
      },
    },
    {
      title: '维护',
      key: 'maintenance',
      width: 120,
      render: (_, node) => (
        <Space size={6}>
          <Switch
            size="small"
            checked={Boolean(maintenance[node.id])}
            onChange={(on) => void toggleMaintenance(node.id, on)}
          />
          <span style={{ fontSize: 12, color: '#6b7280' }}>
            {maintenance[node.id]
              ? `至 ${new Date(maintenance[node.id]).toLocaleTimeString('zh-CN', { hour12: false })}`
              : '关闭'}
          </span>
        </Space>
      ),
    },
    {
      title: '操作',
      key: 'actions',
      width: 240,
      render: (_, node) => {
        const hasSSH = Boolean(node.ssh?.host)
        const isSSHMode = node.access_mode === 'ssh'
        return (
          <Space size={4} wrap>
            {hasSSH && (
              <Button
                type="link"
                size="small"
                style={{ paddingInline: 4 }}
                loading={testingNodeId === node.id}
                onClick={() => handleClickTestSSH(node)}
              >
                测试连通
              </Button>
            )}
            {hasSSH && (
              <Button
                type="link"
                size="small"
                style={{ paddingInline: 4 }}
                onClick={() => openEditSSH(node)}
              >
                编辑 SSH
              </Button>
            )}
            {isSSHMode && agentAllowed && hasSSH && (
              <Button
                type="link"
                size="small"
                style={{ paddingInline: 4 }}
                onClick={() => openInstallAgent(node)}
              >
                安装监控 Agent
              </Button>
            )}
            {!isSSHMode && (
              <Button
                type="link"
                size="small"
                style={{ paddingInline: 4 }}
                onClick={() => openUninstallAgent(node)}
              >
                远程卸载 Agent
              </Button>
            )}
            <Popconfirm
              title="删除服务器"
              description="删除后将立即吊销该节点 ID 的旧证书并断开连接；如需再次纳管该主机，使用新令牌或 SSH 重新加入即可。确定删除？"
              okText="删除"
              okButtonProps={{ danger: true }}
              cancelText="取消"
              onConfirm={() => handleDelete(node.id)}
            >
              <Button type="link" size="small" style={{ paddingInline: 4 }} danger>
                删除
              </Button>
            </Popconfirm>
          </Space>
        )
      },
    },
  ]

  const relayColumns: TableProps<RelayGroupView>['columns'] = [
    { title: '中继组名称', dataIndex: 'name', width: 180 },
    {
      title: '中继地址列表',
      dataIndex: 'addresses',
      render: (addrs: string[]) => (
        <Space size={6} wrap>
          {(addrs ?? []).map((a) => (
            <Typography.Text key={a} code style={{ fontSize: 12 }}>
              {a}
            </Typography.Text>
          ))}
        </Space>
      ),
    },
    {
      title: '操作',
      key: 'actions',
      width: 150,
      render: (_, g) => (
        <Space size={4}>
          <Button type="link" size="small" onClick={() => openEditRelay(g)}>
            编辑
          </Button>
          <Popconfirm
            title="删除中继组？"
            okText="删除"
            okButtonProps={{ danger: true }}
            cancelText="取消"
            onConfirm={() => void handleDeleteRelay(g.name)}
          >
            <Button type="link" size="small" danger>
              删除
            </Button>
          </Popconfirm>
        </Space>
      ),
    },
  ]

  return (
    <div>
      {contextHolder}
      <div
        style={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          marginBottom: 16,
          gap: 12,
          flexWrap: 'wrap',
        }}
      >
        {agentAllowed ? (
          <Segmented
            value={activeTab}
            onChange={(v) => setActiveTab(String(v))}
            options={[
              { value: 'nodes', label: `服务器列表（${nodes.length}）` },
              { value: 'relays', label: `中继组（${relayGroups.length}）` },
              { value: 'upgrade', label: 'Agent 升级' },
            ]}
          />
        ) : (
          <Typography.Text strong style={{ fontSize: 15 }}>
            服务器列表（{nodes.length}）
          </Typography.Text>
        )}
        <Space wrap>
          {activeTab === 'nodes' && (
            <>
              <Input.Search
                allowClear
                placeholder="搜索主机名 / IP / ID"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                style={{ width: 200 }}
              />
              {(agentAllowed || nodes.some((n) => n.access_mode !== 'ssh')) && (
                <Select
                  value={accessModeFilter}
                  onChange={setAccessModeFilter}
                  style={{ width: 132 }}
                  options={[
                    { value: 'all', label: '全部接入' },
                    { value: 'ssh', label: 'SSH 无 Agent' },
                    { value: 'agent', label: '常驻 Agent' },
                  ]}
                />
              )}
              <Select
                value={statusFilter}
                onChange={setStatusFilter}
                style={{ width: 116 }}
                options={[
                  { value: 'all', label: '全部状态' },
                  { value: 'online', label: '在线' },
                  { value: 'pending', label: '待测连通' },
                  { value: 'offline', label: '离线' },
                  { value: 'stopped', label: '已停止' },
                ]}
              />
              <Select
                value={groupFilter}
                onChange={setGroupFilter}
                style={{ width: 128 }}
                options={[
                  { value: 'all', label: '全部分组' },
                  ...groups.map((g) => ({ value: g, label: g })),
                ]}
              />
              <AutoRefreshControl
                onRefresh={load}
                loading={loading}
                updatedAt={updatedAt}
                storageKey="opsx.refresh.nodes"
                defaultIntervalMs={10_000}
              />
              {sshAllowed && (
                <Button type="primary" onClick={openCreateSSH}>
                  添加 SSH 主机
                </Button>
              )}
              {agentAllowed && (
                <Button onClick={() => navigate('/port-forwards?tab=ssh&bootstrap=1')}>
                  SSH 纳管
                </Button>
              )}
              {agentAllowed && (
                <Button type={sshAllowed ? 'default' : 'primary'} onClick={() => navigate('/tokens')}>
                  创建令牌
                </Button>
              )}
            </>
          )}
          {activeTab === 'relays' && (
            <>
              <Button onClick={() => void loadRelays()} loading={relayLoading}>
                刷新
              </Button>
              <Button type="primary" onClick={openCreateRelay}>
                新建中继组
              </Button>
            </>
          )}
        </Space>
      </div>

      {activeTab === 'nodes' &&
        (!loading && nodes.length === 0 ? (
          <Empty description="暂无服务器，请添加 SSH 主机或通过加入令牌接入">
            <Space>
              {sshAllowed && (
                <Button type="primary" onClick={openCreateSSH}>
                  添加 SSH 主机
                </Button>
              )}
              {agentAllowed && (
                <Button onClick={() => navigate('/port-forwards?tab=ssh&bootstrap=1')}>
                  SSH 纳管
                </Button>
              )}
              {agentAllowed && (
                <Button type={sshAllowed ? 'default' : 'primary'} onClick={() => navigate('/tokens')}>
                  创建加入令牌
                </Button>
              )}
            </Space>
          </Empty>
        ) : (
          <Table<NodeView>
            rowKey="id"
            columns={columns}
            dataSource={filtered}
            loading={loading}
            pagination={{ pageSize: 10, showSizeChanger: false, showTotal: (t) => `共 ${t} 台` }}
            scroll={{ x: 1280, y: TABLE_SCROLL_Y }}
          />
        ))}

      {activeTab === 'relays' && (
        <div>
          <Alert
            type="info"
            showIcon
            style={{ marginBottom: 12 }}
            message="为隔离网段配置一级中继地址列表（多地址支持自动故障切换），保存后会主动推送给对应分组的在线 Agent。"
          />
          <Table<RelayGroupView>
            rowKey="name"
            size="small"
            columns={relayColumns}
            dataSource={relayGroups}
            loading={relayLoading}
            pagination={false}
            scroll={{ y: TABLE_SCROLL_Y }}
          />
        </div>
      )}

      {activeTab === 'upgrade' && (
        <div style={{ display: 'grid', gap: 16 }}>
          <Alert
            type="info"
            showIcon
            message="分批推送 Agent 新版本；单批失败超过最大容忍数时自动中止，升级后 5 分钟内失联将自动回退旧版本。"
          />
          <Card title="发起分批升级">
            <Form<UpgradeFormValues>
              form={upgradeForm}
              layout="inline"
              initialValues={{ batch: 2, max_failures: 0 }}
              onFinish={() => void handleUpgradeAgents()}
              style={{ rowGap: 12 }}
            >
              <Form.Item
                name="artifact_id"
                label="目标制品"
                rules={[{ required: true, whitespace: true, message: '请选择或输入 Agent 制品 SHA-256' }]}
              >
                <Select
                  showSearch
                  style={{ width: 320 }}
                  placeholder="选择已上传的 opsx-agent 制品"
                  options={artifacts.map((a) => ({
                    value: a.sha256,
                    label: `${a.name || a.sha256.slice(0, 12)} (${a.sha256.slice(0, 10)}…)`,
                  }))}
                />
              </Form.Item>
              <Form.Item name="batch" label="每批台数" rules={[{ required: true }]}>
                <InputNumber min={1} max={100} style={{ width: 90 }} />
              </Form.Item>
              <Form.Item name="max_failures" label="最大允许失败数" rules={[{ required: true }]}>
                <InputNumber min={0} max={100} style={{ width: 90 }} />
              </Form.Item>
              <Form.Item>
                <Button type="primary" htmlType="submit" loading={upgrading}>
                  开始分批升级
                </Button>
              </Form.Item>
            </Form>
            {upgradeResult && (
              <Alert
                style={{ marginTop: 16 }}
                type={upgradeResult.stopped ? 'warning' : 'success'}
                showIcon
                message={`升级状态：${upgradeResult.status}（失败数：${upgradeResult.failed}，是否中止后续批次：${upgradeResult.stopped ? '是' : '否'}）`}
              />
            )}
          </Card>
          <Card title="当前节点 Agent 版本概览">
            <Table<NodeView>
              rowKey="id"
              size="small"
              dataSource={nodes.filter((n) => n.access_mode !== 'ssh')}
              pagination={false}
              columns={[
                { title: '主机名', dataIndex: 'hostname' },
                { title: '分组', dataIndex: 'group', width: 120 },
                { title: 'Agent 版本', dataIndex: 'agent_version', width: 140 },
                {
                  title: '状态',
                  dataIndex: 'status',
                  width: 110,
                  render: (status: string) => {
                    const presence = nodePresence(status)
                    return <Badge status={presence.badge} text={presence.text} />
                  },
                },
                {
                  title: '版本提示',
                  dataIndex: 'outdated',
                  width: 120,
                  render: (outdated: boolean) =>
                    outdated ? <Tag color="warning">建议升级</Tag> : <Tag color="success">最新</Tag>,
                },
              ]}
            />
          </Card>
        </div>
      )}

      <Modal
        title={relayEditing ? '编辑中继组' : '新建中继组'}
        open={relayModalOpen}
        onCancel={() => setRelayModalOpen(false)}
        onOk={() => void handleSaveRelay()}
        confirmLoading={relaySaving}
        okText="保存并下发"
        cancelText="取消"
      >
        <Form<RelayFormValues> form={relayForm} layout="vertical">
          <Form.Item
            name="name"
            label="中继组名称（对应服务器分组名）"
            rules={[{ required: true, whitespace: true, message: '请输入中继组名称' }]}
          >
            <Input placeholder="例如 dmz-zone" disabled={relayEditing} />
          </Form.Item>
          <Form.Item
            name="addressesText"
            label="中继地址（每行或逗号分隔）"
            rules={[{ required: true, whitespace: true, message: '请填写至少一个中继地址' }]}
          >
            <Input.TextArea
              rows={4}
              placeholder={'https://relay-1.internal:8443\nhttps://relay-2.internal:8443'}
              style={{ fontFamily: "'JetBrains Mono', monospace", fontSize: 12 }}
            />
          </Form.Item>
        </Form>
      </Modal>

      <Modal
        title={sshEditingNode ? `编辑 SSH 配置 · ${sshEditingNode.hostname}` : '添加 SSH 无 Agent 主机'}
        open={sshModalOpen}
        width={600}
        onCancel={() => setSshModalOpen(false)}
        onOk={() => void handleSaveSSH()}
        confirmLoading={sshSaving}
        okText={sshEditingNode ? '保存配置' : '添加主机'}
        cancelText="取消"
      >
        <Form<SSHNodeFormValues> form={sshForm} layout="vertical">
          {!sshEditingNode && (
            <Row gutter={12}>
              <Col span={12}>
                <Form.Item name="hostname" label="主机名 / 显示名">
                  <Input placeholder="留空则默认使用 SSH 地址" />
                </Form.Item>
              </Col>
              <Col span={12}>
                <Form.Item name="group" label="分组">
                  <Input placeholder="default" />
                </Form.Item>
              </Col>
            </Row>
          )}
          <Row gutter={12}>
            <Col span={14}>
              <Form.Item
                name="host"
                label="SSH 地址"
                rules={[{ required: true, whitespace: true, message: '请输入主机 IP 或域名' }]}
              >
                <Input placeholder="例如 192.168.10.20 或 app-01.internal" />
              </Form.Item>
            </Col>
            <Col span={4}>
              <Form.Item
                name="port"
                label="端口"
                rules={[{ required: true, type: 'number', min: 1, max: 65535, message: '1-65535' }]}
              >
                <InputNumber min={1} max={65535} precision={0} style={{ width: '100%' }} />
              </Form.Item>
            </Col>
            <Col span={6}>
              <Form.Item
                name="user"
                label="用户名"
                rules={[{ required: true, whitespace: true, message: '请输入 SSH 用户名' }]}
              >
                <Input placeholder="root" />
              </Form.Item>
            </Col>
          </Row>
          <Row gutter={12}>
            <Col span={10}>
              <Form.Item name="auth_type" label="认证方式" rules={[{ required: true }]}>
                <Radio.Group
                  options={[
                    { label: 'SSH 私钥', value: 'key' },
                    { label: '密码', value: 'password' },
                  ]}
                />
              </Form.Item>
            </Col>
            <Col span={14}>
              <Form.Item name="credential_mode" label="凭据模式" rules={[{ required: true }]}>
                <Radio.Group
                  options={[
                    { label: '加密托管', value: 'stored' },
                    { label: '不保存，每次临时输入', value: 'ephemeral' },
                  ]}
                />
              </Form.Item>
            </Col>
          </Row>
          {sshCredMode === 'stored' ? (
            sshAuthType === 'key' ? (
              <>
                <Form.Item
                  name="private_key_pem"
                  label="SSH 私钥 (PEM)"
                  rules={
                    !sshEditingNode ||
                    !sshEditingNode.ssh?.has_credential ||
                    sshEditingNode.ssh?.auth_type !== 'key'
                      ? [{ required: true, whitespace: true, message: '请输入 SSH 私钥内容' }]
                      : undefined
                  }
                  extra={
                    sshEditingNode?.ssh?.has_credential && sshEditingNode.ssh.auth_type === 'key'
                      ? '已加密保存，留空表示沿用现有私钥。'
                      : '使用控制面主密钥 AES-GCM 加密落盘，接口与审计日志永不回显明文。'
                  }
                >
                  <Input.TextArea
                    rows={4}
                    placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
                    style={{ fontFamily: "'JetBrains Mono', monospace", fontSize: 12 }}
                  />
                </Form.Item>
                <Form.Item name="passphrase" label="私钥口令（可选）">
                  <Input.Password autoComplete="new-password" placeholder="无口令请留空" />
                </Form.Item>
              </>
            ) : (
              <Form.Item
                name="password"
                label="SSH 密码"
                rules={
                  !sshEditingNode ||
                  !sshEditingNode.ssh?.has_credential ||
                  sshEditingNode.ssh?.auth_type !== 'password'
                    ? [{ required: true, message: '请输入 SSH 密码' }]
                    : undefined
                }
                extra={
                  sshEditingNode?.ssh?.has_credential && sshEditingNode.ssh.auth_type === 'password'
                    ? '已加密保存，留空表示沿用现有密码。'
                    : '使用控制面主密钥 AES-GCM 加密落盘，接口与审计日志永不回显明文。'
                }
              >
                <Input.Password autoComplete="new-password" placeholder="输入 SSH 登录密码" />
              </Form.Item>
            )
          ) : (
            <Alert
              type="info"
              showIcon
              style={{ marginBottom: 16 }}
              message="临时输入模式下不保存任何私钥或密码，执行连通测试、部署或安装 Agent 时再临时输入。"
            />
          )}
          <Row gutter={12}>
            <Col span={12}>
              <Form.Item
                name="deploy_root"
                label="部署根目录"
                rules={[
                  { required: true, whitespace: true, message: '请输入部署根目录' },
                  { pattern: /^\/.+/, message: '必须为绝对路径，例如 /opt/apps' },
                ]}
              >
                <Input placeholder="/opt/apps" />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item
                name="host_key_fp"
                label="主机指纹（可选）"
                extra="留空则在首次 SSH 连通时自动记录并锁定"
              >
                <Input placeholder="SHA256:..." />
              </Form.Item>
            </Col>
          </Row>
          <Collapse
            size="small"
            ghost
            style={{ background: '#f8fafc', border: '1px solid #e4e4e7', borderRadius: 6 }}
            items={[
              {
                key: 'bastion',
                forceRender: true,
                label: '跳板机 / Bastion（ProxyJump，可选，用于穿透隔离内网）',
                children: (
                  <div>
                    <Row gutter={12}>
                      <Col span={12}>
                        <Form.Item name="jump_host" label="跳板机地址">
                          <Input placeholder="留空表示直连，如 bastion.corp.internal" />
                        </Form.Item>
                      </Col>
                      <Col span={4}>
                        <Form.Item name="jump_port" label="端口">
                          <InputNumber min={1} max={65535} precision={0} style={{ width: '100%' }} placeholder="22" />
                        </Form.Item>
                      </Col>
                      <Col span={8}>
                        <Form.Item name="jump_user" label="跳板机用户">
                          <Input placeholder="留空同目标用户" />
                        </Form.Item>
                      </Col>
                    </Row>
                    <Row gutter={12}>
                      <Col span={10}>
                        <Form.Item name="jump_auth_type" label="跳板机认证方式">
                          <Radio.Group
                            options={[
                              { label: '私钥', value: 'key' },
                              { label: '密码', value: 'password' },
                            ]}
                          />
                        </Form.Item>
                      </Col>
                      <Col span={14}>
                        <Form.Item name="jump_host_key_fp" label="跳板机指纹（可选）">
                          <Input placeholder="SHA256:..." />
                        </Form.Item>
                      </Col>
                    </Row>
                    {sshCredMode === 'stored' && (
                      <>
                        <Form.Item
                          name="jump_password"
                          label="跳板机密码（留空则复用目标主机凭据）"
                        >
                          <Input.Password autoComplete="new-password" placeholder="仅跳板机使用独立密码时填写" />
                        </Form.Item>
                        <Form.Item
                          name="jump_private_key_pem"
                          label="跳板机私钥 PEM（留空则复用目标主机私钥）"
                          style={{ marginBottom: 8 }}
                        >
                          <Input.TextArea
                            rows={3}
                            placeholder="仅跳板机使用独立私钥时粘贴"
                            style={{ fontFamily: "'JetBrains Mono', monospace", fontSize: 12 }}
                          />
                        </Form.Item>
                        <Form.Item name="jump_passphrase" label="跳板机私钥口令（可选）" style={{ marginBottom: 0 }}>
                          <Input.Password autoComplete="new-password" placeholder="无口令请留空" />
                        </Form.Item>
                      </>
                    )}
                  </div>
                ),
              },
            ]}
          />
        </Form>
      </Modal>

      <Modal
        title={`测试 SSH 连通性 · ${testCredNode?.hostname ?? ''}`}
        open={Boolean(testCredNode)}
        onCancel={() => setTestCredNode(null)}
        onOk={() => void handleSubmitTestCred()}
        okText="开始测试"
        cancelText="取消"
      >
        <Alert
          type="info"
          showIcon
          style={{ marginBottom: 16 }}
          message="当前主机未托管凭据，请输入本次测试所需的临时 SSH 凭据（不会被保存）。"
        />
        <Form<OneShotTestFormValues> form={testCredForm} layout="vertical">
          <Form.Item name="auth_type" label="认证方式" rules={[{ required: true }]}>
            <Radio.Group
              options={[
                { label: 'SSH 私钥', value: 'key' },
                { label: '密码', value: 'password' },
              ]}
            />
          </Form.Item>
          {testCredAuthType === 'key' ? (
            <>
              <Form.Item
                name="private_key_pem"
                label="SSH 私钥 (PEM)"
                rules={[{ required: true, whitespace: true, message: '请输入 SSH 私钥' }]}
              >
                <Input.TextArea
                  rows={4}
                  placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
                  style={{ fontFamily: "'JetBrains Mono', monospace", fontSize: 12 }}
                />
              </Form.Item>
              <Form.Item name="passphrase" label="私钥口令（可选）">
                <Input.Password autoComplete="new-password" placeholder="无口令请留空" />
              </Form.Item>
            </>
          ) : (
            <Form.Item
              name="password"
              label="SSH 密码"
              rules={[{ required: true, message: '请输入 SSH 密码' }]}
            >
              <Input.Password autoComplete="new-password" placeholder="输入 SSH 登录密码" />
            </Form.Item>
          )}
        </Form>
      </Modal>

      <Modal
        title={`安装监控 Agent · ${installNode?.hostname ?? ''}`}
        open={Boolean(installNode)}
        width={560}
        onCancel={() => !installingAgent && setInstallNode(null)}
        onOk={() => void handleInstallAgent()}
        confirmLoading={installingAgent}
        okText="开始安装"
        cancelText="取消"
      >
        <Alert
          type="info"
          showIcon
          style={{ marginBottom: 16 }}
          message="保留原有节点 ID 与 SSH 配置，通过 SSH 安装常驻 opsx-agent 以启用实时监控、日志流与端口转发。"
        />
        <Form<InstallAgentFormValues> form={installForm} layout="vertical">
          <Form.Item
            name="use_reverse_tunnel"
            label="通过 SSH 反向隧道连接控制面"
            valuePropName="checked"
            extra="适用于目标主机无法直连控制面（内网/NAT 穿透）的场景。"
          >
            <Switch />
          </Form.Item>
          {!installUseTunnel ? (
            <Form.Item
              name="server_url"
              label="控制面接入地址 (server_url)"
              rules={[{ required: true, whitespace: true, message: '请输入控制面接入地址' }]}
            >
              <Input placeholder="https://opsx.example.com:8443" />
            </Form.Item>
          ) : (
            <Form.Item
              name="remote_bind_port"
              label="远端回环监听端口（可选）"
              extra="留空自动分配远端 127.0.0.1 端口"
            >
              <InputNumber min={1024} max={65535} precision={0} style={{ width: '100%' }} />
            </Form.Item>
          )}
          <Row gutter={12}>
            <Col span={12}>
              <Form.Item name="enable_port_forward" label="启用端口转发" valuePropName="checked">
                <Switch />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item name="enable_manage" label="启用运维管理权限" valuePropName="checked">
                <Switch />
              </Form.Item>
            </Col>
          </Row>
          {installNode &&
            (installNode.ssh?.credential_mode === 'ephemeral' || !installNode.ssh?.has_credential) && (
              <>
                <Alert
                  type="warning"
                  showIcon
                  style={{ marginBottom: 12 }}
                  message="该主机为临时凭据模式，请输入本次安装 Agent 所需的 SSH 凭据（不落盘）。"
                />
                <Form.Item name="auth_type" label="SSH 认证方式" rules={[{ required: true }]}>
                  <Radio.Group
                    options={[
                      { label: 'SSH 私钥', value: 'key' },
                      { label: '密码', value: 'password' },
                    ]}
                  />
                </Form.Item>
                {installAuthType === 'key' ? (
                  <>
                    <Form.Item
                      name="private_key_pem"
                      label="SSH 私钥 (PEM)"
                      rules={[{ required: true, whitespace: true, message: '请输入 SSH 私钥' }]}
                    >
                      <Input.TextArea
                        rows={4}
                        placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
                        style={{ fontFamily: "'JetBrains Mono', monospace", fontSize: 12 }}
                      />
                    </Form.Item>
                    <Form.Item name="passphrase" label="私钥口令（可选）">
                      <Input.Password autoComplete="new-password" placeholder="无口令请留空" />
                    </Form.Item>
                  </>
                ) : (
                  <Form.Item
                    name="password"
                    label="SSH 密码"
                    rules={[{ required: true, message: '请输入 SSH 密码' }]}
                  >
                    <Input.Password autoComplete="new-password" placeholder="输入 SSH 登录密码" />
                  </Form.Item>
                )}
              </>
            )}
        </Form>
      </Modal>

      <Modal
        title={`远程卸载 Agent · ${uninstallNode?.hostname ?? ''}`}
        open={Boolean(uninstallNode)}
        onCancel={() => !uninstallingAgent && setUninstallNode(null)}
        onOk={() => void handleUninstallAgent()}
        confirmLoading={uninstallingAgent}
        okText="确认卸载"
        okButtonProps={{ danger: true }}
        cancelText="取消"
      >
        <Alert
          type="warning"
          showIcon
          style={{ marginBottom: 16 }}
          message="仅卸载 opsx-agent 服务与证书，不会停止或删除节点上已部署的业务容器与业务数据。"
          description={
            uninstallNode?.ssh?.host
              ? '该节点保留有 SSH 配置，卸载完成后将自动降级回「SSH 无 Agent」模式并保留节点 ID。'
              : '该节点未配置 SSH 连接，卸载后将吊销证书并标记为已停止（也可勾选下方选项同时删除节点记录）。'
          }
        />
        <Space direction="vertical" size={12} style={{ width: '100%' }}>
          <Checkbox
            checked={uninstallPurge}
            onChange={(e) => setUninstallPurge(e.target.checked)}
          >
            清理 /etc/opsx 与数据目录 (purge)
          </Checkbox>
          {uninstallNode && !uninstallNode.ssh?.host && (
            <Checkbox
              checked={uninstallDeleteNode}
              onChange={(e) => setUninstallDeleteNode(e.target.checked)}
            >
              同时删除节点记录（仅无 SSH 配置时）
            </Checkbox>
          )}
        </Space>
      </Modal>
    </div>
  )
}
