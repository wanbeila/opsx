import { useCallback, useEffect, useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import {
  Alert,
  Badge,
  Button,
  Card,
  Empty,
  Form,
  Input,
  InputNumber,
  Modal,
  Popconfirm,
  Select,
  Space,
  Switch,
  Table,
  Tabs,
  Tag,
  Typography,
  message,
} from 'antd'
import type { TableProps } from 'antd'
import {
  clearNodeMaintenance,
  deleteNode,
  deleteRelayGroup,
  listArtifacts,
  listMaintenance,
  listNodes,
  listRelayGroups,
  notifyError,
  setNodeMaintenance,
  upgradeAgents,
  upsertRelayGroup,
  type AgentUpgradeResponse,
  type ArtifactView,
  type NodeView,
  type RelayGroupView,
} from '../api/client'
import AutoRefreshControl from '../components/AutoRefreshControl'
import { TABLE_SCROLL_Y } from '../layout'

function nodePresence(status: string): { badge: 'success' | 'warning' | 'error'; text: string } {
  switch (status) {
    case 'online':
      return { badge: 'success', text: '在线' }
    case 'stopped':
      return { badge: 'warning', text: '已停止' }
    case 'offline':
    case 'pending':
      return { badge: 'error', text: '离线' }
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

export default function Nodes() {
  const navigate = useNavigate()
  const [messageApi, contextHolder] = message.useMessage()
  const [relayForm] = Form.useForm<RelayFormValues>()
  const [upgradeForm] = Form.useForm<UpgradeFormValues>()
  const [activeTab, setActiveTab] = useState('nodes')

  const [nodes, setNodes] = useState<NodeView[]>([])
  const [loading, setLoading] = useState(false)
  const [updatedAt, setUpdatedAt] = useState<Date | null>(null)
  const [statusFilter, setStatusFilter] = useState('all')
  const [groupFilter, setGroupFilter] = useState('all')
  const [maintenance, setMaintenance] = useState<Record<string, string>>({})

  const [relayGroups, setRelayGroups] = useState<RelayGroupView[]>([])
  const [relayLoading, setRelayLoading] = useState(false)
  const [relayModalOpen, setRelayModalOpen] = useState(false)
  const [relayEditing, setRelayEditing] = useState(false)
  const [relaySaving, setRelaySaving] = useState(false)

  const [artifacts, setArtifacts] = useState<ArtifactView[]>([])
  const [upgrading, setUpgrading] = useState(false)
  const [upgradeResult, setUpgradeResult] = useState<AgentUpgradeResponse | null>(null)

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

  useEffect(() => {
    void load()
    void loadRelays()
    void loadArtifacts()
  }, [load, loadRelays, loadArtifacts])

  const groups = useMemo(
    () => Array.from(new Set(nodes.map((n) => n.group).filter(Boolean))).sort(),
    [nodes],
  )

  const filtered = useMemo(
    () =>
      nodes.filter(
        (n) =>
          (statusFilter === 'all' || n.status === statusFilter) &&
          (groupFilter === 'all' || n.group === groupFilter),
      ),
    [nodes, statusFilter, groupFilter],
  )

  const handleDelete = async (id: string) => {
    try {
      await deleteNode(id)
      messageApi.success('服务器已删除')
      void load()
    } catch (err) {
      notifyError(messageApi, err, '删除服务器失败')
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
    { title: 'ID', dataIndex: 'id', width: 100 },
    {
      title: '主机名',
      dataIndex: 'hostname',
      render: (hostname: string, node) => (
        <Button
          type="link"
          style={{ padding: 0, height: 'auto' }}
          onClick={() => navigate(`/nodes/${node.id}`)}
        >
          {hostname}
        </Button>
      ),
    },
    { title: '分组', dataIndex: 'group', width: 120 },
    {
      title: '状态',
      dataIndex: 'status',
      width: 100,
      render: (status: string) => {
        const presence = nodePresence(status)
        return <Badge status={presence.badge} text={presence.text} />
      },
    },
    {
      title: '最近在线',
      dataIndex: 'last_seen',
      width: 130,
      render: (lastSeen: string | null) => relativeTime(lastSeen),
    },
    { title: 'Agent 版本', dataIndex: 'agent_version', width: 110 },
    {
      title: '标记',
      key: 'flags',
      width: 180,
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
      width: 150,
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
      width: 90,
      render: (_, node) => (
        <Popconfirm
          title="删除服务器"
          description="删除后该节点将被加入黑名单，无法重新加入。确定删除？"
          okText="删除"
          okButtonProps={{ danger: true }}
          cancelText="取消"
          onConfirm={() => handleDelete(node.id)}
        >
          <Button type="link" size="small" danger>
            删除
          </Button>
        </Popconfirm>
      ),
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
          gap: 16,
          flexWrap: 'wrap',
        }}
      >
        <h1 style={{ margin: 0, fontSize: 20, fontWeight: 600 }}>服务器管理</h1>
        <Space wrap>
          {activeTab === 'nodes' && (
            <>
              <Select
                value={statusFilter}
                onChange={setStatusFilter}
                style={{ width: 120 }}
                options={[
                  { value: 'all', label: '全部状态' },
                  { value: 'online', label: '在线' },
                  { value: 'offline', label: '离线' },
                  { value: 'stopped', label: '已停止' },
                ]}
              />
              <Select
                value={groupFilter}
                onChange={setGroupFilter}
                style={{ width: 140 }}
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
              <Button onClick={() => navigate('/port-forwards?tab=ssh&bootstrap=1')}>
                SSH 一键纳管
              </Button>
              <Button type="primary" onClick={() => navigate('/tokens')}>
                + 创建令牌
              </Button>
            </>
          )}
          {activeTab === 'relays' && (
            <>
              <Button onClick={() => void loadRelays()} loading={relayLoading}>
                刷新
              </Button>
              <Button type="primary" onClick={openCreateRelay}>
                + 新建中继组
              </Button>
            </>
          )}
        </Space>
      </div>

      <Tabs
        activeKey={activeTab}
        onChange={setActiveTab}
        items={[
          {
            key: 'nodes',
            label: `服务器列表（${nodes.length}）`,
            children:
              !loading && nodes.length === 0 ? (
                <Empty description="还没有服务器。先创建一个加入令牌，再到主机上安装 opsx-agent。">
                  <Button type="primary" onClick={() => navigate('/tokens')}>
                    创建加入令牌
                  </Button>
                </Empty>
              ) : (
                <Table<NodeView>
                  rowKey="id"
                  columns={columns}
                  dataSource={filtered}
                  loading={loading}
                  pagination={{ pageSize: 10, showSizeChanger: false, showTotal: (t) => `共 ${t} 台` }}
                  scroll={{ x: 900, y: TABLE_SCROLL_Y }}
                />
              ),
          },
          {
            key: 'relays',
            label: `中继组（${relayGroups.length}）`,
            children: (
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
            ),
          },
          {
            key: 'upgrade',
            label: 'Agent 升级',
            children: (
              <div style={{ display: 'grid', gap: 16 }}>
                <Alert
                  type="info"
                  showIcon
                  message="人工发起、分批推送 Agent 新版本（D-55）。单批失败超过最大容忍数时自动中止后续批次；节点升级后 5 分钟内连不上将自动回退旧版本。"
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
                    dataSource={nodes}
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
            ),
          },
        ]}
      />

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
    </div>
  )
}
