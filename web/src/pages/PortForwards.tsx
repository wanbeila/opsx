import { useCallback, useEffect, useMemo, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import {
  Alert,
  Badge,
  Button,
  Card,
  Checkbox,
  Col,
  Form,
  Input,
  InputNumber,
  Modal,
  Popconfirm,
  Radio,
  Row,
  Select,
  Space,
  Table,
  Tabs,
  Tag,
  Typography,
  message,
} from 'antd'
import type { TableProps } from 'antd'
import {
  createPortForward,
  createSSHTunnel,
  createToken,
  deletePortForward,
  deleteSSHTunnel,
  listNodes,
  listPortForwards,
  listSSHTunnels,
  notifyError,
  type CreateTokenResponse,
  type NodeView,
  type PortForwardView,
  type SSHTunnelView,
} from '../api/client'
import { TABLE_SCROLL_Y } from '../layout'
import SSHBootstrapModal from '../components/SSHBootstrapModal'

const PORT_PRESETS = [
  { label: 'PostgreSQL (5432)', port: 5432, local: 15432 },
  { label: 'MySQL (3306)', port: 3306, local: 13306 },
  { label: 'Redis (6379)', port: 6379, local: 16379 },
  { label: 'HTTP (8080)', port: 8080, local: 18080 },
  { label: 'Nginx (80)', port: 80, local: 18080 },
  { label: 'SSH (22)', port: 22, local: 12222 },
]

function formatBytes(n: number): string {
  if (!n) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB']
  let v = n
  let i = 0
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024
    i++
  }
  return `${v >= 10 || i === 0 ? v.toFixed(0) : v.toFixed(1)} ${units[i]}`
}

function formatTime(iso: string): string {
  if (!iso) return '-'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toLocaleString('zh-CN', { hour12: false })
}

function cliCommandFor(nodeID: string, localPort: number, targetHost: string, targetPort: number): string {
  const lp = localPort > 0 ? localPort : targetPort
  const th = (targetHost || '127.0.0.1').trim()
  const spec = th === '127.0.0.1' ? `${lp}:${targetPort}` : `${lp}:${th}:${targetPort}`
  return `opsx port-forward ${nodeID || '<node-id>'} ${spec}`
}

function previewHref(listenAddr: string, targetPort: number): string | null {
  if (![80, 8000, 8080, 8081, 3000, 5173, 9000, 9090].includes(targetPort)) return null
  const idx = listenAddr.lastIndexOf(':')
  if (idx < 0) return null
  const host = listenAddr.slice(0, idx)
  const port = listenAddr.slice(idx + 1)
  if (!port) return null
  const browserHost =
    host === '0.0.0.0' || host === '[::]' || host === '::'
      ? window.location.hostname
      : host
  return `http://${browserHost}:${port}`
}

function sshStatusBadge(status: SSHTunnelView['status']): { badge: 'success' | 'warning' | 'default'; text: string } {
  switch (status) {
    case 'connected':
      return { badge: 'success', text: '已连接' }
    case 'reconnecting':
      return { badge: 'warning', text: '重连中' }
    default:
      return { badge: 'default', text: '已停止' }
  }
}

interface CreatePFValues {
  node_id: string
  target_host: string
  target_port: number
  listen_host: string
  listen_port: number
  note?: string
}

interface CreateSSHValues {
  name?: string
  ssh_host: string
  ssh_port: number
  ssh_user: string
  auth_type: 'password' | 'key'
  password?: string
  private_key_pem?: string
  passphrase?: string
  remote_bind_port: number
  host_key_fingerprint?: string
}

export default function PortForwards() {
  const [searchParams] = useSearchParams()
  const [messageApi, contextHolder] = message.useMessage()
  const [form] = Form.useForm<CreatePFValues>()
  const [sshForm] = Form.useForm<CreateSSHValues>()

  const [activeTab, setActiveTab] = useState(searchParams.get('tab') === 'ssh' ? 'ssh' : 'pf')

  const [nodes, setNodes] = useState<NodeView[]>([])
  const [tunnels, setTunnels] = useState<PortForwardView[]>([])
  const [nodePolicies, setNodePolicies] = useState<Record<string, boolean>>({})
  const [loading, setLoading] = useState(false)
  const [creating, setCreating] = useState(false)
  const [stoppingID, setStoppingID] = useState<string | null>(null)

  const [sshTunnels, setSSHTunnels] = useState<SSHTunnelView[]>([])
  const [sshCreating, setSSHCreating] = useState(false)
  const [sshStoppingID, setSSHStoppingID] = useState<string | null>(null)
  const [bootstrapOpen, setBootstrapOpen] = useState(searchParams.get('bootstrap') === '1')

  const [joinTunnel, setJoinTunnel] = useState<SSHTunnelView | null>(null)
  const [joinGroup, setJoinGroup] = useState('cloud')
  const [joinEnablePF, setJoinEnablePF] = useState(true)
  const [joinEnableTerm, setJoinEnableTerm] = useState(true)
  const [joinToken, setJoinToken] = useState<CreateTokenResponse | null>(null)
  const [joinGenerating, setJoinGenerating] = useState(false)

  const selectedNodeID = Form.useWatch('node_id', form)
  const watchTargetHost = Form.useWatch('target_host', form) ?? '127.0.0.1'
  const watchTargetPort = Form.useWatch('target_port', form) ?? 5432
  const watchListenPort = Form.useWatch('listen_port', form) ?? 0
  const sshAuthType = Form.useWatch('auth_type', sshForm) ?? 'key'

  const load = useCallback(
    async (quiet = false) => {
      if (!quiet) setLoading(true)
      try {
        const [nodesRes, pfRes, sshRes] = await Promise.allSettled([
          listNodes(),
          listPortForwards(),
          listSSHTunnels(),
        ])
        if (nodesRes.status === 'fulfilled') {
          setNodes(nodesRes.value.data.nodes ?? [])
        }
        if (pfRes.status === 'fulfilled') {
          setTunnels(pfRes.value.data.tunnels ?? [])
          setNodePolicies(pfRes.value.data.node_policies ?? {})
        } else if (!quiet) {
          notifyError(messageApi, pfRes.reason, '加载端口转发列表失败')
        }
        if (sshRes.status === 'fulfilled') {
          setSSHTunnels(sshRes.value.data.tunnels ?? [])
        }
      } finally {
        if (!quiet) setLoading(false)
      }
    },
    [messageApi],
  )

  useEffect(() => {
    const initialNode = searchParams.get('node_id') || ''
    form.setFieldsValue({
      node_id: initialNode || undefined,
      target_host: '127.0.0.1',
      target_port: 5432,
      listen_host: '127.0.0.1',
      listen_port: 0,
      note: '',
    })
    sshForm.setFieldsValue({
      name: '',
      ssh_host: '',
      ssh_port: 22,
      ssh_user: 'root',
      auth_type: 'key',
      remote_bind_port: 18443,
      host_key_fingerprint: '',
    })
    void load()
    const timer = window.setInterval(() => void load(true), 3000)
    return () => window.clearInterval(timer)
  }, [form, sshForm, load, searchParams])

  const selectedNode = useMemo(
    () => nodes.find((n) => n.id === selectedNodeID),
    [nodes, selectedNodeID],
  )
  const selectedPolicyOn = selectedNodeID ? nodePolicies[selectedNodeID] === true : true

  const copyText = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text)
      messageApi.success('已复制到剪贴板')
    } catch {
      messageApi.info(text)
    }
  }

  const handleCreate = async () => {
    let values: CreatePFValues
    try {
      values = await form.validateFields()
    } catch {
      return
    }
    setCreating(true)
    try {
      const res = await createPortForward({
        node_id: values.node_id,
        target_host: values.target_host.trim() || '127.0.0.1',
        target_port: values.target_port,
        listen_host: values.listen_host,
        listen_port: values.listen_port ?? 0,
        note: values.note?.trim() || '',
      })
      messageApi.success(`端口转发已开启：${res.data.tunnel.listen_addr}`)
      void load()
    } catch (err) {
      notifyError(messageApi, err, '开启端口转发失败')
    } finally {
      setCreating(false)
    }
  }

  const handleStop = async (id: string) => {
    setStoppingID(id)
    try {
      await deletePortForward(id)
      messageApi.success('已停止端口转发')
      void load()
    } catch (err) {
      notifyError(messageApi, err, '停止端口转发失败')
    } finally {
      setStoppingID(null)
    }
  }

  const handleCreateSSHTunnel = async () => {
    let values: CreateSSHValues
    try {
      values = await sshForm.validateFields()
    } catch {
      return
    }
    setSSHCreating(true)
    try {
      const res = await createSSHTunnel({
        name: values.name?.trim() || undefined,
        ssh_host: values.ssh_host.trim(),
        ssh_port: values.ssh_port || 22,
        ssh_user: values.ssh_user.trim(),
        auth_type: values.auth_type,
        password: values.auth_type === 'password' ? values.password : undefined,
        private_key_pem: values.auth_type === 'key' ? values.private_key_pem : undefined,
        passphrase: values.auth_type === 'key' ? values.passphrase : undefined,
        remote_bind_port: values.remote_bind_port || 18443,
        host_key_fingerprint: values.host_key_fingerprint?.trim() || undefined,
      })
      messageApi.success(`SSH 反向隧道已建立：远端可访问 ${res.data.tunnel.remote_server_url}`)
      sshForm.setFieldsValue({ password: '', private_key_pem: '', passphrase: '' })
      void load()
    } catch (err) {
      notifyError(messageApi, err, '建立 SSH 反向隧道失败')
    } finally {
      setSSHCreating(false)
    }
  }

  const handleStopSSHTunnel = async (id: string) => {
    setSSHStoppingID(id)
    try {
      await deleteSSHTunnel(id)
      messageApi.success('已关闭 SSH 反向隧道')
      void load()
    } catch (err) {
      notifyError(messageApi, err, '关闭 SSH 反向隧道失败')
    } finally {
      setSSHStoppingID(null)
    }
  }

  const openJoinModal = (t: SSHTunnelView) => {
    setJoinTunnel(t)
    setJoinToken(null)
    setJoinGroup('cloud')
    setJoinEnablePF(true)
    setJoinEnableTerm(true)
  }

  const handleGenerateJoinCommand = async () => {
    if (!joinGroup.trim()) {
      messageApi.error('请输入服务器分组')
      return
    }
    setJoinGenerating(true)
    try {
      const res = await createToken(joinGroup.trim(), '1h')
      setJoinToken(res.data)
    } catch (err) {
      notifyError(messageApi, err, '创建加入令牌失败')
    } finally {
      setJoinGenerating(false)
    }
  }

  const generatedJoinCmd = useMemo(() => {
    if (!joinTunnel || !joinToken) return ''
    const flags = [
      `--server ${joinTunnel.remote_server_url}`,
      `--token ${joinToken.token}`,
      `--ca-pin ${joinToken.ca_fingerprint}`,
    ]
    if (joinEnablePF) flags.push('--enable-port-forward')
    if (joinEnableTerm) flags.push('--enable-terminal')
    return `opsx-agent join ${flags.join(' ')}`
  }, [joinTunnel, joinToken, joinEnablePF, joinEnableTerm])

  const columns: TableProps<PortForwardView>['columns'] = [
    {
      title: '目标服务器',
      key: 'node',
      width: 170,
      render: (_, t) => (
        <div>
          <div style={{ fontWeight: 500 }}>{t.node_hostname || t.node_id}</div>
          <Typography.Text type="secondary" style={{ fontSize: 12 }}>
            {t.node_id.slice(0, 12)}
          </Typography.Text>
        </div>
      ),
    },
    {
      title: '控制面监听地址',
      dataIndex: 'listen_addr',
      width: 210,
      render: (addr: string, t) => {
        const href = previewHref(addr, t.target_port)
        return (
          <Space size={6} wrap>
            <Typography.Text copyable code style={{ fontSize: 12 }}>
              {addr}
            </Typography.Text>
            {href && (
              <a href={href} target="_blank" rel="noreferrer" style={{ fontSize: 12 }}>
                打开
              </a>
            )}
          </Space>
        )
      },
    },
    {
      title: '远端目标',
      key: 'target',
      width: 170,
      render: (_, t) => (
        <Typography.Text code style={{ fontSize: 12 }}>
          {t.target_host}:{t.target_port}
        </Typography.Text>
      ),
    },
    {
      title: '连接与流量',
      key: 'stats',
      width: 190,
      render: (_, t) => (
        <Space direction="vertical" size={2}>
          <Badge
            status={t.active_conns > 0 ? 'processing' : 'default'}
            text={`活跃 ${t.active_conns} / 累计 ${t.total_conns}`}
          />
          <Typography.Text type="secondary" style={{ fontSize: 12 }}>
            ↑ {formatBytes(t.bytes_out)} · ↓ {formatBytes(t.bytes_in)}
          </Typography.Text>
          {t.last_error && (
            <Tag
              color="error"
              style={{ maxWidth: 180, overflow: 'hidden', textOverflow: 'ellipsis' }}
              title={t.last_error}
            >
              {t.last_error}
            </Tag>
          )}
        </Space>
      ),
    },
    {
      title: '备注 / 创建人',
      key: 'meta',
      render: (_, t) => (
        <div>
          <div>{t.note || '-'}</div>
          <Typography.Text type="secondary" style={{ fontSize: 12 }}>
            {t.created_by || '-'} · {formatTime(t.created_at)}
          </Typography.Text>
        </div>
      ),
    },
    {
      title: '操作',
      key: 'actions',
      width: 170,
      render: (_, t) => {
        const localPort = Number(t.listen_addr.split(':').pop() || t.target_port)
        const cliCmd = cliCommandFor(t.node_id, localPort, t.target_host, t.target_port)
        return (
          <Space size={4}>
            <Button type="link" size="small" onClick={() => void copyText(cliCmd)}>
              复制 CLI
            </Button>
            <Popconfirm
              title="停止该端口转发？"
              description="当前通过该监听端口建立的连接将被断开。"
              okText="停止"
              okButtonProps={{ danger: true }}
              cancelText="取消"
              onConfirm={() => void handleStop(t.id)}
            >
              <Button type="link" size="small" danger loading={stoppingID === t.id}>
                停止
              </Button>
            </Popconfirm>
          </Space>
        )
      },
    },
  ]

  const sshColumns: TableProps<SSHTunnelView>['columns'] = [
    {
      title: '名称 / 云主机 SSH',
      key: 'ssh',
      width: 200,
      render: (_, t) => (
        <div>
          <div style={{ fontWeight: 500 }}>{t.name}</div>
          <Typography.Text type="secondary" style={{ fontSize: 12 }}>
            {t.ssh_user}@{t.ssh_host}:{t.ssh_port} ({t.auth_type === 'key' ? '私钥' : '密码'})
          </Typography.Text>
        </div>
      ),
    },
    {
      title: '隧道状态',
      key: 'status',
      width: 150,
      render: (_, t) => {
        const st = sshStatusBadge(t.status)
        return (
          <Space direction="vertical" size={2}>
            <Badge status={st.badge} text={st.text} />
            {t.reconnects > 0 && (
              <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                已自动重连 {t.reconnects} 次
              </Typography.Text>
            )}
            {t.last_error && (
              <Tag
                color="error"
                style={{ maxWidth: 160, overflow: 'hidden', textOverflow: 'ellipsis' }}
                title={t.last_error}
              >
                {t.last_error}
              </Tag>
            )}
          </Space>
        )
      },
    },
    {
      title: '远端 Agent 接入地址（--server）',
      dataIndex: 'remote_server_url',
      width: 230,
      render: (url: string, t) => (
        <Space direction="vertical" size={2}>
          <Typography.Text copyable code style={{ fontSize: 12 }}>
            {url}
          </Typography.Text>
          <Typography.Text type="secondary" style={{ fontSize: 11 }}>
            → 本机 {t.local_target_addr}
          </Typography.Text>
        </Space>
      ),
    },
    {
      title: '连接与流量',
      key: 'stats',
      width: 170,
      render: (_, t) => (
        <Space direction="vertical" size={2}>
          <Typography.Text style={{ fontSize: 12 }}>
            活跃 {t.active_conns} / 累计 {t.total_conns}
          </Typography.Text>
          <Typography.Text type="secondary" style={{ fontSize: 12 }}>
            ↑ {formatBytes(t.bytes_out)} · ↓ {formatBytes(t.bytes_in)}
          </Typography.Text>
        </Space>
      ),
    },
    {
      title: '主机密钥指纹',
      dataIndex: 'host_key_fingerprint',
      width: 170,
      render: (fp: string) =>
        fp ? (
          <Typography.Text copyable={{ text: fp }} code style={{ fontSize: 11 }}>
            {fp.slice(0, 18)}…
          </Typography.Text>
        ) : (
          '-'
        ),
    },
    {
      title: '操作',
      key: 'actions',
      width: 185,
      render: (_, t) => (
        <Space size={4}>
          <Button type="link" size="small" onClick={() => openJoinModal(t)}>
            生成加入命令
          </Button>
          <Popconfirm
            title="关闭该 SSH 反向隧道？"
            description="关闭后远端主机上的 opsx-agent 将暂时无法通过该隧道连回本机。"
            okText="关闭"
            okButtonProps={{ danger: true }}
            cancelText="取消"
            onConfirm={() => void handleStopSSHTunnel(t.id)}
          >
            <Button type="link" size="small" danger loading={sshStoppingID === t.id}>
              关闭
            </Button>
          </Popconfirm>
        </Space>
      ),
    },
  ]

  const liveCLICommand = cliCommandFor(
    selectedNodeID || '',
    watchListenPort > 0 ? watchListenPort : watchTargetPort,
    watchTargetHost,
    watchTargetPort,
  )

  return (
    <div style={{ display: 'grid', gap: 16 }}>
      {contextHolder}
      <div
        style={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          flexWrap: 'wrap',
          gap: 12,
        }}
      >
        <h1 style={{ margin: 0, fontSize: 20, fontWeight: 600 }}>端口转发与穿透隧道</h1>
        <Space>
          <Button type="primary" onClick={() => setBootstrapOpen(true)}>
            SSH 一键安装并纳管 Agent
          </Button>
          <Button onClick={() => void load()} loading={loading}>
            刷新
          </Button>
        </Space>
      </div>

      <Tabs
        activeKey={activeTab}
        onChange={setActiveTab}
        items={[
          {
            key: 'pf',
            label: `端口转发（${tunnels.length}）`,
            children: (
              <div style={{ display: 'grid', gap: 16 }}>
                <Alert
                  type="info"
                  showIcon
                  message="基于已有 mTLS 反连隧道穿透访问远端内网端口（无需目标主机开放任何入站安全组端口）"
                  description="默认仅允许转发目标主机本机回环地址（127.0.0.1），需在目标主机 /etc/opsx/policy.yaml 中开启 port_forward: true（或加入时加 --enable-port-forward）。"
                />

                <Row gutter={[16, 16]}>
                  <Col xs={24} lg={15}>
                    <Card title="在控制面开启托管端口转发">
                      <Form<CreatePFValues> form={form} layout="vertical" onFinish={() => void handleCreate()}>
                        <Row gutter={12}>
                          <Col xs={24} md={12}>
                            <Form.Item
                              name="node_id"
                              label="目标服务器"
                              rules={[{ required: true, message: '请选择目标服务器' }]}
                            >
                              <Select
                                showSearch
                                optionFilterProp="label"
                                placeholder="选择在线服务器"
                                options={nodes.map((n) => ({
                                  value: n.id,
                                  label: `${n.hostname} (${n.status === 'online' ? '在线' : '离线'}${nodePolicies[n.id] ? ' · 已开转发' : ''})`,
                                }))}
                              />
                            </Form.Item>
                          </Col>
                          <Col xs={24} md={12}>
                            <Form.Item label="常用端口快捷填充">
                              <Space size={6} wrap>
                                {PORT_PRESETS.map((p) => (
                                  <Tag
                                    key={p.label}
                                    style={{ cursor: 'pointer' }}
                                    onClick={() =>
                                      form.setFieldsValue({ target_port: p.port, listen_port: p.local })
                                    }
                                  >
                                    {p.label}
                                  </Tag>
                                ))}
                              </Space>
                            </Form.Item>
                          </Col>
                        </Row>

                        {selectedNode && !selectedPolicyOn && (
                          <Alert
                            type="warning"
                            showIcon
                            style={{ marginBottom: 12 }}
                            message={`节点 ${selectedNode.hostname} 尚未上报开启 port_forward 本地策略`}
                            description="请在目标主机 /etc/opsx/policy.yaml 中添加 port_forward: true 并重启 opsx-agent（或使用 opsx-agent join --enable-port-forward）。"
                          />
                        )}

                        <Row gutter={12}>
                          <Col xs={24} sm={12} md={6}>
                            <Form.Item
                              name="target_host"
                              label="远端目标主机"
                              rules={[{ required: true, whitespace: true, message: '必填' }]}
                            >
                              <Input placeholder="127.0.0.1" />
                            </Form.Item>
                          </Col>
                          <Col xs={24} sm={12} md={6}>
                            <Form.Item
                              name="target_port"
                              label="远端目标端口"
                              rules={[{ required: true, message: '必填' }]}
                            >
                              <InputNumber min={1} max={65535} style={{ width: '100%' }} />
                            </Form.Item>
                          </Col>
                          <Col xs={24} sm={12} md={6}>
                            <Form.Item name="listen_host" label="控制面监听网卡" rules={[{ required: true }]}>
                              <Select
                                options={[
                                  { value: '127.0.0.1', label: '127.0.0.1（仅控制面本机）' },
                                  { value: '0.0.0.0', label: '0.0.0.0（允许远程直连 VPS）' },
                                ]}
                              />
                            </Form.Item>
                          </Col>
                          <Col xs={24} sm={12} md={6}>
                            <Form.Item
                              name="listen_port"
                              label="控制面监听端口（0=自动）"
                              rules={[{ required: true }]}
                            >
                              <InputNumber min={0} max={65535} style={{ width: '100%' }} />
                            </Form.Item>
                          </Col>
                        </Row>

                        <Row gutter={12} align="bottom">
                          <Col xs={24} md={16}>
                            <Form.Item name="note" label="备注（可选）" style={{ marginBottom: 0 }}>
                              <Input placeholder="例如：临时联调腾讯云测试库" />
                            </Form.Item>
                          </Col>
                          <Col xs={24} md={8}>
                            <Button type="primary" htmlType="submit" loading={creating} block>
                              开启端口转发
                            </Button>
                          </Col>
                        </Row>
                      </Form>
                    </Card>
                  </Col>

                  <Col xs={24} lg={9}>
                    <Card title="本机 CLI 穿透（类似 kubectl port-forward）" style={{ height: '100%' }}>
                      <Typography.Paragraph type="secondary" style={{ fontSize: 13 }}>
                        当控制面部署在公网 VPS、且你只想把端口挂在自己笔记本电脑本地时，在本地终端执行以下命令（复用{' '}
                        <Typography.Text code>opsx login</Typography.Text> 会话）：
                      </Typography.Paragraph>
                      <div
                        style={{
                          background: '#f7f8fa',
                          border: '1px solid #e5e7eb',
                          borderRadius: 6,
                          padding: 12,
                          fontFamily: "'JetBrains Mono', monospace",
                          fontSize: 12,
                          wordBreak: 'break-all',
                          marginBottom: 12,
                        }}
                      >
                        {liveCLICommand}
                      </div>
                      <Button size="small" type="primary" ghost onClick={() => void copyText(liveCLICommand)}>
                        复制穿透命令
                      </Button>
                      <Typography.Paragraph
                        type="secondary"
                        style={{ fontSize: 12, marginTop: 12, marginBottom: 0 }}
                      >
                        支持同时映射多个端口，例如{' '}
                        <Typography.Text code>
                          opsx port-forward node-1 15432:5432 16379:6379
                        </Typography.Text>
                        。
                      </Typography.Paragraph>
                    </Card>
                  </Col>
                </Row>

                <Card title={`当前活跃转发（${tunnels.length}）`}>
                  <Table<PortForwardView>
                    rowKey="id"
                    size="small"
                    loading={loading}
                    columns={columns}
                    dataSource={tunnels}
                    pagination={false}
                    scroll={{ x: 960, y: TABLE_SCROLL_Y }}
                  />
                </Card>
              </div>
            ),
          },
          {
            key: 'ssh',
            label: `SSH 反向接入隧道（${sshTunnels.length}）`,
            children: (
              <div style={{ display: 'grid', gap: 16 }}>
                <Alert
                  type="info"
                  showIcon
                  message="本机跑 opsx 控制面直连腾讯云/公网云主机，无需 VPS、无需 frp/Tailscale 等第三方代理"
                  description="由本机 opsx 主动 SSH 连往云主机，在云主机本机监听 127.0.0.1:<端口> 并安全回传到本机控制面（不暴露云主机公网端口，支持心跳与断线自动重连）。云主机上的 opsx-agent 直接用 --server https://127.0.0.1:<端口> 加入即可，无需修改控制面 --advertise 证书。"
                />

                <Card title="建立 SSH 反向接入隧道">
                  <Form<CreateSSHValues>
                    form={sshForm}
                    layout="vertical"
                    onFinish={() => void handleCreateSSHTunnel()}
                  >
                    <Row gutter={12}>
                      <Col xs={24} sm={12} md={6}>
                        <Form.Item name="name" label="备注名称（可选）">
                          <Input placeholder="例如：腾讯云测试机" />
                        </Form.Item>
                      </Col>
                      <Col xs={24} sm={12} md={6}>
                        <Form.Item
                          name="ssh_host"
                          label="云主机公网 IP / 域名"
                          rules={[{ required: true, whitespace: true, message: '请输入云主机地址' }]}
                        >
                          <Input placeholder="例如 43.138.x.x" />
                        </Form.Item>
                      </Col>
                      <Col xs={12} sm={6} md={4}>
                        <Form.Item name="ssh_port" label="SSH 端口" rules={[{ required: true }]}>
                          <InputNumber min={1} max={65535} style={{ width: '100%' }} />
                        </Form.Item>
                      </Col>
                      <Col xs={12} sm={6} md={4}>
                        <Form.Item
                          name="ssh_user"
                          label="SSH 用户名"
                          rules={[{ required: true, whitespace: true, message: '请输入用户名' }]}
                        >
                          <Input placeholder="root / ubuntu" />
                        </Form.Item>
                      </Col>
                      <Col xs={24} sm={12} md={4}>
                        <Form.Item
                          name="remote_bind_port"
                          label="云主机映射端口"
                          rules={[{ required: true }]}
                          tooltip="在云主机 127.0.0.1 上监听的端口，Agent 将通过 https://127.0.0.1:<端口> 连回本机"
                        >
                          <InputNumber min={1} max={65535} style={{ width: '100%' }} />
                        </Form.Item>
                      </Col>
                    </Row>

                    <Row gutter={12}>
                      <Col xs={24} md={8}>
                        <Form.Item name="auth_type" label="SSH 认证方式">
                          <Radio.Group>
                            <Radio.Button value="key">SSH 私钥 (PEM)</Radio.Button>
                            <Radio.Button value="password">密码</Radio.Button>
                          </Radio.Group>
                        </Form.Item>
                      </Col>
                      <Col xs={24} md={16}>
                        <Form.Item
                          name="host_key_fingerprint"
                          label="主机密钥指纹校验（可选，留空首次连接自动锁定防重连 MITM）"
                        >
                          <Input placeholder="SHA256:..." />
                        </Form.Item>
                      </Col>
                    </Row>

                    {sshAuthType === 'password' ? (
                      <Form.Item
                        name="password"
                        label="SSH 密码（仅内存会话使用，不落审计日志）"
                        rules={[{ required: true, message: '请输入 SSH 密码' }]}
                      >
                        <Input.Password placeholder="云主机 SSH 密码" style={{ maxWidth: 420 }} />
                      </Form.Item>
                    ) : (
                      <Row gutter={12}>
                        <Col xs={24} md={16}>
                          <Form.Item
                            name="private_key_pem"
                            label="SSH 私钥内容（PEM，支持直接选择本地文件导入）"
                            rules={[{ required: true, whitespace: true, message: '请提供 SSH 私钥' }]}
                          >
                            <Input.TextArea
                              rows={4}
                              placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
                              style={{ fontFamily: "'JetBrains Mono', monospace", fontSize: 12 }}
                            />
                          </Form.Item>
                          <div style={{ marginTop: -12, marginBottom: 16 }}>
                            <input
                              type="file"
                              onChange={async (e) => {
                                const file = e.target.files?.[0]
                                if (!file) return
                                const text = await file.text()
                                sshForm.setFieldValue('private_key_pem', text)
                              }}
                            />
                          </div>
                        </Col>
                        <Col xs={24} md={8}>
                          <Form.Item name="passphrase" label="私钥口令（如私钥已加密）">
                            <Input.Password placeholder="未加密留空" />
                          </Form.Item>
                        </Col>
                      </Row>
                    )}

                    <Button type="primary" htmlType="submit" loading={sshCreating}>
                      连接并建立反向隧道
                    </Button>
                  </Form>
                </Card>

                <Card title={`活跃 SSH 反向隧道（${sshTunnels.length}）`}>
                  <Table<SSHTunnelView>
                    rowKey="id"
                    size="small"
                    loading={loading}
                    columns={sshColumns}
                    dataSource={sshTunnels}
                    pagination={false}
                    scroll={{ x: 1020, y: TABLE_SCROLL_Y }}
                  />
                </Card>
              </div>
            ),
          },
        ]}
      />

      <Modal
        title={joinTunnel ? `生成云主机加入命令 · ${joinTunnel.name}` : '生成加入命令'}
        open={joinTunnel != null}
        onCancel={() => {
          setJoinTunnel(null)
          setJoinToken(null)
        }}
        footer={
          joinToken ? (
            <Space>
              <Button
                onClick={() => {
                  setJoinTunnel(null)
                  setJoinToken(null)
                }}
              >
                关闭
              </Button>
              <Button
                type="primary"
                onClick={async () => {
                  await copyText(generatedJoinCmd)
                }}
              >
                复制加入命令
              </Button>
            </Space>
          ) : (
            <Space>
              <Button onClick={() => setJoinTunnel(null)}>取消</Button>
              <Button
                type="primary"
                loading={joinGenerating}
                onClick={() => void handleGenerateJoinCommand()}
              >
                生成一次性令牌与命令
              </Button>
            </Space>
          )
        }
        width={640}
      >
        {joinTunnel && !joinToken ? (
          <Space direction="vertical" style={{ width: '100%' }} size={12}>
            <Alert
              type="info"
              showIcon
              message={`该命令将让远端主机上的 opsx-agent 通过 ${joinTunnel.remote_server_url} 连回你的本机控制面。`}
            />
            <div>
              <div style={{ marginBottom: 4, fontSize: 13 }}>服务器分组</div>
              <Input value={joinGroup} onChange={(e) => setJoinGroup(e.target.value)} placeholder="如 cloud、test" />
            </div>
            <Checkbox checked={joinEnablePF} onChange={(e) => setJoinEnablePF(e.target.checked)}>
              顺便开启端口转发（--enable-port-forward）
            </Checkbox>
            <Checkbox checked={joinEnableTerm} onChange={(e) => setJoinEnableTerm(e.target.checked)}>
              顺便开启 Web 终端（--enable-terminal）
            </Checkbox>
          </Space>
        ) : null}

        {joinTunnel && joinToken ? (
          <Space direction="vertical" style={{ width: '100%' }} size={12}>
            <Alert
              type="success"
              showIcon
              message="在腾讯云主机终端执行下面命令即可接入本机控制面（令牌仅显示一次，有效期 1 小时）："
            />
            <div
              style={{
                background: '#f7f8fa',
                border: '1px solid #e5e7eb',
                borderRadius: 6,
                padding: 12,
                fontFamily: "'JetBrains Mono', monospace",
                fontSize: 12,
                wordBreak: 'break-all',
                lineHeight: 1.6,
              }}
            >
              {generatedJoinCmd}
            </div>
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
              加入完成后，运行 <Typography.Text code>opsx-agent run</Typography.Text>（或{' '}
              <Typography.Text code>systemctl restart opsx-agent</Typography.Text>）即可在本机控制台看到该腾讯云主机上线。
            </Typography.Text>
          </Space>
        ) : null}
      </Modal>

      <SSHBootstrapModal
        open={bootstrapOpen}
        onClose={() => setBootstrapOpen(false)}
        onCompleted={() => void load()}
      />
    </div>
  )
}
