import { useCallback, useEffect, useMemo, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import {
  Alert,
  Badge,
  Button,
  Card,
  Col,
  Form,
  Input,
  InputNumber,
  Popconfirm,
  Row,
  Select,
  Space,
  Table,
  Tag,
  Typography,
  message,
} from 'antd'
import type { TableProps } from 'antd'
import {
  createPortForward,
  deletePortForward,
  listNodes,
  listPortForwards,
  notifyError,
  type NodeView,
  type PortForwardView,
} from '../api/client'
import { TABLE_SCROLL_Y } from '../layout'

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

interface CreatePFValues {
  node_id: string
  target_host: string
  target_port: number
  listen_host: string
  listen_port: number
  note?: string
}

export default function PortForwards() {
  const [searchParams] = useSearchParams()
  const [messageApi, contextHolder] = message.useMessage()
  const [form] = Form.useForm<CreatePFValues>()

  const [nodes, setNodes] = useState<NodeView[]>([])
  const [tunnels, setTunnels] = useState<PortForwardView[]>([])
  const [nodePolicies, setNodePolicies] = useState<Record<string, boolean>>({})
  const [loading, setLoading] = useState(false)
  const [creating, setCreating] = useState(false)
  const [stoppingID, setStoppingID] = useState<string | null>(null)

  const selectedNodeID = Form.useWatch('node_id', form)
  const watchTargetHost = Form.useWatch('target_host', form) ?? '127.0.0.1'
  const watchTargetPort = Form.useWatch('target_port', form) ?? 5432
  const watchListenPort = Form.useWatch('listen_port', form) ?? 0

  const load = useCallback(
    async (quiet = false) => {
      if (!quiet) setLoading(true)
      try {
        const [nodesRes, pfRes] = await Promise.all([listNodes(), listPortForwards()])
        const listedNodes = nodesRes.data.nodes ?? []
        setNodes(listedNodes)
        setTunnels(pfRes.data.tunnels ?? [])
        setNodePolicies(pfRes.data.node_policies ?? {})
      } catch (err) {
        if (!quiet) notifyError(messageApi, err, '加载端口转发列表失败')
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
    void load()
    const timer = window.setInterval(() => void load(true), 3000)
    return () => window.clearInterval(timer)
  }, [form, load, searchParams])

  const selectedNode = useMemo(
    () => nodes.find((n) => n.id === selectedNodeID),
    [nodes, selectedNodeID],
  )
  const selectedPolicyOn = selectedNodeID ? nodePolicies[selectedNodeID] === true : true

  const copyCommand = async (text: string) => {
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
          <Space size={8}>
            <Badge
              status={t.active_conns > 0 ? 'processing' : 'default'}
              text={`活跃 ${t.active_conns} / 累计 ${t.total_conns}`}
            />
          </Space>
          <Typography.Text type="secondary" style={{ fontSize: 12 }}>
            ↑ {formatBytes(t.bytes_out)} · ↓ {formatBytes(t.bytes_in)}
          </Typography.Text>
          {t.last_error && (
            <Tag color="error" style={{ maxWidth: 180, overflow: 'hidden', textOverflow: 'ellipsis' }} title={t.last_error}>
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
            <Button type="link" size="small" onClick={() => void copyCommand(cliCmd)}>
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
        <h1 style={{ margin: 0, fontSize: 20, fontWeight: 600 }}>端口转发</h1>
        <Button onClick={() => void load()} loading={loading}>
          刷新
        </Button>
      </div>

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
            <Space>
              <Button size="small" type="primary" ghost onClick={() => void copyCommand(liveCLICommand)}>
                复制穿透命令
              </Button>
            </Space>
            <Typography.Paragraph type="secondary" style={{ fontSize: 12, marginTop: 12, marginBottom: 0 }}>
              支持同时映射多个端口，例如{' '}
              <Typography.Text code>opsx port-forward node-1 15432:5432 16379:6379</Typography.Text>。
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
  )
}
