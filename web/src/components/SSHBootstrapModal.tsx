import { useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import {
  Alert,
  Button,
  Checkbox,
  Col,
  Form,
  Input,
  InputNumber,
  Modal,
  Radio,
  Row,
  Select,
  Space,
  Tag,
  Timeline,
  Typography,
  message,
} from 'antd'
import axios from 'axios'
import {
  apiErrorMessage,
  bootstrapSSHAgent,
  listArtifacts,
  type ArtifactView,
  type BootstrapResult,
  type SSHTunnelView,
} from '../api/client'

interface BootstrapFormValues {
  name?: string
  ssh_host: string
  ssh_port: number
  ssh_user: string
  auth_type: 'key' | 'password'
  password?: string
  private_key_pem?: string
  passphrase?: string
  host_key_fingerprint?: string
  group: string
  connect_mode: 'tunnel' | 'direct'
  remote_bind_port: number
  server_url?: string
  enable_port_forward: boolean
  enable_terminal: boolean
  enable_manage: boolean
  artifact_sha256?: string
}

interface SSHBootstrapModalProps {
  open: boolean
  onClose: () => void
  onCompleted: () => void
}

export default function SSHBootstrapModal({ open, onClose, onCompleted }: SSHBootstrapModalProps) {
  const navigate = useNavigate()
  const [messageApi, contextHolder] = message.useMessage()
  const [form] = Form.useForm<BootstrapFormValues>()
  const [artifacts, setArtifacts] = useState<ArtifactView[]>([])
  const [running, setRunning] = useState(false)
  const [result, setResult] = useState<BootstrapResult | null>(null)
  const [tunnel, setTunnel] = useState<SSHTunnelView | null>(null)
  const [errorMsg, setErrorMsg] = useState('')

  const authType = Form.useWatch('auth_type', form) ?? 'key'
  const connectMode = Form.useWatch('connect_mode', form) ?? 'tunnel'

  useEffect(() => {
    if (!open) return
    setResult(null)
    setTunnel(null)
    setErrorMsg('')
    form.setFieldsValue({
      name: '',
      ssh_host: '',
      ssh_port: 22,
      ssh_user: 'root',
      auth_type: 'key',
      password: '',
      private_key_pem: '',
      passphrase: '',
      host_key_fingerprint: '',
      group: 'cloud',
      connect_mode: 'tunnel',
      remote_bind_port: 18443,
      server_url: window.location.origin,
      enable_port_forward: true,
      enable_terminal: true,
      enable_manage: true,
      artifact_sha256: '',
    })
    listArtifacts()
      .then((res) => setArtifacts(res.data.artifacts ?? []))
      .catch(() => setArtifacts([]))
  }, [open, form])

  const handleSubmit = async () => {
    let values: BootstrapFormValues
    try {
      values = await form.validateFields()
    } catch {
      return
    }
    setRunning(true)
    setResult(null)
    setTunnel(null)
    setErrorMsg('')
    try {
      const res = await bootstrapSSHAgent({
        name: values.name?.trim() || undefined,
        ssh_host: values.ssh_host.trim(),
        ssh_port: values.ssh_port || 22,
        ssh_user: values.ssh_user.trim(),
        auth_type: values.auth_type,
        password: values.auth_type === 'password' ? values.password : undefined,
        private_key_pem: values.auth_type === 'key' ? values.private_key_pem : undefined,
        passphrase: values.auth_type === 'key' ? values.passphrase : undefined,
        host_key_fingerprint: values.host_key_fingerprint?.trim() || undefined,
        group: values.group.trim() || 'cloud',
        use_reverse_tunnel: values.connect_mode === 'tunnel',
        remote_bind_port: values.remote_bind_port || 18443,
        server_url: values.connect_mode === 'direct' ? values.server_url?.trim() : undefined,
        enable_port_forward: Boolean(values.enable_port_forward),
        enable_terminal: Boolean(values.enable_terminal),
        enable_manage: Boolean(values.enable_manage),
        artifact_sha256: values.artifact_sha256?.trim() || undefined,
      })
      setResult(res.data.result)
      setTunnel(res.data.tunnel ?? null)
      messageApi.success('opsx-agent 已通过 SSH 自动安装并启动')
      onCompleted()
    } catch (err) {
      if (axios.isAxiosError(err) && err.response?.data && typeof err.response.data === 'object') {
        const data = err.response.data as { error?: string; result?: BootstrapResult; tunnel?: SSHTunnelView }
        if (data.result) setResult(data.result)
        if (data.tunnel) setTunnel(data.tunnel)
        setErrorMsg(data.error || apiErrorMessage(err, '自动部署 Agent 失败'))
        if (data.tunnel) onCompleted()
      } else {
        setErrorMsg(apiErrorMessage(err, '自动部署 Agent 失败'))
      }
    } finally {
      setRunning(false)
    }
  }

  return (
    <Modal
      title="SSH 一键安装并纳管 opsx-agent"
      open={open}
      onCancel={onClose}
      width={720}
      maskClosable={!running}
      footer={
        <Space>
          <Button onClick={onClose} disabled={running}>
            关闭
          </Button>
          {result?.node_id && (
            <Button
              onClick={() => {
                const nid = result.node_id
                onClose()
                navigate(`/nodes/${encodeURIComponent(nid!)}`)
              }}
            >
              查看节点详情
            </Button>
          )}
          <Button type="primary" loading={running} onClick={() => void handleSubmit()}>
            {result ? '再次执行' : '开始自动安装并纳管'}
          </Button>
        </Space>
      }
    >
      {contextHolder}
      <Alert
        type="info"
        showIcon
        style={{ marginBottom: 16 }}
        message="全自动流程：探测远端 Linux 架构 → 上传对应 opsx-agent 并校验 SHA-256 → 执行 install → 签发令牌并 join → 启动 systemd 服务"
      />

      <Form<BootstrapFormValues> form={form} layout="vertical">
        <Row gutter={12}>
          <Col xs={24} sm={12} md={8}>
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
          <Col xs={12} sm={6} md={6}>
            <Form.Item
              name="ssh_user"
              label="SSH 用户名"
              rules={[{ required: true, whitespace: true, message: '必填' }]}
            >
              <Input placeholder="root / ubuntu" />
            </Form.Item>
          </Col>
          <Col xs={24} sm={12} md={6}>
            <Form.Item
              name="group"
              label="纳管分组"
              rules={[{ required: true, whitespace: true, message: '必填' }]}
            >
              <Input placeholder="cloud" />
            </Form.Item>
          </Col>
        </Row>

        <Row gutter={12}>
          <Col xs={24} md={12}>
            <Form.Item name="connect_mode" label="Agent 接入方式">
              <Radio.Group>
                <Radio.Button value="tunnel">自动挂 SSH 反向隧道（本机测试）</Radio.Button>
                <Radio.Button value="direct">直连公网/ELB 地址（上云）</Radio.Button>
              </Radio.Group>
            </Form.Item>
          </Col>
          <Col xs={24} md={12}>
            {connectMode === 'tunnel' ? (
              <Form.Item
                name="remote_bind_port"
                label="云主机 127.0.0.1 映射端口"
                rules={[{ required: true }]}
              >
                <InputNumber min={1} max={65535} style={{ width: '100%' }} />
              </Form.Item>
            ) : (
              <Form.Item
                name="server_url"
                label="控制面接入地址（--server）"
                rules={[{ required: true, whitespace: true, message: '请填写控制面 HTTPS 地址' }]}
              >
                <Input placeholder="https://<华为云ELB>:9443" />
              </Form.Item>
            )}
          </Col>
        </Row>

        <Row gutter={12}>
          <Col xs={24} md={8}>
            <Form.Item name="auth_type" label="SSH 认证方式">
              <Radio.Group>
                <Radio.Button value="key">私钥 (PEM)</Radio.Button>
                <Radio.Button value="password">密码</Radio.Button>
              </Radio.Group>
            </Form.Item>
          </Col>
          <Col xs={24} md={16}>
            <Form.Item
              name="artifact_sha256"
              label="opsx-agent 二进制来源（留空自动匹配控制面本地 bin/linux-<arch>）"
            >
              <Select
                allowClear
                placeholder="自动匹配控制面本地 opsx-agent-linux-<arch>"
                options={artifacts.map((a) => ({
                  value: a.sha256,
                  label: `制品库: ${a.name || a.sha256.slice(0, 12)} (${a.sha256.slice(0, 10)}…)`,
                }))}
              />
            </Form.Item>
          </Col>
        </Row>

        {authType === 'password' ? (
          <Form.Item
            name="password"
            label="SSH 密码（仅用于本次安装与隧道，不落审计日志）"
            rules={[{ required: true, message: '请输入 SSH 密码' }]}
          >
            <Input.Password placeholder="云主机 SSH 密码" />
          </Form.Item>
        ) : (
          <Row gutter={12}>
            <Col xs={24} md={16}>
              <Form.Item
                name="private_key_pem"
                label="SSH 私钥 (PEM)"
                rules={[{ required: true, whitespace: true, message: '请粘贴或导入 SSH 私钥' }]}
              >
                <Input.TextArea
                  rows={3}
                  placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
                  style={{ fontFamily: "'JetBrains Mono', monospace", fontSize: 12 }}
                />
              </Form.Item>
              <div style={{ marginTop: -12, marginBottom: 12 }}>
                <input
                  type="file"
                  onChange={async (e) => {
                    const f = e.target.files?.[0]
                    if (!f) return
                    form.setFieldValue('private_key_pem', await f.text())
                  }}
                />
              </div>
            </Col>
            <Col xs={24} md={8}>
              <Form.Item name="passphrase" label="私钥口令（未加密留空）">
                <Input.Password />
              </Form.Item>
            </Col>
          </Row>
        )}

        <Space size={24} wrap>
          <Form.Item name="enable_manage" valuePropName="checked" style={{ marginBottom: 8 }}>
            <Checkbox>开启部署管理模式（--enable-manage，允许下发 Docker/应用部署任务）</Checkbox>
          </Form.Item>
          <Form.Item name="enable_port_forward" valuePropName="checked" style={{ marginBottom: 8 }}>
            <Checkbox>同时开启端口转发（--enable-port-forward）</Checkbox>
          </Form.Item>
          <Form.Item name="enable_terminal" valuePropName="checked" style={{ marginBottom: 8 }}>
            <Checkbox>同时开启 Web 终端（--enable-terminal）</Checkbox>
          </Form.Item>
        </Space>
      </Form>

      {errorMsg && (
        <Alert type="error" showIcon message={errorMsg} style={{ marginTop: 12, marginBottom: 12 }} />
      )}

      {result && (
        <div
          style={{
            marginTop: 12,
            padding: 12,
            borderRadius: 6,
            border: '1px solid #e5e7eb',
            background: '#fafafa',
          }}
        >
          <Space wrap style={{ marginBottom: 12 }}>
            {result.arch && <Tag color="blue">架构: linux/{result.arch}</Tag>}
            {result.node_id && <Tag color="success">节点 ID: {result.node_id}</Tag>}
            {tunnel && <Tag color="purple">反向隧道: {tunnel.remote_server_url}</Tag>}
          </Space>
          <Timeline
            items={(result.steps ?? []).map((st) => ({
              color: st.ok ? 'green' : 'red',
              children: (
                <div>
                  <Typography.Text strong>{st.name}</Typography.Text>{' '}
                  <Tag color={st.ok ? 'success' : 'error'}>{st.ok ? '成功' : '失败'}</Tag>
                  {st.output && (
                    <pre
                      style={{
                        margin: '4px 0 0',
                        fontSize: 12,
                        whiteSpace: 'pre-wrap',
                        wordBreak: 'break-all',
                        color: st.ok ? '#374151' : '#dc2626',
                      }}
                    >
                      {st.output}
                    </pre>
                  )}
                </div>
              ),
            }))}
          />
        </div>
      )}
    </Modal>
  )
}
