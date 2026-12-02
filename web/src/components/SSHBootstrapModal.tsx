import { useEffect, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import {
  Alert,
  Button,
  Checkbox,
  Col,
  Collapse,
  Form,
  Input,
  InputNumber,
  Modal,
  Row,
  Segmented,
  Select,
  Space,
  Spin,
  Tag,
  Timeline,
  Typography,
  Upload,
  message,
} from 'antd'
import {
  apiErrorMessage,
  bootstrapSSHAgentStream,
  listArtifacts,
  type ArtifactView,
  type BootstrapResult,
  type BootstrapStep,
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
  const [liveSteps, setLiveSteps] = useState<BootstrapStep[]>([])
  const [liveArch, setLiveArch] = useState('')
  const [liveNodeID, setLiveNodeID] = useState('')
  const [tunnel, setTunnel] = useState<SSHTunnelView | null>(null)
  const [errorMsg, setErrorMsg] = useState('')
  const progressRef = useRef<HTMLDivElement | null>(null)

  const authType = Form.useWatch('auth_type', form) ?? 'key'
  const connectMode = Form.useWatch('connect_mode', form) ?? 'tunnel'

  useEffect(() => {
    if (!open) return
    setResult(null)
    setLiveSteps([])
    setLiveArch('')
    setLiveNodeID('')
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
    setLiveSteps([])
    setLiveArch('')
    setLiveNodeID('')
    setTunnel(null)
    setErrorMsg('')

    const scrollToProgress = () => {
      window.requestAnimationFrame(() => {
        progressRef.current?.scrollIntoView({ behavior: 'smooth', block: 'end' })
      })
    }

    try {
      const outcome = await bootstrapSSHAgentStream(
        {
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
        },
        (ev) => {
          if (ev.tunnel) setTunnel(ev.tunnel)
          if (ev.arch) setLiveArch(ev.arch)
          if (ev.node_id) setLiveNodeID(ev.node_id)
          if (ev.type === 'step' && ev.step) {
            const incoming = ev.step
            setLiveSteps((prev) => {
              const idx = prev.findIndex((s) => s.name === incoming.name)
              if (idx >= 0) {
                const copy = prev.slice()
                copy[idx] = incoming
                return copy
              }
              return [...prev, incoming]
            })
            scrollToProgress()
          }
          if (ev.result) {
            setResult(ev.result)
            if (ev.result.arch) setLiveArch(ev.result.arch)
            if (ev.result.node_id) setLiveNodeID(ev.result.node_id)
          }
          if (ev.type === 'error' && ev.error) {
            setErrorMsg(ev.error)
            scrollToProgress()
          }
        },
      )

      if (outcome.error) {
        setErrorMsg(outcome.error)
        if (outcome.tunnel) onCompleted()
      } else {
        if (outcome.result) setResult(outcome.result)
        if (outcome.tunnel) setTunnel(outcome.tunnel)
        messageApi.success('opsx-agent 已通过 SSH 自动安装并启动')
        onCompleted()
      }
    } catch (err) {
      setErrorMsg(apiErrorMessage(err, '自动部署 Agent 失败'))
    } finally {
      setRunning(false)
    }
  }

  return (
    <Modal
      title="SSH 纳管主机（安装 opsx-agent）"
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
          <Col xs={24} md={14}>
            <Form.Item name="connect_mode" label="Agent 接入方式">
              <Segmented
                block
                options={[
                  { value: 'tunnel', label: 'SSH 反向隧道（本机测试）' },
                  { value: 'direct', label: '直连控制面地址（上云）' },
                ]}
              />
            </Form.Item>
          </Col>
          <Col xs={24} md={10}>
            {connectMode === 'tunnel' ? (
              <Form.Item
                name="remote_bind_port"
                label="云主机映射端口"
                tooltip="在云主机 127.0.0.1 监听该端口并回传至本机控制面"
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
                <Input placeholder="https://<公网或内网域名>:9443" />
              </Form.Item>
            )}
          </Col>
        </Row>

        <Form.Item name="auth_type" label="SSH 认证方式">
          <Segmented
            options={[
              { value: 'key', label: 'SSH 私钥 (PEM)' },
              { value: 'password', label: '密码登录' },
            ]}
          />
        </Form.Item>

        {authType === 'password' ? (
          <Form.Item
            name="password"
            label="SSH 密码（仅内存会话使用，不落审计日志）"
            rules={[{ required: true, message: '请输入 SSH 密码' }]}
          >
            <Input.Password placeholder="输入云主机 SSH 密码" />
          </Form.Item>
        ) : (
          <Row gutter={12}>
            <Col xs={24} md={16}>
              <Form.Item
                name="private_key_pem"
                label={
                  <Space size={8}>
                    <span>SSH 私钥 (PEM)</span>
                    <Upload
                      accept=".pem,.key,.txt,*"
                      showUploadList={false}
                      beforeUpload={(file) => {
                        void file.text().then((text) => {
                          form.setFieldValue('private_key_pem', text)
                          messageApi.success(`已导入私钥文件 ${file.name}`)
                        })
                        return false
                      }}
                    >
                      <Button size="small" type="link" style={{ padding: 0, height: 'auto' }}>
                        从本地导入私钥文件
                      </Button>
                    </Upload>
                  </Space>
                }
                rules={[{ required: true, whitespace: true, message: '请粘贴或导入 SSH 私钥' }]}
              >
                <Input.TextArea
                  rows={3}
                  placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
                  style={{ fontFamily: "'JetBrains Mono', monospace", fontSize: 12 }}
                />
              </Form.Item>
            </Col>
            <Col xs={24} md={8}>
              <Form.Item name="passphrase" label="私钥口令（未加密留空）">
                <Input.Password placeholder="未加密留空" />
              </Form.Item>
            </Col>
          </Row>
        )}

        <Collapse
          size="small"
          ghost
          style={{ background: '#f8fafc', border: '1px solid #eef0f3', borderRadius: 8 }}
          items={[
            {
              key: 'advanced',
              forceRender: true,
              label: (
                <Typography.Text type="secondary" style={{ fontSize: 13 }}>
                  高级选项（Agent 二进制来源与节点能力开关，默认已按推荐值开启）
                </Typography.Text>
              ),
              children: (
                <div>
                  <Form.Item
                    name="artifact_sha256"
                    label="opsx-agent 二进制来源（留空自动匹配控制面本地 bin/opsx-agent-linux-<arch>）"
                    style={{ marginBottom: 12 }}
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
                  <Space direction="vertical" size={4}>
                    <Form.Item name="enable_manage" valuePropName="checked" style={{ marginBottom: 0 }}>
                      <Checkbox>开启部署管理模式（--enable-manage，允许下发 Docker 与应用部署任务）</Checkbox>
                    </Form.Item>
                    <Form.Item name="enable_port_forward" valuePropName="checked" style={{ marginBottom: 0 }}>
                      <Checkbox>开启端口转发能力（--enable-port-forward）</Checkbox>
                    </Form.Item>
                    <Form.Item name="enable_terminal" valuePropName="checked" style={{ marginBottom: 0 }}>
                      <Checkbox>开启 Web 终端能力（--enable-terminal）</Checkbox>
                    </Form.Item>
                  </Space>
                </div>
              ),
            },
          ]}
        />
      </Form>

      {errorMsg && (
        <Alert type="error" showIcon message={errorMsg} style={{ marginTop: 12, marginBottom: 12 }} />
      )}

      {(liveSteps.length > 0 || result) && (
        <div
          ref={progressRef}
          style={{
            marginTop: 12,
            padding: 12,
            borderRadius: 8,
            border: '1px solid #e5e7eb',
            background: '#fafafa',
          }}
        >
          <Space wrap style={{ marginBottom: 12 }}>
            {running && <Tag color="processing">实时执行中…</Tag>}
            {(liveArch || result?.arch) && <Tag color="blue">架构: linux/{liveArch || result?.arch}</Tag>}
            {(liveNodeID || result?.node_id) && (
              <Tag color="success">节点 ID: {liveNodeID || result?.node_id}</Tag>
            )}
            {tunnel && <Tag color="purple">反向隧道: {tunnel.remote_server_url}</Tag>}
          </Space>
          <Timeline
            items={(liveSteps.length > 0 ? liveSteps : (result?.steps ?? [])).map((st) => {
              const isRunning = st.status === 'running'
              return {
                color: isRunning ? 'blue' : st.ok ? 'green' : 'red',
                dot: isRunning ? <Spin size="small" /> : undefined,
                children: (
                  <div>
                    <Space size={6} wrap>
                      <Typography.Text strong>{st.name}</Typography.Text>
                      <Tag color={isRunning ? 'processing' : st.ok ? 'success' : 'error'}>
                        {isRunning ? '执行中' : st.ok ? '成功' : '失败'}
                      </Tag>
                    </Space>
                    {st.output && (
                      <pre
                        style={{
                          margin: '4px 0 0',
                          fontSize: 12,
                          whiteSpace: 'pre-wrap',
                          wordBreak: 'break-all',
                          color: isRunning ? '#4b5563' : st.ok ? '#374151' : '#dc2626',
                        }}
                      >
                        {st.output}
                      </pre>
                    )}
                  </div>
                ),
              }
            })}
          />
        </div>
      )}
    </Modal>
  )
}
