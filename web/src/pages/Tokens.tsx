import { useCallback, useEffect, useState, type CSSProperties } from 'react'
import {
  Alert,
  Badge,
  Button,
  Form,
  Input,
  Modal,
  Popconfirm,
  Select,
  Space,
  Table,
  Tabs,
  Tag,
  Typography,
  message,
} from 'antd'
import type { TableProps } from 'antd'
import axios from 'axios'
import {
  createAPIToken,
  createToken,
  deleteAPIToken,
  deleteToken,
  listAPITokens,
  listTokens,
  notifyError,
  type APITokenView,
  type CreateAPITokenResponse,
  type CreateTokenResponse,
  type TokenView,
} from '../api/client'
import { TABLE_SCROLL_Y } from '../layout'

const TTL_OPTIONS = [
  { value: '1h', label: '1 小时' },
  { value: '6h', label: '6 小时' },
  { value: '12h', label: '12 小时' },
  { value: '24h', label: '24 小时' },
  { value: '72h', label: '3 天' },
  { value: '168h', label: '7 天' },
]

const API_TOKEN_TTL_DAYS = [
  { value: 7, label: '7 天' },
  { value: 30, label: '30 天' },
  { value: 90, label: '90 天' },
  { value: 180, label: '180 天' },
  { value: 365, label: '1 年' },
]

function formatDateTime(iso: string): string {
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return '-'
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`
}

async function copyText(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text)
      return true
    }
  } catch {
    // fall through to the legacy path
  }
  try {
    const ta = document.createElement('textarea')
    ta.value = text
    ta.style.position = 'fixed'
    ta.style.opacity = '0'
    document.body.appendChild(ta)
    ta.select()
    const ok = document.execCommand('copy')
    document.body.removeChild(ta)
    return ok
  } catch {
    return false
  }
}

const monoBlockStyle: CSSProperties = {
  background: '#f7f8fa',
  border: '1px solid #e5e7eb',
  borderRadius: 6,
  padding: 12,
  fontFamily: "'Courier New', monospace",
  fontSize: 13,
  wordBreak: 'break-all',
  marginBottom: 8,
}

const sectionLabelStyle: CSSProperties = {
  display: 'block',
  fontSize: 12,
  color: '#6b7280',
  marginBottom: 8,
  textTransform: 'uppercase',
  letterSpacing: 0.5,
}

interface CreateForm {
  group: string
  ttl: string
}

interface CreateAPITokenForm {
  name: string
  scope: 'metrics.read' | 'metrics.write' | 'store.submit'
  ttl_days: number
}

export default function Tokens() {
  const [messageApi, contextHolder] = message.useMessage()
  const [form] = Form.useForm<CreateForm>()
  const [apiForm] = Form.useForm<CreateAPITokenForm>()
  const [activeTab, setActiveTab] = useState('join')

  const [tokens, setTokens] = useState<TokenView[]>([])
  const [loading, setLoading] = useState(false)
  const [modalOpen, setModalOpen] = useState(false)
  const [creating, setCreating] = useState(false)
  const [result, setResult] = useState<CreateTokenResponse | null>(null)

  const [apiTokens, setApiTokens] = useState<APITokenView[]>([])
  const [apiLoading, setApiLoading] = useState(false)
  const [apiModalOpen, setApiModalOpen] = useState(false)
  const [apiCreating, setApiCreating] = useState(false)
  const [apiResult, setApiResult] = useState<CreateAPITokenResponse | null>(null)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const res = await listTokens()
      setTokens(res.data.tokens)
    } catch (err) {
      notifyError(messageApi, err, '加载令牌列表失败')
    } finally {
      setLoading(false)
    }
  }, [messageApi])

  const loadAPITokens = useCallback(async () => {
    setApiLoading(true)
    try {
      const res = await listAPITokens()
      setApiTokens(res.data ?? [])
    } catch (err) {
      notifyError(messageApi, err, '加载 API Token 列表失败')
    } finally {
      setApiLoading(false)
    }
  }, [messageApi])

  useEffect(() => {
    void load()
    void loadAPITokens()
  }, [load, loadAPITokens])

  const joinCommand = result
    ? `opsx-agent join --server ${window.location.origin} --token ${result.token} --ca-pin ${result.ca_fingerprint}`
    : ''

  const copy = async (text: string) => {
    const ok = await copyText(text)
    if (ok) {
      messageApi.success('已复制到剪贴板')
    } else {
      messageApi.error('复制失败，请手动选取复制')
    }
    return ok
  }

  const openCreate = () => {
    form.resetFields()
    setResult(null)
    setModalOpen(true)
  }

  const closeModal = () => {
    setModalOpen(false)
    setResult(null)
  }

  const handleCreate = async () => {
    let values: CreateForm
    try {
      values = await form.validateFields()
    } catch {
      return
    }
    setCreating(true)
    try {
      const res = await createToken(values.group.trim(), values.ttl)
      setResult(res.data)
      void load()
    } catch (err) {
      notifyError(messageApi, err, '创建令牌失败')
    } finally {
      setCreating(false)
    }
  }

  const handleDelete = async (id: string) => {
    try {
      await deleteToken(id)
      messageApi.success('令牌已删除')
      void load()
    } catch (err) {
      if (axios.isAxiosError(err) && err.response?.status === 409) {
        messageApi.error('令牌已被使用，无法删除')
      } else {
        notifyError(messageApi, err, '删除令牌失败')
      }
    }
  }

  const openCreateAPIToken = () => {
    apiForm.setFieldsValue({ name: '', scope: 'metrics.write', ttl_days: 90 })
    setApiResult(null)
    setApiModalOpen(true)
  }

  const closeAPIModal = () => {
    setApiModalOpen(false)
    setApiResult(null)
  }

  const handleCreateAPIToken = async () => {
    let values: CreateAPITokenForm
    try {
      values = await apiForm.validateFields()
    } catch {
      return
    }
    setApiCreating(true)
    try {
      const expiresAt = new Date(Date.now() + values.ttl_days * 24 * 60 * 60 * 1000).toISOString()
      const res = await createAPIToken({
        name: values.name.trim(),
        scope: values.scope,
        expires_at: expiresAt,
      })
      setApiResult(res.data)
      void loadAPITokens()
    } catch (err) {
      notifyError(messageApi, err, '创建 API Token 失败')
    } finally {
      setApiCreating(false)
    }
  }

  const handleDeleteAPIToken = async (id: string) => {
    try {
      await deleteAPIToken(id)
      messageApi.success('API Token 已吊销')
      void loadAPITokens()
    } catch (err) {
      notifyError(messageApi, err, '吊销 API Token 失败')
    }
  }

  const columns: TableProps<TokenView>['columns'] = [
    {
      title: 'ID',
      dataIndex: 'id',
      width: 180,
      render: (id: string) => <span style={{ fontFamily: "'Courier New', monospace" }}>{id}</span>,
    },
    { title: '分组', dataIndex: 'group', width: 140 },
    {
      title: '过期时间',
      dataIndex: 'expires_at',
      width: 200,
      render: (expiresAt: string, token) => (
        <Space size={8}>
          <span>{formatDateTime(expiresAt)}</span>
          {!token.used_at && new Date(expiresAt).getTime() < Date.now() && (
            <Tag color="error">已过期</Tag>
          )}
        </Space>
      ),
    },
    {
      title: '使用状态',
      dataIndex: 'used_at',
      width: 120,
      render: (usedAt: string | null) =>
        usedAt ? (
          <Badge status="default" text="已使用" />
        ) : (
          <Badge status="processing" text="未使用" />
        ),
    },
    {
      title: '操作',
      key: 'actions',
      width: 90,
      render: (_, token) =>
        token.used_at ? (
          '-'
        ) : (
          <Popconfirm
            title="删除令牌"
            description="删除后该令牌将无法用于加入。确定删除？"
            okText="删除"
            okButtonProps={{ danger: true }}
            cancelText="取消"
            onConfirm={() => handleDelete(token.id)}
          >
            <Button type="link" size="small" danger>
              删除
            </Button>
          </Popconfirm>
        ),
    },
  ]

  const apiTokenColumns: TableProps<APITokenView>['columns'] = [
    {
      title: 'ID',
      dataIndex: 'id',
      width: 180,
      render: (id: string) => (
        <Typography.Text code style={{ fontSize: 12 }}>
          {id.slice(0, 12)}…
        </Typography.Text>
      ),
    },
    { title: '名称', dataIndex: 'name', width: 180 },
    {
      title: '权限范围',
      dataIndex: 'scope',
      width: 150,
      render: (scope: string) => (
        <Tag color={scope === 'metrics.write' ? 'blue' : scope === 'store.submit' ? 'purple' : 'green'}>
          {scope === 'metrics.write'
            ? '指标写入 (metrics.write)'
            : scope === 'store.submit'
              ? '商店提交 (store.submit)'
              : '指标查询 (metrics.read)'}
        </Tag>
      ),
    },
    {
      title: '过期时间',
      dataIndex: 'expires_at',
      width: 210,
      render: (expiresAt: string) => (
        <Space size={8}>
          <span>{formatDateTime(expiresAt)}</span>
          {new Date(expiresAt).getTime() < Date.now() && <Tag color="error">已过期</Tag>}
        </Space>
      ),
    },
    {
      title: '操作',
      key: 'actions',
      width: 90,
      render: (_, row) => (
        <Popconfirm
          title="吊销该 API Token？"
          description="吊销后使用该 Bearer Token 的采集或查询客户端将立即失效。"
          okText="吊销"
          okButtonProps={{ danger: true }}
          cancelText="取消"
          onConfirm={() => void handleDeleteAPIToken(row.id)}
        >
          <Button type="link" size="small" danger>
            吊销
          </Button>
        </Popconfirm>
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
        }}
      >
        <h1 style={{ margin: 0, fontSize: 20, fontWeight: 600 }}>令牌管理</h1>
        <Space>
          <Button
            onClick={() => {
              void load()
              void loadAPITokens()
            }}
            loading={loading || apiLoading}
          >
            刷新
          </Button>
          {activeTab === 'join' ? (
            <Button type="primary" onClick={openCreate}>
              + 创建加入令牌
            </Button>
          ) : (
            <Button type="primary" onClick={openCreateAPIToken}>
              + 创建 API Token
            </Button>
          )}
        </Space>
      </div>

      <Tabs
        activeKey={activeTab}
        onChange={setActiveTab}
        items={[
          {
            key: 'join',
            label: `节点加入令牌（${tokens.length}）`,
            children: (
              <Table<TokenView>
                rowKey="id"
                columns={columns}
                dataSource={tokens}
                loading={loading}
                pagination={{ pageSize: 10, showSizeChanger: false, showTotal: (t) => `共 ${t} 个` }}
                scroll={{ x: 730, y: TABLE_SCROLL_Y }}
              />
            ),
          },
          {
            key: 'api',
            label: `指标 API Token（${apiTokens.length}）`,
            children: (
              <div>
                <Alert
                  type="info"
                  showIcon
                  style={{ marginBottom: 12 }}
                  message="用于业务系统/采集器调用 /api/v1/remote_write、/api/v1/otlp/v1/metrics（需 metrics.write）或 Prometheus 兼容查询 /api/v1/prom/api/v1/*（需 metrics.read）。"
                />
                <Table<APITokenView>
                  rowKey="id"
                  columns={apiTokenColumns}
                  dataSource={apiTokens}
                  loading={apiLoading}
                  pagination={{ pageSize: 10, showSizeChanger: false, showTotal: (t) => `共 ${t} 个` }}
                  scroll={{ x: 760, y: TABLE_SCROLL_Y }}
                />
              </div>
            ),
          },
        ]}
      />

      <Modal
        open={modalOpen}
        title={result ? '令牌已创建' : '创建加入令牌'}
        onCancel={closeModal}
        maskClosable={!result}
        keyboard={!result}
        footer={
          result ? (
            <Space>
              <Button onClick={closeModal}>关闭</Button>
              <Button
                type="primary"
                onClick={async () => {
                  await copy(joinCommand)
                  closeModal()
                }}
              >
                复制并关闭
              </Button>
            </Space>
          ) : (
            <Space>
              <Button onClick={closeModal}>取消</Button>
              <Button type="primary" loading={creating} onClick={() => void handleCreate()}>
                创建
              </Button>
            </Space>
          )
        }
      >
        {result ? (
          <div>
            <Alert
              type="warning"
              showIcon
              message="令牌只在创建时显示一次，关闭后无法再查看，只能重置。"
              style={{ marginBottom: 20 }}
            />
            <div style={{ marginBottom: 20 }}>
              <label style={sectionLabelStyle}>令牌</label>
              <div style={{ ...monoBlockStyle, color: '#18181b' }}>{result.token}</div>
              <Button size="small" onClick={() => void copy(result.token)}>
                复制令牌
              </Button>
            </div>
            <div>
              <label style={sectionLabelStyle}>加入命令</label>
              <div style={{ ...monoBlockStyle, color: '#16a34a', fontSize: 12, lineHeight: 1.6 }}>
                {joinCommand}
              </div>
              <Button size="small" onClick={() => void copy(joinCommand)}>
                复制命令
              </Button>
              <div style={{ marginTop: 12, fontSize: 12, color: '#6b7280', lineHeight: 1.6 }}>
                如需在平台里打开 Web 终端，加入后在本机执行
                <span style={{ fontFamily: "'Courier New', monospace" }}> opsx-agent join --enable-terminal</span>
                ，或手动把 /etc/opsx/policy.yaml 的 terminal 设为 true 并重启 opsx-agent。
              </div>
            </div>
          </div>
        ) : (
          <Form<CreateForm>
            form={form}
            layout="vertical"
            requiredMark={false}
            initialValues={{ ttl: '1h' }}
          >
            <Form.Item
              label="分组"
              name="group"
              rules={[
                { required: true, whitespace: true, message: '请输入分组' },
                { max: 64, message: '分组名称过长' },
              ]}
            >
              <Input placeholder="如 prod、test" autoFocus />
            </Form.Item>
            <Form.Item label="有效期（TTL）" name="ttl" rules={[{ required: true }]}>
              <Select options={TTL_OPTIONS} />
            </Form.Item>
          </Form>
        )}
      </Modal>

      <Modal
        open={apiModalOpen}
        title={apiResult ? 'API Token 已创建' : '创建指标 API Token'}
        onCancel={closeAPIModal}
        maskClosable={!apiResult}
        keyboard={!apiResult}
        footer={
          apiResult ? (
            <Space>
              <Button onClick={closeAPIModal}>关闭</Button>
              <Button
                type="primary"
                onClick={async () => {
                  await copy(apiResult.token)
                  closeAPIModal()
                }}
              >
                复制并关闭
              </Button>
            </Space>
          ) : (
            <Space>
              <Button onClick={closeAPIModal}>取消</Button>
              <Button type="primary" loading={apiCreating} onClick={() => void handleCreateAPIToken()}>
                创建
              </Button>
            </Space>
          )
        }
      >
        {apiResult ? (
          <div>
            <Alert
              type="warning"
              showIcon
              message="明文 Token 仅在创建时显示一次，关闭后无法再次查看。"
              style={{ marginBottom: 16 }}
            />
            <div style={{ marginBottom: 16 }}>
              <label style={sectionLabelStyle}>Bearer Token</label>
              <div style={monoBlockStyle}>{apiResult.token}</div>
              <Button size="small" onClick={() => void copy(apiResult.token)}>
                复制 Token
              </Button>
            </div>
            <div>
              <label style={sectionLabelStyle}>请求头示例</label>
              <div style={{ ...monoBlockStyle, fontSize: 12 }}>
                Authorization: Bearer {apiResult.token}
              </div>
              <Button size="small" onClick={() => void copy(`Authorization: Bearer ${apiResult.token}`)}>
                复制请求头
              </Button>
            </div>
          </div>
        ) : (
          <Form<CreateAPITokenForm>
            form={apiForm}
            layout="vertical"
            requiredMark={false}
            initialValues={{ scope: 'metrics.write', ttl_days: 90 }}
          >
            <Form.Item
              label="名称"
              name="name"
              rules={[{ required: true, whitespace: true, message: '请输入名称' }]}
            >
              <Input placeholder="如 prometheus-remote-write、grafana-reader" autoFocus />
            </Form.Item>
            <Form.Item label="权限范围" name="scope" rules={[{ required: true }]}>
              <Select
                options={[
                  { value: 'metrics.write', label: 'metrics.write（remote_write / OTLP 指标上报）' },
                  { value: 'metrics.read', label: 'metrics.read（PromQL 兼容接口查询）' },
                  { value: 'store.submit', label: 'store.submit（应用商店提交 · MCP / CI 专用，不可自审）' },
                ]}
              />
            </Form.Item>
            <Form.Item label="有效期" name="ttl_days" rules={[{ required: true }]}>
              <Select options={API_TOKEN_TTL_DAYS} />
            </Form.Item>
          </Form>
        )}
      </Modal>
    </div>
  )
}
