import { useCallback, useEffect, useState } from 'react'
import {
  Alert,
  Button,
  Form,
  Input,
  Modal,
  Popconfirm,
  Space,
  Table,
  Tag,
  Typography,
  message,
} from 'antd'
import type { TableProps } from 'antd'
import {
  createRegistry,
  deleteRegistry,
  listRegistries,
  notifyError,
  testRegistry,
  updateRegistry,
  type ContainerRegistryView,
  type RegistryTestResult,
} from '../api/client'
import { TABLE_SCROLL_Y } from '../layout'

interface RegistryFormValues {
  name: string
  server: string
  prefix?: string
  username?: string
  password?: string
  description?: string
}

export default function Registries() {
  const [messageApi, contextHolder] = message.useMessage()
  const [form] = Form.useForm<RegistryFormValues>()
  const [rows, setRows] = useState<ContainerRegistryView[]>([])
  const [loading, setLoading] = useState(false)
  const [modalOpen, setModalOpen] = useState(false)
  const [editing, setEditing] = useState<ContainerRegistryView | null>(null)
  const [saving, setSaving] = useState(false)
  const [testingId, setTestingId] = useState<string | null>(null)
  const [testResults, setTestResults] = useState<Record<string, RegistryTestResult>>({})

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const res = await listRegistries()
      setRows(res.data.registries ?? [])
    } catch (err) {
      notifyError(messageApi, err, '加载镜像仓库列表失败')
    } finally {
      setLoading(false)
    }
  }, [messageApi])

  useEffect(() => {
    void load()
  }, [load])

  const openCreate = () => {
    setEditing(null)
    form.resetFields()
    setModalOpen(true)
  }

  const openEdit = (row: ContainerRegistryView) => {
    setEditing(row)
    form.setFieldsValue({
      name: row.name,
      server: row.server,
      prefix: row.prefix,
      username: row.username,
      password: '',
      description: row.description,
    })
    setModalOpen(true)
  }

  const applyPreset = (kind: 'swr' | 'harbor' | 'dockerhub') => {
    if (kind === 'swr') {
      form.setFieldsValue({
        name: form.getFieldValue('name') || 'huawei-swr-cn-north-4',
        server: 'swr.cn-north-4.myhuaweicloud.com',
        prefix: 'swr.cn-north-4.myhuaweicloud.com/',
        description: '华为云 SWR 镜像仓库（北京四）',
      })
    } else if (kind === 'harbor') {
      form.setFieldsValue({
        name: form.getFieldValue('name') || 'company-harbor',
        server: 'harbor.example.com',
        prefix: 'harbor.example.com',
        description: '内部 Harbor 镜像仓库',
      })
    } else {
      form.setFieldsValue({
        name: form.getFieldValue('name') || 'docker-hub',
        server: 'registry-1.docker.io',
        prefix: 'docker.io',
        description: 'Docker Hub',
      })
    }
  }

  const handleSave = async () => {
    let values: RegistryFormValues
    try {
      values = await form.validateFields()
    } catch {
      return
    }
    setSaving(true)
    try {
      const payload = {
        name: values.name.trim(),
        server: values.server.trim(),
        prefix: values.prefix?.trim() || undefined,
        username: values.username?.trim() || '',
        password: values.password ? values.password : undefined,
        description: values.description?.trim() || '',
      }
      if (editing) {
        await updateRegistry(editing.id, payload)
        messageApi.success('镜像仓库已更新')
      } else {
        await createRegistry(payload)
        messageApi.success('镜像仓库已添加')
      }
      setModalOpen(false)
      await load()
    } catch (err) {
      notifyError(messageApi, err, editing ? '更新镜像仓库失败' : '添加镜像仓库失败')
    } finally {
      setSaving(false)
    }
  }

  const handleTest = async (row: ContainerRegistryView) => {
    setTestingId(row.id)
    try {
      const res = await testRegistry(row.id)
      setTestResults((prev) => ({ ...prev, [row.id]: res.data }))
      if (res.data.ok) {
        messageApi.success(res.data.message)
      } else {
        messageApi.error(res.data.message)
      }
    } catch (err) {
      notifyError(messageApi, err, '连通性测试失败')
    } finally {
      setTestingId(null)
    }
  }

  const handleDelete = async (id: string) => {
    try {
      await deleteRegistry(id)
      messageApi.success('镜像仓库已删除')
      await load()
    } catch (err) {
      notifyError(messageApi, err, '删除镜像仓库失败')
    }
  }

  const columns: TableProps<ContainerRegistryView>['columns'] = [
    {
      title: '名称',
      dataIndex: 'name',
      width: 180,
      render: (name: string, row) => (
        <div>
          <div style={{ fontWeight: 600 }}>{name}</div>
          {row.description && (
            <div style={{ fontSize: 12, color: '#6b7280' }}>{row.description}</div>
          )}
        </div>
      ),
    },
    {
      title: '仓库地址（Server）',
      dataIndex: 'server',
      render: (v: string) => <Typography.Text code>{v}</Typography.Text>,
    },
    {
      title: '镜像匹配前缀',
      dataIndex: 'prefix',
      render: (v: string) => <Typography.Text code>{v}</Typography.Text>,
    },
    {
      title: '认证账号',
      key: 'auth',
      width: 200,
      render: (_, row) => (
        <Space size={6}>
          <span>{row.username || '匿名'}</span>
          {row.has_secret ? <Tag color="green">已配置密钥</Tag> : <Tag>无密钥</Tag>}
        </Space>
      ),
    },
    {
      title: '连通状态',
      key: 'test',
      width: 220,
      render: (_, row) => {
        const res = testResults[row.id]
        if (!res) return <Typography.Text type="secondary">未测试</Typography.Text>
        return (
          <Tag color={res.ok ? 'success' : 'error'} title={res.message}>
            {res.ok ? '连通正常' : res.message}
          </Tag>
        )
      },
    },
    {
      title: '操作',
      key: 'actions',
      width: 200,
      render: (_, row) => (
        <Space size={4}>
          <Button
            size="small"
            loading={testingId === row.id}
            onClick={() => void handleTest(row)}
          >
            测试
          </Button>
          <Button size="small" onClick={() => openEdit(row)}>
            编辑
          </Button>
          <Popconfirm
            title={`删除镜像仓库 ${row.name}？`}
            onConfirm={() => void handleDelete(row.id)}
          >
            <Button size="small" danger>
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
          alignItems: 'flex-start',
          gap: 16,
          flexWrap: 'wrap',
          marginBottom: 16,
        }}
      >
        <div>
          <h1 style={{ margin: 0, fontSize: 20, fontWeight: 600 }}>镜像仓库</h1>
          <div style={{ marginTop: 6, color: '#6b7280', fontSize: 13 }}>
            对接外部 OCI 镜像仓库（如华为云 SWR、Harbor）。opsx 不自建镜像仓库，部署 Compose 应用时按镜像前缀自动匹配凭证。
          </div>
        </div>
        <Space>
          <Button onClick={() => void load()} loading={loading}>
            刷新
          </Button>
          <Button type="primary" onClick={openCreate}>
            + 添加镜像仓库
          </Button>
        </Space>
      </div>

      <Alert
        type="info"
        showIcon
        style={{ marginBottom: 16 }}
        message="安全机制"
        description="仓库访问密钥经控制面主密钥加密落盘、只写不回显；Agent 执行 docker.pull 时仅在临时隔离目录（0700）完成登录并拉取，结束后立即销毁，不在主机残留明文 ~/.docker/config.json。"
      />

      <Table<ContainerRegistryView>
        rowKey="id"
        loading={loading}
        columns={columns}
        dataSource={rows}
        pagination={false}
        scroll={{ x: 960, y: TABLE_SCROLL_Y }}
      />

      <Modal
        title={editing ? `编辑镜像仓库：${editing.name}` : '添加外部镜像仓库'}
        open={modalOpen}
        width={600}
        onCancel={() => setModalOpen(false)}
        onOk={() => void handleSave()}
        confirmLoading={saving}
        okText={editing ? '保存' : '添加'}
        destroyOnClose
      >
        {!editing && (
          <Space style={{ marginBottom: 12 }} wrap>
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
              快速填充模板：
            </Typography.Text>
            <Button size="small" onClick={() => applyPreset('swr')}>
              华为云 SWR
            </Button>
            <Button size="small" onClick={() => applyPreset('harbor')}>
              私有 Harbor
            </Button>
            <Button size="small" onClick={() => applyPreset('dockerhub')}>
              Docker Hub
            </Button>
          </Space>
        )}
        <Form form={form} layout="vertical">
          <Form.Item
            name="name"
            label="名称"
            rules={[{ required: true, whitespace: true, message: '请输入唯一名称' }]}
          >
            <Input placeholder="例如 huawei-swr-cn-north-4" />
          </Form.Item>
          <Form.Item
            name="server"
            label="仓库域名（Server）"
            rules={[{ required: true, whitespace: true, message: '请输入仓库域名' }]}
            extra="仅填 host[:port]，例如 swr.cn-north-4.myhuaweicloud.com"
          >
            <Input placeholder="swr.cn-north-4.myhuaweicloud.com" />
          </Form.Item>
          <Form.Item
            name="prefix"
            label="镜像匹配前缀（可选，默认同仓库域名）"
            extra="按最长前缀匹配，例如 swr.cn-north-4.myhuaweicloud.com/myorg 可为不同组织配置不同凭证"
          >
            <Input placeholder="swr.cn-north-4.myhuaweicloud.com/myorg" />
          </Form.Item>
          <Form.Item
            name="username"
            label="登录用户名"
            extra="华为云 SWR 长期有效登录指令中的 -u 参数，例如 cn-north-4@<AK>"
          >
            <Input placeholder="cn-north-4@..." />
          </Form.Item>
          <Form.Item
            name="password"
            label={editing ? '访问密钥 / 密码（留空保持不变）' : '访问密钥 / 密码'}
            extra="华为云 SWR 长期有效登录指令中的 -p 参数（或只读 IAM 凭证）"
          >
            <Input.Password placeholder={editing ? '留空表示不修改已保存的密钥' : '输入访问密钥或密码'} />
          </Form.Item>
          <Form.Item name="description" label="备注说明">
            <Input placeholder="例如：公司生产环境 SWR 镜像仓库（只读拉取）" />
          </Form.Item>
        </Form>
      </Modal>
    </div>
  )
}
