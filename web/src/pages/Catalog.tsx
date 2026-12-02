import { useCallback, useEffect, useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import {
  Button,
  Card,
  Col,
  Empty,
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
  Typography,
  message,
} from 'antd'
import {
  createCatalogApp,
  listCatalog,
  notifyError,
  type CatalogItem,
  type RuntimeReadiness,
} from '../api/client'
import DeployPackageModal from '../components/DeployPackageModal'

const CATEGORY_TABS = [
  { value: 'all', label: '全部应用' },
  { value: 'runtime', label: '运行环境' },
  { value: 'database', label: '数据库' },
  { value: 'cache', label: '缓存' },
  { value: 'web', label: '网关与 Web' },
  { value: 'app', label: '业务应用' },
]

const CATEGORY_LABELS: Record<string, { label: string; color: string }> = {
  runtime: { label: '运行环境', color: 'purple' },
  database: { label: '数据库', color: 'blue' },
  cache: { label: '缓存', color: 'volcano' },
  web: { label: '网关与 Web', color: 'cyan' },
  app: { label: '业务应用', color: 'geekblue' },
}

const TRUST_LABELS: Record<string, { label: string; color: string }> = {
  builtin: { label: '内置', color: 'green' },
  signed: { label: '已签名', color: 'blue' },
  unsigned: { label: '自定义', color: 'default' },
}

function runtimeTagText(rt: string, status?: RuntimeReadiness): { text: string; color: string } {
  const base = rt === 'compose' ? 'Docker' : '原生 systemd'
  if (!status) return { text: base, color: rt === 'compose' ? 'blue' : 'default' }
  if (!status.ready) return { text: `${base} · 缺离线包`, color: 'default' }
  if (status.mode === 'offline') return { text: `${base} · 离线就绪`, color: 'green' }
  return { text: `${base} · 在线就绪`, color: 'processing' }
}

interface CustomAppFormValues {
  name: string
  version: string
  image: string
  category: string
  platforms: string[]
  host_port?: number
  container_port?: number
  data_dir?: string
  container_data?: string
  env_text?: string
  compose_yaml?: string
}

function parseEnvText(raw?: string): Record<string, string> | undefined {
  if (!raw || !raw.trim()) return undefined
  const out: Record<string, string> = {}
  for (const line of raw.split('\n')) {
    const s = line.trim()
    if (!s || s.startsWith('#')) continue
    const idx = s.indexOf('=')
    if (idx <= 0) continue
    out[s.slice(0, idx).trim()] = s.slice(idx + 1).trim()
  }
  return Object.keys(out).length > 0 ? out : undefined
}

export default function Catalog() {
  const navigate = useNavigate()
  const [messageApi, contextHolder] = message.useMessage()
  const [form] = Form.useForm<CustomAppFormValues>()

  const [arch, setArch] = useState('amd64')
  const [category, setCategory] = useState('all')
  const [keyword, setKeyword] = useState('')
  const [items, setItems] = useState<CatalogItem[]>([])
  const [loading, setLoading] = useState(false)
  const [install, setInstall] = useState<CatalogItem | null>(null)
  const [createOpen, setCreateOpen] = useState(false)
  const [creating, setCreating] = useState(false)

  const refresh = useCallback(
    async (nextArch = arch) => {
      setLoading(true)
      try {
        const res = await listCatalog(nextArch)
        setItems(res.data.catalog ?? [])
      } catch (err) {
        notifyError(messageApi, err, '加载应用商店失败')
      } finally {
        setLoading(false)
      }
    },
    [arch, messageApi],
  )

  useEffect(() => {
    void refresh('amd64')
  }, [refresh])

  const filtered = useMemo(() => {
    const q = keyword.trim().toLowerCase()
    return items.filter((it) => {
      if (category !== 'all' && (it.category || 'app') !== category) return false
      if (!q) return true
      return (
        it.name.toLowerCase().includes(q) ||
        (it.title || '').toLowerCase().includes(q) ||
        (it.description || '').toLowerCase().includes(q)
      )
    })
  }, [items, category, keyword])

  const openCreateApp = () => {
    form.setFieldsValue({
      name: '',
      version: '1.0.0',
      image: '',
      category: 'app',
      platforms: ['linux/amd64', 'linux/arm64'],
      host_port: 8080,
      container_port: 8080,
      data_dir: '',
      container_data: '',
      env_text: '',
      compose_yaml: '',
    })
    setCreateOpen(true)
  }

  const handleCreateApp = async () => {
    let values: CustomAppFormValues
    try {
      values = await form.validateFields()
    } catch {
      return
    }
    setCreating(true)
    try {
      await createCatalogApp({
        name: values.name.trim(),
        version: values.version.trim(),
        image: values.image.trim(),
        category: values.category,
        platforms: values.platforms,
        host_port: values.host_port || undefined,
        container_port: values.container_port || undefined,
        data_dir: values.data_dir?.trim() || undefined,
        container_data: values.container_data?.trim() || undefined,
        env: parseEnvText(values.env_text),
        compose_yaml: values.compose_yaml?.trim() || undefined,
      })
      messageApi.success('应用已添加到应用商店')
      setCreateOpen(false)
      await refresh(arch)
    } catch (err) {
      notifyError(messageApi, err, '创建应用失败')
    } finally {
      setCreating(false)
    }
  }

  const handleInstallDocker = () => {
    const dockerItem = items.find((i) => i.name === 'docker-engine')
    if (dockerItem) {
      setInstall(dockerItem)
    } else {
      setInstall(null)
      messageApi.info('请在「运行环境」分类中选择 Docker 引擎安装')
    }
  }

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
          <h1 style={{ margin: 0, fontSize: 20, fontWeight: 600 }}>应用商店</h1>
          <div style={{ marginTop: 6, color: '#6b7280', fontSize: 13 }}>
            统一管理运行环境、基础组件与团队应用。Docker 应用部署前会自动执行实时环境预检，并按镜像前缀自动匹配外部镜像仓库（如华为云 SWR）凭证。
          </div>
        </div>
        <Space wrap>
          <Button onClick={() => navigate('/registries')}>镜像仓库（SWR）</Button>
          <Button type="primary" onClick={openCreateApp}>
            + 新建 Docker 应用
          </Button>
          <Button onClick={() => void refresh(arch)} loading={loading}>
            刷新
          </Button>
        </Space>
      </div>

      <div
        style={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          gap: 12,
          flexWrap: 'wrap',
          marginBottom: 16,
        }}
      >
        <Segmented
          options={CATEGORY_TABS}
          value={category}
          onChange={(v) => setCategory(String(v))}
        />
        <Space wrap>
          <Input.Search
            allowClear
            placeholder="搜索应用名 / 说明"
            value={keyword}
            onChange={(e) => setKeyword(e.target.value)}
            style={{ width: 220 }}
          />
          <Select
            value={arch}
            style={{ width: 140 }}
            onChange={(value) => {
              setArch(value)
              void refresh(value)
            }}
            options={[
              { value: 'amd64', label: '架构: amd64' },
              { value: 'arm64', label: '架构: arm64' },
              { value: 'loong64', label: '架构: loong64' },
              { value: 'all', label: '全部架构' },
            ]}
          />
        </Space>
      </div>

      {loading && items.length === 0 ? (
        <div style={{ textAlign: 'center', padding: '64px 0' }}>
          <Spin />
        </div>
      ) : filtered.length === 0 ? (
        <Empty description="当前筛选条件下暂无应用" style={{ padding: '48px 0' }}>
          <Button type="primary" onClick={openCreateApp}>
            新建 Docker 应用
          </Button>
        </Empty>
      ) : (
        <Row gutter={[16, 16]}>
          {filtered.map((item) => {
            const cat = CATEGORY_LABELS[item.category || 'app'] ?? CATEGORY_LABELS.app
            const trust = TRUST_LABELS[item.trust || 'unsigned'] ?? TRUST_LABELS.unsigned
            const anyReady =
              !item.runtime_status ||
              Object.values(item.runtime_status).some((s) => s.ready)
            return (
              <Col xs={24} md={12} xl={8} key={item.package_id}>
                <Card
                  hoverable
                  style={{ height: '100%', display: 'flex', flexDirection: 'column', borderRadius: 12 }}
                  styles={{ body: { flex: 1, display: 'flex', flexDirection: 'column', gap: 10 } }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 8 }}>
                    <div>
                      <Space size={6} wrap>
                        <Typography.Text strong style={{ fontSize: 16 }}>
                          {item.title || item.name}
                        </Typography.Text>
                        <Tag style={{ margin: 0 }}>v{item.version}</Tag>
                      </Space>
                      <div style={{ fontSize: 12, color: '#9ca3af', fontFamily: 'monospace', marginTop: 2 }}>
                        {item.name}
                      </div>
                    </div>
                    <Space size={4}>
                      <Tag color={cat.color} style={{ margin: 0 }}>{cat.label}</Tag>
                      <Tag color={trust.color} style={{ margin: 0 }}>{trust.label}</Tag>
                    </Space>
                  </div>

                  <div style={{ fontSize: 13, color: '#4b5563', flex: 1 }}>
                    {item.description || `应用包 ${item.name}`}
                  </div>

                  <Space size={4} wrap>
                    {(item.runtimes ?? []).map((rt) => {
                      const badge = runtimeTagText(rt, item.runtime_status?.[rt])
                      return (
                        <Tag key={rt} color={badge.color} style={{ margin: 0 }}>
                          {badge.text}
                        </Tag>
                      )
                    })}
                  </Space>

                  <div
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'center',
                      paddingTop: 8,
                      borderTop: '1px solid #f3f4f6',
                    }}
                  >
                    <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                      {(item.platforms ?? []).map((p) => p.replace('linux/', '')).join(' / ') || '通用'}
                    </Typography.Text>
                    <Button
                      type="primary"
                      size="small"
                      disabled={!anyReady}
                      onClick={() => setInstall(item)}
                    >
                      安装
                    </Button>
                  </div>
                </Card>
              </Col>
            )
          })}
        </Row>
      )}

      <DeployPackageModal
        packageID={install?.package_id ?? null}
        packageName={install?.name}
        scope={install?.scope}
        initialRuntime={install?.recommended}
        availableRuntimes={install?.runtimes}
        paramsSchema={install?.params}
        runtimeStatus={install?.runtime_status}
        onInstallDocker={handleInstallDocker}
        onClose={() => setInstall(null)}
      />

      <Modal
        title="新建 Docker Compose 应用"
        open={createOpen}
        width={680}
        onCancel={() => setCreateOpen(false)}
        onOk={() => void handleCreateApp()}
        confirmLoading={creating}
        okText="保存到应用商店"
        destroyOnClose
      >
        <Form form={form} layout="vertical">
          <Row gutter={12}>
            <Col xs={24} sm={12}>
              <Form.Item
                name="name"
                label="应用标识（唯一英文名）"
                rules={[{ required: true, whitespace: true, message: '请输入小写英文标识，如 order-api' }]}
              >
                <Input placeholder="例如 order-api" />
              </Form.Item>
            </Col>
            <Col xs={24} sm={12}>
              <Form.Item
                name="version"
                label="版本号"
                rules={[{ required: true, whitespace: true, message: '请输入版本号' }]}
              >
                <Input placeholder="例如 1.0.0" />
              </Form.Item>
            </Col>
          </Row>

          <Form.Item
            name="image"
            label="默认容器镜像地址（支持华为云 SWR / Harbor / Docker Hub）"
            rules={[{ required: true, whitespace: true, message: '请填写镜像地址' }]}
            extra="若镜像来自私有仓库，请先在「镜像仓库」页面添加对应前缀的拉取凭证。"
          >
            <Input placeholder="例如 swr.cn-north-4.myhuaweicloud.com/myorg/order-api:1.0.0" />
          </Form.Item>

          <Row gutter={12}>
            <Col xs={24} sm={12}>
              <Form.Item name="category" label="分类">
                <Select
                  options={[
                    { value: 'app', label: '业务应用' },
                    { value: 'web', label: '网关与 Web' },
                    { value: 'database', label: '数据库' },
                    { value: 'cache', label: '缓存' },
                  ]}
                />
              </Form.Item>
            </Col>
            <Col xs={24} sm={12}>
              <Form.Item name="platforms" label="支持平台架构">
                <Select
                  mode="multiple"
                  options={[
                    { value: 'linux/amd64', label: 'linux/amd64' },
                    { value: 'linux/arm64', label: 'linux/arm64' },
                    { value: 'linux/loong64', label: 'linux/loong64' },
                  ]}
                />
              </Form.Item>
            </Col>
          </Row>

          <Row gutter={12}>
            <Col xs={12}>
              <Form.Item name="host_port" label="默认宿主机端口（可选）">
                <InputNumber min={1} max={65535} style={{ width: '100%' }} placeholder="8080" />
              </Form.Item>
            </Col>
            <Col xs={12}>
              <Form.Item name="container_port" label="容器内部端口（可选）">
                <InputNumber min={1} max={65535} style={{ width: '100%' }} placeholder="8080" />
              </Form.Item>
            </Col>
          </Row>

          <Row gutter={12}>
            <Col xs={12}>
              <Form.Item name="data_dir" label="宿主机挂载目录（可选）">
                <Input placeholder="例如 /data/order-api" />
              </Form.Item>
            </Col>
            <Col xs={12}>
              <Form.Item name="container_data" label="容器内挂载路径（可选）">
                <Input placeholder="例如 /app/data" />
              </Form.Item>
            </Col>
          </Row>

          <Form.Item name="env_text" label="环境变量（可选，每行一条 KEY=VALUE）">
            <Input.TextArea rows={3} placeholder={'SPRING_PROFILES_ACTIVE=prod\nTZ=Asia/Shanghai'} />
          </Form.Item>

          <Form.Item
            name="compose_yaml"
            label="自定义 docker-compose.yml 模板（可选，留空自动生成）"
            extra="支持 Go 模板变量，如 {{ .Params.image }}、{{ .Params.port }}、{{ .Params.data_dir }}。"
          >
            <Input.TextArea
              rows={5}
              style={{ fontFamily: "'Courier New', monospace", fontSize: 12 }}
              placeholder="留空则根据上面的镜像、端口、目录和环境变量自动生成标准 Compose 编排"
            />
          </Form.Item>
        </Form>
      </Modal>
    </div>
  )
}
