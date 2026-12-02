import { useEffect, useState } from 'react'
import {
  Alert,
  Button,
  Col,
  Divider,
  Empty,
  Input,
  Modal,
  Row,
  Select,
  Space,
  Spin,
  Tabs,
  Tag,
  Typography,
  message,
} from 'antd'
import {
  getCatalogApp,
  notifyError,
  updateCatalogApp,
  type CatalogAppDetail,
  type EditablePreflightItem,
} from '../api/client'

interface Props {
  packageId: string | null
  onClose: () => void
  onSaved: () => void
}

const CATEGORY_OPTIONS = [
  { value: 'app', label: '业务应用' },
  { value: 'runtime', label: '运行环境' },
  { value: 'database', label: '数据库' },
  { value: 'cache', label: '缓存' },
  { value: 'web', label: '网关与 Web' },
]

const PREFLIGHT_TYPE_OPTIONS = [
  { value: 'disk_free', label: 'disk_free · 磁盘剩余空间' },
  { value: 'port_free', label: 'port_free · 宿主机端口空闲' },
  { value: 'kernel', label: 'kernel · Linux 内核版本' },
  { value: 'cgroup', label: 'cgroup · Cgroup 模式' },
  { value: 'conflicts', label: 'conflicts · 冲突软件包' },
  { value: 'clock', label: 'clock · 时钟同步检查' },
  { value: 'docker_ready', label: 'docker_ready · Docker 就绪' },
  { value: 'http', label: 'http · HTTP 连通性' },
]

function defaultPreflightItem(type: string): EditablePreflightItem {
  switch (type) {
    case 'disk_free':
      return { type: 'disk_free', path: '/data', min: '5Gi' }
    case 'port_free':
      return { type: 'port_free', port: '{{ .Params.port }}' }
    case 'kernel':
      return { type: 'kernel', constraint: '>=4.18' }
    case 'cgroup':
      return { type: 'cgroup', mode: 'v2_or_v1' }
    case 'conflicts':
      return { type: 'conflicts', packages: [] }
    case 'http':
      return { type: 'http', url: 'http://127.0.0.1:8080/health' }
    default:
      return { type }
  }
}

export default function EditCatalogAppModal({ packageId, onClose, onSaved }: Props) {
  const [messageApi, contextHolder] = message.useMessage()
  const [loading, setLoading] = useState(false)
  const [saving, setSaving] = useState(false)
  const [detail, setDetail] = useState<CatalogAppDetail | null>(null)
  const [activeTab, setActiveTab] = useState('basic')

  // Editable fields
  const [title, setTitle] = useState('')
  const [category, setCategory] = useState('app')
  const [description, setDescription] = useState('')
  const [readme, setReadme] = useState('')
  const [preflight, setPreflight] = useState<EditablePreflightItem[]>([])
  const [manifestYAML, setManifestYAML] = useState('')
  const [rawManifestDirty, setRawManifestDirty] = useState(false)
  const [templates, setTemplates] = useState<Record<string, string>>({})

  useEffect(() => {
    if (!packageId) {
      setDetail(null)
      return
    }
    let cancelled = false
    setLoading(true)
    setActiveTab('basic')
    setRawManifestDirty(false)
    getCatalogApp(packageId)
      .then((res) => {
        if (cancelled) return
        const d = res.data
        setDetail(d)
        setTitle(d.title ?? '')
        setCategory(d.category || 'app')
        setDescription(d.description ?? '')
        setReadme(d.readme ?? '')
        setPreflight(d.preflight ?? [])
        setManifestYAML(d.manifest_yaml ?? '')
        setTemplates(d.templates ?? {})
      })
      .catch((err) => {
        if (!cancelled) notifyError(messageApi, err, '加载应用配置失败')
      })
      .finally(() => {
        if (!cancelled) setLoading(false)
      })
    return () => {
      cancelled = true
    }
  }, [packageId, messageApi])

  function updatePreflightAt(index: number, patch: Partial<EditablePreflightItem>) {
    setPreflight((prev) => prev.map((item, i) => (i === index ? { ...item, ...patch } : item)))
    setRawManifestDirty(false)
  }

  function changePreflightType(index: number, newType: string) {
    setPreflight((prev) => prev.map((item, i) => (i === index ? defaultPreflightItem(newType) : item)))
    setRawManifestDirty(false)
  }

  function removePreflightAt(index: number) {
    setPreflight((prev) => prev.filter((_, i) => i !== index))
    setRawManifestDirty(false)
  }

  function addPreflight() {
    setPreflight((prev) => [...prev, defaultPreflightItem('disk_free')])
    setRawManifestDirty(false)
  }

  async function handleSave() {
    if (!packageId || !detail) return
    setSaving(true)
    try {
      await updateCatalogApp(packageId, {
        title: title.trim() || detail.name,
        category,
        description: description.trim(),
        readme,
        manifest_yaml: rawManifestDirty ? manifestYAML : undefined,
        apply_preflight: !rawManifestDirty,
        preflight: !rawManifestDirty ? preflight : undefined,
        templates,
      })
      messageApi.success('应用配置已保存并立即生效')
      onSaved()
      onClose()
    } catch (err) {
      notifyError(messageApi, err, '保存应用配置失败')
    } finally {
      setSaving(false)
    }
  }

  const templateKeys = Object.keys(templates).sort()

  return (
    <>
      {contextHolder}
      <Modal
        title={
          <Space size={8} wrap>
            <span>编辑应用配置</span>
            {detail && <Tag style={{ margin: 0 }}>{detail.package_id}</Tag>}
            {detail?.signer_key_id === 'local-edit' && (
              <Tag color="gold" style={{ margin: 0 }}>
                本地已修改
              </Tag>
            )}
          </Space>
        }
        open={packageId !== null}
        onCancel={onClose}
        width={820}
        destroyOnClose
        okText="保存修改"
        cancelText="取消"
        confirmLoading={saving}
        okButtonProps={{ disabled: loading || !detail }}
        onOk={() => void handleSave()}
      >
        {loading || !detail ? (
          <div style={{ textAlign: 'center', padding: '48px 0' }}>
            <Spin />
          </div>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            {detail.trust === 'signed' && (
              <Alert
                type="warning"
                showIcon
                message="该应用带有上游 Ed25519 数字签名"
                description="仅修改展示名称/分类/简介/说明文档会保留原有签名；如果修改预检条件、package.yaml 或模板文件，原签名将自动失效并标记为本地修改（unsigned）。"
              />
            )}
            {detail.trust === 'builtin' && (
              <Alert
                type="info"
                showIcon
                message="正在编辑内置应用"
                description="修改将持久化保存在本地数据库中，重启控制面不会被内置默认配置覆盖；修改后的预检条件与模板会在下次部署时立即生效。"
              />
            )}

            <Tabs
              activeKey={activeTab}
              onChange={setActiveTab}
              items={[
                {
                  key: 'basic',
                  label: `基本信息与预检（${preflight.length}）`,
                  children: (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
                      <Row gutter={12}>
                        <Col xs={24} md={14}>
                          <div style={{ fontSize: 12, color: '#4b5563', marginBottom: 4 }}>展示名称</div>
                          <Input
                            value={title}
                            onChange={(e) => setTitle(e.target.value)}
                            placeholder="例如：Docker 引擎"
                          />
                        </Col>
                        <Col xs={24} md={10}>
                          <div style={{ fontSize: 12, color: '#4b5563', marginBottom: 4 }}>应用分类</div>
                          <Select
                            value={category}
                            onChange={setCategory}
                            options={CATEGORY_OPTIONS}
                            style={{ width: '100%' }}
                          />
                        </Col>
                      </Row>

                      <div>
                        <div style={{ fontSize: 12, color: '#4b5563', marginBottom: 4 }}>应用简介</div>
                        <Input
                          value={description}
                          onChange={(e) => setDescription(e.target.value)}
                          placeholder="一句话描述应用用途与配置要点"
                        />
                      </div>

                      <div>
                        <div style={{ fontSize: 12, color: '#4b5563', marginBottom: 4 }}>使用说明（README，可选）</div>
                        <Input.TextArea
                          rows={2}
                          value={readme}
                          onChange={(e) => setReadme(e.target.value)}
                          placeholder="展示在商店卡片「说明」弹窗中的详细文档"
                        />
                      </div>

                      <Divider style={{ margin: '4px 0' }} />

                      <div>
                        <div
                          style={{
                            display: 'flex',
                            justifyContent: 'space-between',
                            alignItems: 'center',
                            marginBottom: 8,
                          }}
                        >
                          <div>
                            <Typography.Text strong>部署前环境预检规则（Preflight）</Typography.Text>
                            <div style={{ fontSize: 12, color: '#6b7280' }}>
                              可直接调低磁盘门槛（如 5Gi / 2Gi）、修改检查路径或增删预检项
                            </div>
                          </div>
                          <Button size="small" onClick={addPreflight}>
                            + 添加预检项
                          </Button>
                        </div>

                        {rawManifestDirty && (
                          <Alert
                            type="info"
                            showIcon
                            style={{ marginBottom: 8 }}
                            message="当前已在「package.yaml 原文」标签页直接编辑，保存时将以 YAML 原文为准；修改下方任意可视化项可切回可视化模式。"
                          />
                        )}

                        {preflight.length === 0 ? (
                          <Empty
                            image={Empty.PRESENTED_IMAGE_SIMPLE}
                            description="当前未配置预检项（部署前仅做基础运行环境检查）"
                            style={{ margin: '12px 0' }}
                          />
                        ) : (
                          <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                            {preflight.map((item, idx) => (
                              <div
                                key={`${item.type}-${idx}`}
                                style={{
                                  display: 'flex',
                                  flexWrap: 'wrap',
                                  alignItems: 'center',
                                  gap: 8,
                                  padding: '8px 10px',
                                  background: '#fafafa',
                                  border: '1px solid #f0f0f0',
                                  borderRadius: 8,
                                }}
                              >
                                <Select
                                  size="small"
                                  value={item.type}
                                  onChange={(v) => changePreflightType(idx, v)}
                                  options={PREFLIGHT_TYPE_OPTIONS}
                                  style={{ width: 205 }}
                                />

                                {item.type === 'disk_free' && (
                                  <>
                                    <Input
                                      size="small"
                                      addonBefore="路径"
                                      value={item.path ?? ''}
                                      onChange={(e) => updatePreflightAt(idx, { path: e.target.value })}
                                      placeholder="{{ .Params.data_dir }}"
                                      style={{ flex: 1, minWidth: 180 }}
                                    />
                                    <Input
                                      size="small"
                                      addonBefore="最小空间"
                                      value={item.min ?? ''}
                                      onChange={(e) => updatePreflightAt(idx, { min: e.target.value })}
                                      placeholder="如 5Gi / 2Gi"
                                      style={{ width: 170 }}
                                    />
                                  </>
                                )}

                                {item.type === 'port_free' && (
                                  <Input
                                    size="small"
                                    addonBefore="端口"
                                    value={item.port ?? ''}
                                    onChange={(e) => updatePreflightAt(idx, { port: e.target.value })}
                                    placeholder="如 8080 或 {{ .Params.port }}"
                                    style={{ flex: 1, minWidth: 200 }}
                                  />
                                )}

                                {item.type === 'kernel' && (
                                  <Input
                                    size="small"
                                    addonBefore="版本约束"
                                    value={item.constraint ?? ''}
                                    onChange={(e) => updatePreflightAt(idx, { constraint: e.target.value })}
                                    placeholder="如 >=4.18"
                                    style={{ flex: 1, minWidth: 180 }}
                                  />
                                )}

                                {item.type === 'cgroup' && (
                                  <Select
                                    size="small"
                                    value={item.mode || 'v2_or_v1'}
                                    onChange={(v) => updatePreflightAt(idx, { mode: v })}
                                    options={[
                                      { value: 'v2_or_v1', label: 'v2_or_v1（兼容 v1/v2）' },
                                      { value: 'v2', label: 'v2（仅 cgroup v2）' },
                                      { value: 'v1', label: 'v1（仅 cgroup v1）' },
                                    ]}
                                    style={{ flex: 1, minWidth: 200 }}
                                  />
                                )}

                                {item.type === 'conflicts' && (
                                  <Select
                                    size="small"
                                    mode="tags"
                                    value={item.packages ?? []}
                                    onChange={(vals) => updatePreflightAt(idx, { packages: vals })}
                                    placeholder="输入冲突包名后回车（如 podman-docker）"
                                    style={{ flex: 1, minWidth: 220 }}
                                  />
                                )}

                                {item.type === 'http' && (
                                  <Input
                                    size="small"
                                    addonBefore="URL"
                                    value={item.url ?? ''}
                                    onChange={(e) => updatePreflightAt(idx, { url: e.target.value })}
                                    placeholder="http://127.0.0.1:8080/health"
                                    style={{ flex: 1, minWidth: 220 }}
                                  />
                                )}

                                {(item.type === 'clock' ||
                                  item.type === 'docker_ready' ||
                                  item.type === 'policy_manage') && (
                                  <Typography.Text type="secondary" style={{ fontSize: 12, flex: 1 }}>
                                    无需额外参数
                                  </Typography.Text>
                                )}

                                <Button size="small" danger type="text" onClick={() => removePreflightAt(idx)}>
                                  删除
                                </Button>
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    </div>
                  ),
                },
                {
                  key: 'manifest',
                  label: 'package.yaml 原文',
                  children: (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                      <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                        高级模式：可直接调整参数默认值（params）、健康检查（health）、预检项（preflight）等；不允许修改 metadata 中的 name/version/revision。
                      </Typography.Text>
                      <Input.TextArea
                        rows={16}
                        value={manifestYAML}
                        onChange={(e) => {
                          setManifestYAML(e.target.value)
                          setRawManifestDirty(true)
                        }}
                        style={{ fontFamily: "'Courier New', monospace", fontSize: 12 }}
                      />
                    </div>
                  ),
                },
                {
                  key: 'templates',
                  label: `部署模板（${templateKeys.length}）`,
                  children:
                    templateKeys.length === 0 ? (
                      <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="该应用不包含模板文件" />
                    ) : (
                      <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
                        {templateKeys.map((key) => (
                          <div key={key}>
                            <div
                              style={{
                                fontSize: 12,
                                fontFamily: 'monospace',
                                color: '#374151',
                                marginBottom: 4,
                                fontWeight: 600,
                              }}
                            >
                              {key}
                            </div>
                            <Input.TextArea
                              rows={Math.min(12, Math.max(4, (templates[key]?.split('\n').length ?? 4) + 1))}
                              value={templates[key] ?? ''}
                              onChange={(e) =>
                                setTemplates((prev) => ({
                                  ...prev,
                                  [key]: e.target.value,
                                }))
                              }
                              style={{ fontFamily: "'Courier New', monospace", fontSize: 12 }}
                            />
                          </div>
                        ))}
                      </div>
                    ),
                },
              ]}
            />
          </div>
        )}
      </Modal>
    </>
  )
}
