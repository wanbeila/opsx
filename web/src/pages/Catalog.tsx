import { useCallback, useEffect, useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import {
  Alert,
  Badge,
  Button,
  Card,
  Checkbox,
  Col,
  Collapse,
  Divider,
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
  Switch,
  Table,
  Tabs,
  Tag,
  Tooltip,
  Typography,
  Upload,
  message,
} from 'antd'
import type { TableProps, UploadProps } from 'antd'
import { MoreHorizontal } from 'lucide-react'
import {
  createAPIToken,
  createStoreSubmission,
  deletePackage,
  exportOfflineStoreBundle,
  importOfflineStoreBundle,
  listCatalog,
  listStoreSubmissions,
  notifyError,
  type CatalogInstalledNode,
  type CatalogItem,
  type OfflineImportResult,
  type RuntimeReadiness,
  type StoreSubmissionView,
} from '../api/client'
import DeployPackageModal from '../components/DeployPackageModal'
import EditCatalogAppModal from '../components/EditCatalogAppModal'
import StoreReviewDrawer from '../components/StoreReviewDrawer'
import { TABLE_SCROLL_Y } from '../layout'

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
  unsigned: { label: '已审核', color: 'default' },
}

const SUBMISSION_STATUS: Record<string, { label: string; color: string }> = {
  pending_review: { label: '待审核', color: 'processing' },
  approved: { label: '已上架', color: 'success' },
  rejected: { label: '已驳回', color: 'error' },
}

const INSTALLED_STATUS_LABELS: Record<string, string> = {
  running: '运行中',
  deploying: '部署中',
  pushed: '已推送包',
  failed: '失败',
  rolled_back: '已回滚',
  unknown: '待核实',
  pending: '等待中',
}

function parseVersionSegments(ver: string): number[] {
  const clean = ver.trim().replace(/^v/i, '').split(/[-+]/)[0] ?? ''
  if (!clean) return []
  return clean.split('.').map((seg) => {
    const n = Number.parseInt(seg, 10)
    return Number.isFinite(n) ? n : 0
  })
}

function compareVersionDesc(a: string, b: string): number {
  const pa = parseVersionSegments(a)
  const pb = parseVersionSegments(b)
  const len = Math.max(pa.length, pb.length)
  for (let i = 0; i < len; i++) {
    const na = pa[i] ?? 0
    const nb = pb[i] ?? 0
    if (na !== nb) return nb - na
  }
  return b.localeCompare(a)
}

function bumpPatchVersion(ver: string): string {
  const trimmed = ver.trim().replace(/^v/i, '')
  const m = /^(\d+)\.(\d+)\.(\d+)(.*)$/.exec(trimmed)
  if (m) {
    return `${m[1]}.${m[2]}.${Number(m[3]) + 1}`
  }
  const m2 = /^(\d+)\.(\d+)$/.exec(trimmed)
  if (m2) {
    return `${m2[1]}.${m2[2]}.1`
  }
  return trimmed ? `${trimmed}.1` : '1.0.1'
}

function extractSchemaDefaults(params?: Record<string, unknown>): {
  image?: string
  port?: number
  dataDir?: string
} {
  if (!params || typeof params !== 'object') return {}
  const props = (params as { properties?: Record<string, { default?: unknown }> }).properties
  if (!props || typeof props !== 'object') return {}
  const image = typeof props.image?.default === 'string' ? props.image.default : undefined
  const rawPort = props.port?.default ?? props.http_port?.default ?? props.host_port?.default
  const port = typeof rawPort === 'number' && Number.isFinite(rawPort) ? rawPort : undefined
  const dataDir = typeof props.data_dir?.default === 'string' ? props.data_dir.default : undefined
  return { image, port, dataDir }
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
  title?: string
  description?: string
  release_notes?: string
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

async function copySnippet(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text)
    return true
  } catch {
    return false
  }
}

export default function Catalog() {
  const navigate = useNavigate()
  const [messageApi, contextHolder] = message.useMessage()
  const [form] = Form.useForm<CustomAppFormValues>()

  const [activeTab, setActiveTab] = useState('apps')
  const [arch, setArch] = useState('amd64')
  const [category, setCategory] = useState('all')
  const [keyword, setKeyword] = useState('')
  const [onlyInstalled, setOnlyInstalled] = useState(false)
  const [items, setItems] = useState<CatalogItem[]>([])
  const [allExportItems, setAllExportItems] = useState<CatalogItem[]>([])
  const [loading, setLoading] = useState(false)
  const [install, setInstall] = useState<CatalogItem | null>(null)
  const [editPackageId, setEditPackageId] = useState<string | null>(null)
  const [detailApp, setDetailApp] = useState<CatalogItem | null>(null)
  const [selectedVersionByApp, setSelectedVersionByApp] = useState<Record<string, string>>({})
  const [openMenuApp, setOpenMenuApp] = useState<string | null>(null)

  useEffect(() => {
    if (!openMenuApp) return
    const onPointerDown = (ev: MouseEvent) => {
      const target = ev.target as HTMLElement | null
      if (target?.closest('[data-opsx-card-menu]')) return
      setOpenMenuApp(null)
    }
    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === 'Escape') setOpenMenuApp(null)
    }
    document.addEventListener('mousedown', onPointerDown)
    document.addEventListener('keydown', onKeyDown)
    return () => {
      document.removeEventListener('mousedown', onPointerDown)
      document.removeEventListener('keydown', onKeyDown)
    }
  }, [openMenuApp])

  const [submissions, setSubmissions] = useState<StoreSubmissionView[]>([])
  const [subFilter, setSubFilter] = useState<string>('pending_review')
  const [subLoading, setSubLoading] = useState(false)
  const [reviewId, setReviewId] = useState<string | null>(null)

  const [createOpen, setCreateOpen] = useState(false)
  const [submitModalTitle, setSubmitModalTitle] = useState('提交 Docker Compose 应用进入人工审核')
  const [creating, setCreating] = useState(false)

  const [tokenName, setTokenName] = useState('team-app-publisher')
  const [mintingToken, setMintingToken] = useState(false)
  const [mintedToken, setMintedToken] = useState('')

  const [exportArch, setExportArch] = useState('amd64')
  const [exportSelected, setExportSelected] = useState<string[]>([])
  const [exportIncludeImages, setExportIncludeImages] = useState(true)
  const [exportIncludeOpsx, setExportIncludeOpsx] = useState(false)
  const [exporting, setExporting] = useState(false)
  const [importing, setImporting] = useState(false)
  const [lastImport, setLastImport] = useState<OfflineImportResult | null>(null)

  const refresh = useCallback(
    async (nextArch = arch) => {
      setLoading(true)
      try {
        const [res, allRes] = await Promise.all([
          listCatalog(nextArch),
          nextArch === 'all' ? Promise.resolve(null) : listCatalog('all'),
        ])
        const nextItems = res.data.catalog ?? []
        setItems(nextItems)
        setAllExportItems(allRes ? (allRes.data.catalog ?? []) : nextItems)
      } catch (err) {
        notifyError(messageApi, err, '加载应用商店失败')
      } finally {
        setLoading(false)
      }
    },
    [arch, messageApi],
  )

  const refreshSubmissions = useCallback(async () => {
    setSubLoading(true)
    try {
      const res = await listStoreSubmissions()
      setSubmissions(res.data.submissions ?? [])
    } catch {
      setSubmissions([])
    } finally {
      setSubLoading(false)
    }
  }, [])

  useEffect(() => {
    void refresh('amd64')
    void refreshSubmissions()
  }, [refresh, refreshSubmissions])

  const pendingCount = useMemo(
    () => submissions.filter((s) => s.status === 'pending_review').length,
    [submissions],
  )

  const totalAppCount = useMemo(() => new Set(items.map((i) => i.name)).size, [items])

  const filteredApps = useMemo(() => {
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

  const groupedApps = useMemo(() => {
    const byName = new Map<string, CatalogItem[]>()
    for (const item of filteredApps) {
      const list = byName.get(item.name)
      if (list) list.push(item)
      else byName.set(item.name, [item])
    }
    const groups = Array.from(byName.entries()).map(([name, versions]) => {
      const sorted = [...versions].sort((a, b) => compareVersionDesc(a.version, b.version))
      const installedNodes: CatalogInstalledNode[] = sorted[0]?.installed_nodes ?? []
      return { name, versions: sorted, installedNodes }
    })
    return onlyInstalled ? groups.filter((g) => g.installedNodes.length > 0) : groups
  }, [filteredApps, onlyInstalled])

  const filteredSubmissions = useMemo(() => {
    if (subFilter === 'all') return submissions
    return submissions.filter((s) => s.status === subFilter)
  }, [submissions, subFilter])

  const openSubmitApp = () => {
    setSubmitModalTitle('提交 Docker Compose 应用进入人工审核')
    form.setFieldsValue({
      name: '',
      version: '1.0.0',
      title: '',
      description: '',
      release_notes: '',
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

  const openNewVersion = (base: CatalogItem) => {
    const defaults = extractSchemaDefaults(base.params)
    const suggestedVer = bumpPatchVersion(base.version)
    let suggestedImage = defaults.image ?? ''
    if (suggestedImage && base.version && suggestedImage.endsWith(`:${base.version}`)) {
      suggestedImage = `${suggestedImage.slice(0, -base.version.length)}${suggestedVer}`
    }
    const validCategories = new Set(['app', 'web', 'database', 'cache'])
    setSubmitModalTitle(`发布新版本：${base.title || base.name}（基于 v${base.version}）`)
    form.setFieldsValue({
      name: base.name,
      version: suggestedVer,
      title: base.title || '',
      description: base.description || '',
      release_notes: '',
      image: suggestedImage,
      category: base.category && validCategories.has(base.category) ? base.category : 'app',
      platforms: base.platforms && base.platforms.length > 0 ? base.platforms : ['linux/amd64', 'linux/arm64'],
      host_port: defaults.port,
      container_port: defaults.port,
      data_dir: defaults.dataDir || '',
      container_data: '',
      env_text: '',
      compose_yaml: '',
    })
    setCreateOpen(true)
  }

  const handleSubmitApp = async () => {
    let values: CustomAppFormValues
    try {
      values = await form.validateFields()
    } catch {
      return
    }
    setCreating(true)
    try {
      const res = await createStoreSubmission({
        name: values.name.trim(),
        version: values.version.trim(),
        title: values.title?.trim() || undefined,
        description: values.description?.trim() || undefined,
        release_notes: values.release_notes?.trim() || undefined,
        image: values.image.trim(),
        category: values.category,
        platforms: values.platforms,
        host_port: values.host_port || undefined,
        container_port: values.container_port || undefined,
        data_dir: values.data_dir?.trim() || undefined,
        container_data: values.container_data?.trim() || undefined,
        env: parseEnvText(values.env_text),
        compose_yaml: values.compose_yaml?.trim() || undefined,
        source: 'web',
      })
      messageApi.success(`已提交 ${res.data.submission.package_id} 进入人工审核队列`)
      setCreateOpen(false)
      setActiveTab('review')
      setSubFilter('pending_review')
      await refreshSubmissions()
    } catch (err) {
      notifyError(messageApi, err, '提交应用失败')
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

  const handleMintSubmitToken = async () => {
    const cleanName = tokenName.trim()
    if (!cleanName) {
      messageApi.warning('请输入 Token 名称')
      return
    }
    setMintingToken(true)
    try {
      const exp = new Date(Date.now() + 90 * 24 * 3600 * 1000).toISOString()
      const res = await createAPIToken({
        name: cleanName,
        scope: 'store.submit',
        expires_at: exp,
      })
      setMintedToken(res.data.token)
      messageApi.success('已签发 90 天有效的 store.submit 提交令牌（请妥善保存，离开页面不再显示）')
    } catch (err) {
      notifyError(messageApi, err, '签发提交令牌失败')
    } finally {
      setMintingToken(false)
    }
  }

  const supportsExportArch = useCallback(
    (it: CatalogItem, targetArch: string) => {
      if (!it.platforms || it.platforms.length === 0) return true
      return it.platforms.includes(`linux/${targetArch}`) || it.platforms.includes(targetArch)
    },
    [],
  )

  const compatibleExportItems = useMemo(
    () => allExportItems.filter((it) => supportsExportArch(it, exportArch)),
    [allExportItems, exportArch, supportsExportArch],
  )

  const handleExportArchChange = (nextArch: string) => {
    setExportArch(nextArch)
    setExportSelected((prev) =>
      prev.filter((id) => {
        const found = allExportItems.find((i) => i.package_id === id)
        return found ? supportsExportArch(found, nextArch) : false
      }),
    )
  }

  const handleExportOffline = async () => {
    if (exportSelected.length === 0) {
      messageApi.warning('请至少勾选一个要导出的应用')
      return
    }
    setExporting(true)
    try {
      const { blob, filename, packagesCount, artifactsCount } = await exportOfflineStoreBundle({
        package_ids: exportSelected,
        arch: exportArch,
        include_images: exportIncludeImages,
        include_opsx_binaries: exportIncludeOpsx,
      })
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = filename
      document.body.appendChild(a)
      a.click()
      a.remove()
      URL.revokeObjectURL(url)
      messageApi.success(
        `离线包 ${filename} 导出成功（包含 ${packagesCount} 个应用、${artifactsCount} 个制品/镜像）`,
      )
    } catch (err) {
      notifyError(messageApi, err, '导出离线包失败')
    } finally {
      setExporting(false)
    }
  }

  const offlineUploadProps: UploadProps = {
    name: 'file',
    multiple: false,
    showUploadList: false,
    accept: '.gz,.tar.gz',
    disabled: importing,
    customRequest: async ({ file, onSuccess, onError }) => {
      setImporting(true)
      try {
        const res = await importOfflineStoreBundle(file as File)
        setLastImport(res.data)
        messageApi.success(
          `导入成功：${res.data.imported_packages.length} 个应用已上架，新增 ${res.data.imported_artifacts} 个离线制品`,
        )
        await refresh(arch)
        onSuccess?.(res.data)
      } catch (err) {
        notifyError(messageApi, err, '导入离线包失败')
        onError?.(err as Error)
      } finally {
        setImporting(false)
      }
    },
  }

  const origin = window.location.origin
  const tokenDisplay = mintedToken || '<YOUR_STORE_SUBMIT_TOKEN>'
  const mcpSnippet = JSON.stringify(
    {
      mcpServers: {
        'opsx-store': {
          type: 'http',
          url: `${origin}/mcp`,
          headers: {
            Authorization: `Bearer ${tokenDisplay}`,
          },
        },
      },
    },
    null,
    2,
  )
  const cliSnippet = `export OPSX_SERVER="${origin}"
export OPSX_STORE_TOKEN="${tokenDisplay}"

# 方式 A：CI 快捷提交 Docker 镜像应用（进入人工审核队列）
opsx store submit \\
  --name order-api \\
  --version 1.0.0 \\
  --title "订单服务" \\
  --image swr.cn-north-4.myhuaweicloud.com/myorg/order-api:1.0.0 \\
  --host-port 18080 --container-port 8080 \\
  --notes "CI 自动发版"

# 方式 B：从代码仓库目录提交完整 package.yaml + templates/
opsx store submit --dir ./opsx --notes "发布 v1.0.0"

# 查询审核进度与驳回意见
opsx store status`

  const submissionColumns: TableProps<StoreSubmissionView>['columns'] = [
    {
      title: '应用 / 版本',
      key: 'app',
      render: (_, row) => (
        <div>
          <Space size={6}>
            <Typography.Text strong>{row.title || row.name}</Typography.Text>
            <Tag style={{ margin: 0 }}>v{row.version}</Tag>
          </Space>
          <div style={{ fontSize: 12, color: '#6b7280', fontFamily: 'monospace' }}>{row.package_id}</div>
        </div>
      ),
    },
    {
      title: '状态',
      dataIndex: 'status',
      width: 110,
      render: (st: string) => {
        const meta = SUBMISSION_STATUS[st] ?? { label: st, color: 'default' }
        return <Tag color={meta.color}>{meta.label}</Tag>
      },
    },
    {
      title: '机审结果',
      key: 'lint',
      width: 140,
      render: (_, row) => {
        const warns = (row.lint_report ?? []).filter((f) => f.level === 'warn').length
        return warns > 0 ? (
          <Tag color="warning">{warns} 项安全提醒</Tag>
        ) : (
          <Tag color="success">全部通过</Tag>
        )
      },
    },
    {
      title: '来源 / 提交人',
      key: 'src',
      width: 200,
      render: (_, row) => (
        <Space size={6}>
          <Tag color={row.source === 'mcp' ? 'purple' : row.source === 'cli' ? 'blue' : 'default'}>
            {row.source.toUpperCase()}
          </Tag>
          <span style={{ fontSize: 12 }}>{row.submitted_by}</span>
        </Space>
      ),
    },
    {
      title: '提交时间',
      dataIndex: 'created_at',
      width: 170,
      render: (v: string) => new Date(v).toLocaleString('zh-CN', { hour12: false }),
    },
    {
      title: '操作',
      key: 'actions',
      width: 120,
      render: (_, row) => (
        <Button
          size="small"
          type={row.status === 'pending_review' ? 'primary' : 'default'}
          onClick={() => setReviewId(row.id)}
        >
          {row.status === 'pending_review' ? '审核' : '查看详情'}
        </Button>
      ),
    },
  ]

  return (
    <div>
      {contextHolder}
      <Tabs
        activeKey={activeTab}
        onChange={setActiveTab}
        tabBarExtraContent={
          <Space size={8}>
            <Button size="small" onClick={() => navigate('/registries')}>
              镜像仓库
            </Button>
            <Button size="small" type="primary" onClick={openSubmitApp}>
              提交应用
            </Button>
            <Button
              size="small"
              onClick={() => {
                void refresh(arch)
                void refreshSubmissions()
              }}
              loading={loading || subLoading}
            >
              刷新
            </Button>
          </Space>
        }
        items={[
          {
            key: 'apps',
            label:
              totalAppCount === items.length
                ? `已上架应用（${totalAppCount}）`
                : `已上架应用（${totalAppCount} 应用 · ${items.length} 版本）`,
            children: (
              <>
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
                  <Space wrap size={10}>
                    <Space size={6} style={{ paddingInline: 4 }}>
                      <Switch size="small" checked={onlyInstalled} onChange={setOnlyInstalled} />
                      <span style={{ fontSize: 13, color: '#52525b' }}>仅看已安装</span>
                    </Space>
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
                ) : groupedApps.length === 0 ? (
                  <Empty description="当前筛选条件下暂无应用" style={{ padding: '48px 0' }}>
                    <Button type="primary" onClick={openSubmitApp}>
                      提交新应用
                    </Button>
                  </Empty>
                ) : (
                  <Row gutter={[16, 16]}>
                    {groupedApps.map((group) => {
                      const selectedId = selectedVersionByApp[group.name]
                      const item =
                        group.versions.find((v) => v.package_id === selectedId) ?? group.versions[0]
                      const cat = CATEGORY_LABELS[item.category || 'app'] ?? CATEGORY_LABELS.app
                      const trust = TRUST_LABELS[item.trust || 'unsigned'] ?? TRUST_LABELS.unsigned
                      const anyReady =
                        !item.runtime_status ||
                        Object.values(item.runtime_status).some((s) => s.ready)
                      const uniqueInstalledHosts = new Set(group.installedNodes.map((n) => n.node_id)).size
                      const menuOpen = openMenuApp === group.name
                      const onMoreAction = (key: 'readme' | 'edit' | 'new_version' | 'delete') => {
                        setOpenMenuApp(null)
                        if (key === 'readme') setDetailApp(item)
                        if (key === 'edit') setEditPackageId(item.package_id)
                        if (key === 'new_version') openNewVersion(item)
                        if (key === 'delete') {
                          const hasRunning = group.installedNodes.some(
                            (n) => n.package_id === item.package_id,
                          )
                          Modal.confirm({
                            title: `下架并删除 ${item.title || item.name} v${item.version}？`,
                            content: hasRunning
                              ? '注意：当前仍有节点运行此版本，删除仅从应用商店移除安装包，不会影响已运行的容器。'
                              : '删除后该版本将从应用商店移除，可在审核队列或重新提交上架。',
                            okText: '确认删除',
                            okButtonProps: { danger: true },
                            cancelText: '取消',
                            onOk: async () => {
                              try {
                                await deletePackage(item.package_id)
                                messageApi.success(`已删除版本 v${item.version}`)
                                await refresh(arch)
                              } catch (err) {
                                notifyError(messageApi, err, '删除版本失败')
                              }
                            },
                          })
                        }
                      }
                      return (
                        <Col xs={24} md={12} xl={8} key={group.name}>
                          <Card
                            className="opsx-app-card"
                            styles={{ body: { flex: 1, display: 'flex', flexDirection: 'column', gap: 12 } }}
                          >
                            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 10 }}>
                              <div style={{ minWidth: 0, flex: 1 }}>
                                <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                                  <Typography.Text strong style={{ fontSize: 16, color: 'var(--text-1)' }}>
                                    {item.title || item.name}
                                  </Typography.Text>
                                  {group.versions.length > 1 ? (
                                    <Select
                                      size="small"
                                      value={item.package_id}
                                      style={{ minWidth: 108 }}
                                      popupMatchSelectWidth={false}
                                      onChange={(pkgId) =>
                                        setSelectedVersionByApp((prev) => ({
                                          ...prev,
                                          [group.name]: pkgId,
                                        }))
                                      }
                                      options={group.versions.map((v, idx) => ({
                                        value: v.package_id,
                                        label: idx === 0 ? `v${v.version} (最新)` : `v${v.version}`,
                                      }))}
                                    />
                                  ) : (
                                    <span style={{ fontSize: 12, color: 'var(--text-3)', fontFamily: 'var(--mono)' }}>
                                      v{item.version}
                                    </span>
                                  )}
                                </div>
                                <div
                                  style={{
                                    fontSize: 12,
                                    color: 'var(--text-3)',
                                    marginTop: 4,
                                    display: 'flex',
                                    alignItems: 'center',
                                    gap: 6,
                                    flexWrap: 'wrap',
                                  }}
                                >
                                  <span style={{ fontFamily: 'var(--mono)' }}>{item.name}</span>
                                  <span>·</span>
                                  <span>{cat.label}</span>
                                  <span>·</span>
                                  <span>{trust.label}</span>
                                  {group.versions.length > 1 && (
                                    <>
                                      <span>·</span>
                                      <span>{group.versions.length} 个版本</span>
                                    </>
                                  )}
                                </div>
                              </div>
                              {uniqueInstalledHosts > 0 && (
                                <Space size={6} wrap>
                                  <Tooltip
                                    title={
                                      <div style={{ fontSize: 12 }}>
                                        {group.installedNodes.map((n) => (
                                          <div key={`${n.node_id}-${n.instance}`}>
                                            {n.hostname || n.node_id.slice(0, 8)} · {n.instance} · v{n.version || '-'}
                                            {n.pending_version ? ` · 待装 v${n.pending_version}` : ''}（
                                            {INSTALLED_STATUS_LABELS[n.status] ?? n.status}）
                                          </div>
                                        ))}
                                      </div>
                                    }
                                  >
                                    <button
                                      type="button"
                                      className="opsx-installed-pill"
                                      onClick={() => navigate('/instances')}
                                    >
                                      <span
                                        className="opsx-status-dot"
                                        style={{ background: 'var(--accent)' }}
                                      />
                                      <span>已装 {uniqueInstalledHosts} 台</span>
                                    </button>
                                  </Tooltip>
                                  {Array.from(new Set(group.installedNodes.map((n) => n.version).filter(Boolean))).map((version) => (
                                    <Tag key={`current-${version}`} color="blue">v{version}</Tag>
                                  ))}
                                  {Array.from(new Set(group.installedNodes.map((n) => n.pending_version).filter((v): v is string => Boolean(v)))).map((version) => (
                                    <Tag key={`pending-${version}`} color="gold">待装 v{version}</Tag>
                                  ))}
                                  {group.installedNodes.some((n) => n.status === 'unknown') ? (
                                    <Tag color="warning">{INSTALLED_STATUS_LABELS.unknown}</Tag>
                                  ) : null}
                                </Space>
                              )}
                            </div>

                            <div
                              className="opsx-app-desc"
                              title={item.description || `应用包 ${item.name}`}
                            >
                              {item.description || `应用包 ${item.name}`}
                            </div>

                            <div
                              style={{
                                display: 'flex',
                                alignItems: 'center',
                                gap: 12,
                                flexWrap: 'wrap',
                                fontSize: 12,
                                color: 'var(--text-2)',
                              }}
                            >
                              {(item.runtimes ?? []).map((rt) => {
                                const status = item.runtime_status?.[rt]
                                const badge = runtimeTagText(rt, status)
                                const dotColor = !status
                                  ? '#64748b'
                                  : !status.ready
                                    ? '#94a3b8'
                                    : status.mode === 'offline'
                                      ? '#16a34a'
                                      : '#2563eb'
                                return (
                                  <span
                                    key={rt}
                                    style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}
                                  >
                                    <span className="opsx-status-dot" style={{ background: dotColor }} />
                                    <span>{badge.text}</span>
                                  </span>
                                )
                              })}
                            </div>

                            <div
                              style={{
                                display: 'flex',
                                justifyContent: 'space-between',
                                alignItems: 'center',
                                paddingTop: 10,
                                marginTop: 'auto',
                                borderTop: '1px solid var(--border-soft)',
                                gap: 8,
                              }}
                            >
                              <span style={{ fontSize: 12, color: 'var(--text-3)' }}>
                                {(item.platforms ?? []).map((p) => p.replace('linux/', '')).join(' / ') || '通用'}
                              </span>
                              <Space size={6}>
                                <div style={{ position: 'relative' }} data-opsx-card-menu>
                                  <Button
                                    size="small"
                                    aria-label="更多操作"
                                    aria-expanded={menuOpen}
                                    title="更多操作"
                                    style={{ paddingInline: 6, display: 'inline-flex', alignItems: 'center' }}
                                    onClick={() =>
                                      setOpenMenuApp((prev) => (prev === group.name ? null : group.name))
                                    }
                                  >
                                    <MoreHorizontal size={15} />
                                  </Button>
                                  {menuOpen && (
                                    <div className="opsx-card-menu" role="menu">
                                      {item.readme && (
                                        <button
                                          type="button"
                                          role="menuitem"
                                          className="opsx-card-menu-item"
                                          onClick={() => onMoreAction('readme')}
                                        >
                                          查看说明
                                        </button>
                                      )}
                                      <button
                                        type="button"
                                        role="menuitem"
                                        className="opsx-card-menu-item"
                                        onClick={() => onMoreAction('edit')}
                                      >
                                        编辑配置
                                      </button>
                                      <button
                                        type="button"
                                        role="menuitem"
                                        className="opsx-card-menu-item"
                                        onClick={() => onMoreAction('new_version')}
                                      >
                                        发布新版本
                                      </button>
                                      {item.trust !== 'builtin' && (
                                        <>
                                          <div className="opsx-card-menu-divider" />
                                          <button
                                            type="button"
                                            role="menuitem"
                                            className="opsx-card-menu-item opsx-card-menu-item--danger"
                                            onClick={() => onMoreAction('delete')}
                                          >
                                            下架 v{item.version}
                                          </button>
                                        </>
                                      )}
                                    </div>
                                  )}
                                </div>
                                <Button
                                  type="primary"
                                  size="small"
                                  disabled={!anyReady}
                                  onClick={() => setInstall(item)}
                                >
                                  {uniqueInstalledHosts > 0 ? '安装 / 升级' : '安装'}
                                </Button>
                              </Space>
                            </div>
                          </Card>
                        </Col>
                      )
                    })}
                  </Row>
                )}
              </>
            ),
          },
          {
            key: 'review',
            label: (
              <Space size={6}>
                <span>审核队列</span>
                {pendingCount > 0 && <Badge count={pendingCount} size="small" />}
              </Space>
            ),
            children: (
              <>
                <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 12, flexWrap: 'wrap', gap: 8 }}>
                  <Segmented
                    value={subFilter}
                    onChange={(v) => setSubFilter(String(v))}
                    options={[
                      { value: 'pending_review', label: `待审核（${pendingCount}）` },
                      { value: 'approved', label: '已上架' },
                      { value: 'rejected', label: '已驳回' },
                      { value: 'all', label: '全部记录' },
                    ]}
                  />
                  <Button size="small" onClick={() => void refreshSubmissions()} loading={subLoading}>
                    刷新队列
                  </Button>
                </div>
                <Table<StoreSubmissionView>
                  rowKey="id"
                  loading={subLoading}
                  columns={submissionColumns}
                  dataSource={filteredSubmissions}
                  pagination={{ pageSize: 10, showSizeChanger: false }}
                  scroll={{ x: 860, y: TABLE_SCROLL_Y }}
                />
              </>
            ),
          },
          {
            key: 'mcp',
            label: 'MCP / CI 接入',
            children: (
              <Space direction="vertical" size={16} style={{ width: '100%' }}>
                <Card
                  title="1. 签发提交令牌（store.submit）"
                  size="small"
                >
                  <Space wrap>
                    <Input
                      value={tokenName}
                      onChange={(e) => setTokenName(e.target.value)}
                      placeholder="例如 team-order-mcp"
                      style={{ width: 240 }}
                    />
                    <Button type="primary" loading={mintingToken} onClick={() => void handleMintSubmitToken()}>
                      签发 90 天令牌
                    </Button>
                    <Button onClick={() => navigate('/tokens')}>管理全部 Token</Button>
                  </Space>
                  {mintedToken && (
                    <Alert
                      type="success"
                      style={{ marginTop: 12 }}
                      message="新令牌已签发（仅展示一次，已自动填入下方配置示例）"
                      description={
                        <Space wrap>
                          <Typography.Text code copyable>
                            {mintedToken}
                          </Typography.Text>
                        </Space>
                      }
                    />
                  )}
                </Card>

                <Card
                  title="2. AI Agent 接入（Claude Code / Cursor / Codex / Antigravity MCP 配置）"
                  size="small"
                  extra={
                    <Button
                      size="small"
                      onClick={() =>
                        void copySnippet(mcpSnippet).then((ok) =>
                          ok ? messageApi.success('已复制 MCP 配置') : messageApi.error('复制失败'),
                        )
                      }
                    >
                      复制 JSON
                    </Button>
                  }
                >
                  <Typography.Paragraph type="secondary" style={{ fontSize: 13, marginBottom: 8 }}>
                    内置 MCP 端点：<Typography.Text code>{origin}/mcp</Typography.Text>（Streamable HTTP JSON-RPC 2.0）。
                    暴露 5 个工具：<Typography.Text code>opsx_store_get_spec</Typography.Text>、
                    <Typography.Text code>opsx_store_list_apps</Typography.Text>、
                    <Typography.Text code>opsx_store_validate_submission</Typography.Text>、
                    <Typography.Text code>opsx_store_submit_app</Typography.Text>、
                    <Typography.Text code>opsx_store_get_submission</Typography.Text>。
                  </Typography.Paragraph>
                  <pre
                    style={{
                      margin: 0,
                      padding: 12,
                      background: '#0f172a',
                      color: '#e2e8f0',
                      borderRadius: 8,
                      fontSize: 12,
                      overflowX: 'auto',
                    }}
                  >
                    {mcpSnippet}
                  </pre>
                </Card>

                <Card
                  title="3. CI/CD 流水线接入（opsx store CLI）"
                  size="small"
                  extra={
                    <Button
                      size="small"
                      onClick={() =>
                        void copySnippet(cliSnippet).then((ok) =>
                          ok ? messageApi.success('已复制 CLI 示例') : messageApi.error('复制失败'),
                        )
                      }
                    >
                      复制命令
                    </Button>
                  }
                >
                  <pre
                    style={{
                      margin: 0,
                      padding: 12,
                      background: '#0f172a',
                      color: '#e2e8f0',
                      borderRadius: 8,
                      fontSize: 12,
                      overflowX: 'auto',
                    }}
                  >
                    {cliSnippet}
                  </pre>
                </Card>
              </Space>
            ),
          },
          {
            key: 'offline',
            label: '离线导出 / 导入',
            children: (
              <Row gutter={[16, 16]}>
                  <Col xs={24} lg={13}>
                    <Card
                      title="导出离线应用包"
                      size="small"
                      extra={
                        <Space size={6}>
                          <Button
                            size="small"
                            onClick={() =>
                              setExportSelected(compatibleExportItems.map((i) => i.package_id))
                            }
                          >
                            全选兼容 ({compatibleExportItems.length})
                          </Button>
                          <Button
                            size="small"
                            onClick={() =>
                              setExportSelected(
                                compatibleExportItems
                                  .filter((i) => i.category === 'app')
                                  .map((i) => i.package_id),
                              )
                            }
                          >
                            仅业务应用
                          </Button>
                          <Button size="small" onClick={() => setExportSelected([])}>
                            清空
                          </Button>
                        </Space>
                      }
                    >
                      <Space direction="vertical" size={14} style={{ width: '100%' }}>
                        <Space wrap align="center">
                          <Typography.Text strong>目标运行架构：</Typography.Text>
                          <Segmented
                            value={exportArch}
                            onChange={(v) => handleExportArchChange(String(v))}
                            options={[
                              { value: 'amd64', label: 'linux/amd64' },
                              { value: 'arm64', label: 'linux/arm64' },
                              { value: 'loong64', label: 'linux/loong64' },
                            ]}
                          />
                        </Space>

                        <div
                          style={{
                            maxHeight: 280,
                            overflowY: 'auto',
                            border: '1px solid #f0f0f0',
                            borderRadius: 8,
                            padding: 10,
                          }}
                        >
                          {allExportItems.length === 0 ? (
                            <Empty description="当前没有可导出的应用" />
                          ) : (
                            <Checkbox.Group
                              style={{ width: '100%' }}
                              value={exportSelected}
                              onChange={(vals) => setExportSelected(vals.map(String))}
                            >
                              <Space direction="vertical" style={{ width: '100%' }} size={8}>
                                {allExportItems.map((it) => {
                                  const compat = supportsExportArch(it, exportArch)
                                  return (
                                    <div
                                      key={it.package_id}
                                      style={{
                                        display: 'flex',
                                        justifyContent: 'space-between',
                                        alignItems: 'center',
                                        gap: 8,
                                        padding: '4px 6px',
                                        borderRadius: 6,
                                        opacity: compat ? 1 : 0.5,
                                        background: exportSelected.includes(it.package_id)
                                          ? '#f0f5ff'
                                          : 'transparent',
                                      }}
                                    >
                                      <Checkbox value={it.package_id} disabled={!compat}>
                                        <Space size={6} wrap>
                                          <Typography.Text strong>
                                            {it.title || it.name}
                                          </Typography.Text>
                                          <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                                            v{it.version} ({it.package_id})
                                          </Typography.Text>
                                        </Space>
                                      </Checkbox>
                                      <Space size={4}>
                                        {!compat && (
                                          <Tag color="default" style={{ marginInlineEnd: 0 }}>
                                            不支持 {exportArch}
                                          </Tag>
                                        )}
                                        {it.runtimes.map((rt) => (
                                          <Tag
                                            key={rt}
                                            color={rt === 'compose' ? 'blue' : 'default'}
                                            style={{ marginInlineEnd: 0 }}
                                          >
                                            {rt === 'compose' ? 'Docker' : '原生'}
                                          </Tag>
                                        ))}
                                      </Space>
                                    </div>
                                  )
                                })}
                              </Space>
                            </Checkbox.Group>
                          )}
                        </div>

                        <Space direction="vertical" size={8} style={{ width: '100%' }}>
                          <Space align="center">
                            <Switch
                              checked={exportIncludeImages}
                              onChange={setExportIncludeImages}
                            />
                            <div>
                              <Typography.Text strong>打包关联容器镜像（纯离线部署必选）</Typography.Text>
                              <div>
                                <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                                  自动按所选目标架构从 SWR / Harbor / Docker Hub 拉取镜像并生成离线 tar + artifacts.lock
                                </Typography.Text>
                              </div>
                            </div>
                          </Space>

                          <Space align="center">
                            <Switch
                              checked={exportIncludeOpsx}
                              onChange={setExportIncludeOpsx}
                            />
                            <div>
                              <Typography.Text strong>附带离线版 OPSX 安装器（全新客户机房交付）</Typography.Text>
                              <div>
                                <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                                  输出 opsx-offline-{exportArch}.tar.gz，内含 opsx 二进制 + preload/ 预载应用包 + install-offline.sh
                                </Typography.Text>
                              </div>
                            </div>
                          </Space>
                        </Space>

                        <Button
                          type="primary"
                          size="large"
                          block
                          loading={exporting}
                          disabled={exportSelected.length === 0}
                          onClick={() => void handleExportOffline()}
                        >
                          {exporting
                            ? '正在拉取镜像并打包离线交付包，请稍候…'
                            : `导出并下载离线包（已选 ${exportSelected.length} 个应用）`}
                        </Button>
                      </Space>
                    </Card>
                  </Col>

                  <Col xs={24} lg={11}>
                    <Card title="私有化现场导入离线包" size="small">
                      <Space direction="vertical" size={14} style={{ width: '100%' }}>
                        <Upload.Dragger {...offlineUploadProps}>
                          <p style={{ fontSize: 15, fontWeight: 600, marginBottom: 0 }}>
                            {importing ? '正在校验并导入离线包…' : '点击或拖拽 .opsx-store.tar.gz 到此处'}
                          </p>
                        </Upload.Dragger>

                        {lastImport && (
                          <Alert
                            type="success"
                            showIcon
                            message={`离线包导入完成（架构：linux/${lastImport.bundle_meta.arch}）`}
                            description={
                              <Space direction="vertical" size={6} style={{ width: '100%' }}>
                                <div>
                                  上架应用（{lastImport.imported_packages.length}）：{' '}
                                  {lastImport.imported_packages.map((id) => (
                                    <Tag key={id} color="green">
                                      {id}
                                    </Tag>
                                  ))}
                                </div>
                                <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                                  新增离线制品 {lastImport.imported_artifacts} 个，去重跳过{' '}
                                  {lastImport.skipped_artifacts} 个。
                                </Typography.Text>
                                <Button
                                  size="small"
                                  type="link"
                                  style={{ padding: 0 }}
                                  onClick={() => setActiveTab('apps')}
                                >
                                  前往「已上架应用」查看并部署 →
                                </Button>
                              </Space>
                            }
                          />
                        )}

                        <Divider style={{ margin: '4px 0' }} />
                        <div>
                          <Typography.Text strong style={{ fontSize: 13 }}>
                            离线版 OPSX 开机自动预载（preload/）
                          </Typography.Text>
                          <Typography.Paragraph type="secondary" style={{ fontSize: 12, marginTop: 4, marginBottom: 0 }}>
                            将导出的 <Typography.Text code>.opsx-store.tar.gz</Typography.Text> 直接放入{' '}
                            <Typography.Text code>{'<DataDir>/preload/'}</Typography.Text>{' '}
                            目录后启动 <Typography.Text code>opsx server</Typography.Text>，系统会自动校验并导入全部预载应用（重复重启自动幂等跳过）。
                          </Typography.Paragraph>
                        </div>
                      </Space>
                    </Card>
                  </Col>
                </Row>
            ),
          },
        ]}
      />

      <DeployPackageModal
        packageID={install?.package_id ?? null}
        packageName={install?.name}
        scope={install?.scope}
        initialRuntime={install?.recommended}
        availableRuntimes={install?.runtimes}
        paramsSchema={install?.params}
        runtimeStatus={install?.runtime_status}
        installedNodes={install?.installed_nodes}
        onDeployed={() => void refresh(arch)}
        onInstallDocker={handleInstallDocker}
        onClose={() => setInstall(null)}
      />

      <EditCatalogAppModal
        packageId={editPackageId}
        onClose={() => setEditPackageId(null)}
        onSaved={() => void refresh(arch)}
      />

      <StoreReviewDrawer
        submissionID={reviewId}
        onClose={() => setReviewId(null)}
        onReviewed={() => {
          void refresh(arch)
          void refreshSubmissions()
        }}
      />

      <Modal
        title={detailApp ? `${detailApp.title || detailApp.name} v${detailApp.version}` : '应用说明'}
        open={detailApp !== null}
        footer={[
          <Button
            key="install"
            type="primary"
            onClick={() => {
              const target = detailApp
              setDetailApp(null)
              if (target) setInstall(target)
            }}
          >
            安装此应用
          </Button>,
          <Button key="close" onClick={() => setDetailApp(null)}>
            关闭
          </Button>,
        ]}
        onCancel={() => setDetailApp(null)}
      >
        <pre style={{ whiteSpace: 'pre-wrap', fontFamily: 'inherit', margin: 0 }}>
          {detailApp?.readme || detailApp?.description}
        </pre>
      </Modal>

      <Modal
        title={submitModalTitle}
        open={createOpen}
        width={680}
        onCancel={() => setCreateOpen(false)}
        onOk={() => void handleSubmitApp()}
        confirmLoading={creating}
        okText="提交审核"
        destroyOnClose
      >
        <Form form={form} layout="vertical">
          <Row gutter={12}>
            <Col xs={24} sm={8}>
              <Form.Item
                name="name"
                label="应用标识（英文）"
                rules={[{ required: true, whitespace: true, message: '请输入小写英文标识' }]}
              >
                <Input placeholder="例如 order-api" />
              </Form.Item>
            </Col>
            <Col xs={24} sm={8}>
              <Form.Item
                name="version"
                label="版本号"
                rules={[{ required: true, whitespace: true, message: '请输入版本号' }]}
              >
                <Input placeholder="例如 1.0.0" />
              </Form.Item>
            </Col>
            <Col xs={24} sm={8}>
              <Form.Item name="title" label="中文展示名（可选）">
                <Input placeholder="例如 订单服务" />
              </Form.Item>
            </Col>
          </Row>

          <Form.Item
            name="image"
            label="容器镜像地址（华为云 SWR / Harbor / Docker Hub）"
            rules={[{ required: true, whitespace: true, message: '请填写镜像地址' }]}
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

          <Form.Item name="description" label="应用简介（可选）">
            <Input placeholder="一句话说明这个应用的功能与用途" />
          </Form.Item>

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
                    高级配置（可选：数据卷挂载、环境变量、更新说明、自定义 Compose 模板）
                  </Typography.Text>
                ),
                children: (
                  <div>
                    <Row gutter={12}>
                      <Col xs={12}>
                        <Form.Item name="data_dir" label="宿主机挂载目录">
                          <Input placeholder="例如 /data/order-api" />
                        </Form.Item>
                      </Col>
                      <Col xs={12}>
                        <Form.Item name="container_data" label="容器内挂载路径">
                          <Input placeholder="例如 /app/data" />
                        </Form.Item>
                      </Col>
                    </Row>

                    <Form.Item name="env_text" label="环境变量（每行一条 KEY=VALUE）">
                      <Input.TextArea rows={2} placeholder={'SPRING_PROFILES_ACTIVE=prod\nTZ=Asia/Shanghai'} />
                    </Form.Item>

                    <Form.Item name="release_notes" label="本次版本更新说明">
                      <Input placeholder="例如：新增导出接口、修复内存泄漏" />
                    </Form.Item>

                    <Form.Item
                      name="compose_yaml"
                      label="自定义 docker-compose.yml 模板（留空自动生成）"
                      style={{ marginBottom: 0 }}
                    >
                      <Input.TextArea
                        rows={4}
                        style={{ fontFamily: "'Courier New', monospace", fontSize: 12 }}
                        placeholder="留空则根据上面字段自动生成标准 Compose 编排"
                      />
                    </Form.Item>
                  </div>
                ),
              },
            ]}
          />
        </Form>
      </Modal>
    </div>
  )
}
