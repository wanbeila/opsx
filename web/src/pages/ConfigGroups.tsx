import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import {
  Alert,
  Button,
  Card,
  Drawer,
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
import { useNavigate } from 'react-router-dom'
import { AlertCircle, Info, Plus, RefreshCw, Rocket, Search } from 'lucide-react'
import {
  apiErrorMessage,
  applyConfigGroup,
  createConfigGroup,
  deleteConfigGroup,
  getPackage,
  listConfigGroups,
  listDeployments,
  updateConfigGroup,
  type ConfigGroupView,
  type DeploymentView,
} from '../api/client'
import { asRecord, asStringList, parseYamlMini, yamlField } from '../lib/yamlmini'
import { TABLE_SCROLL_Y } from '../layout'
import { aggregateStatus } from './Instances'

const NAME_RE = /^[A-Za-z0-9_]+$/

function formatTime(iso: string): string {
  if (!iso) return '-'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return '-'
  return d.toLocaleString('zh-CN', { hour12: false })
}

// schemaText renders the stored schema (object or YAML text) as editable
// text; parseSchemaText goes the other way (JSON first, then the YAML
// subset). The API accepts both objects and YAML strings on write.
function schemaText(schema: unknown): string {
  if (typeof schema === 'string') return schema
  if (schema && typeof schema === 'object') return JSON.stringify(schema, null, 2)
  return ''
}

function parseSchemaText(text: string): Record<string, unknown> {
  const t = text.trim()
  if (!t) return {}
  // JSON-looking text must parse as JSON (no silent YAML fallback).
  if (t.startsWith('{')) {
    const r = asRecord(JSON.parse(t))
    if (!r) throw new Error('schema must be a mapping')
    return r
  }
  const r = asRecord(parseYamlMini(t))
  if (!r) throw new Error('schema must be a mapping')
  return r
}

// SchemaField renders one JSON Schema subset property as a form control
// (design: config-groups.html fieldHtml).
function SchemaField({
  name,
  spec,
  required,
  value,
  onChange,
}: {
  name: string
  spec: Record<string, unknown>
  required: boolean
  value: unknown
  onChange: (v: unknown) => void
}) {
  const type = typeof spec.type === 'string' ? spec.type : 'string'
  const title = typeof spec.title === 'string' ? spec.title : name
  const desc = typeof spec.description === 'string' ? spec.description : ''
  const v = value === undefined ? spec.default : value

  let control: ReactNode
  if (type === 'boolean') {
    control = <Switch checked={v === true} onChange={(c) => onChange(c)} />
  } else if (Array.isArray(spec.enum)) {
    control = (
      <Select
        style={{ width: '100%' }}
        value={typeof v === 'string' ? v : undefined}
        onChange={(val) => onChange(val)}
        options={spec.enum.map((o) => ({ value: String(o), label: String(o) }))}
      />
    )
  } else if (type === 'integer' || type === 'number') {
    control = (
      <InputNumber
        style={{ width: '100%', fontFamily: 'var(--mono)' }}
        min={typeof spec.minimum === 'number' ? spec.minimum : undefined}
        max={typeof spec.maximum === 'number' ? spec.maximum : undefined}
        value={typeof v === 'number' ? v : undefined}
        onChange={(n) => onChange(n ?? undefined)}
      />
    )
  } else if (type === 'array' || type === 'object') {
    control = (
      <Typography.Text type="secondary" style={{ fontSize: 12 }}>
        复杂类型请在「Values JSON」标签页编辑。
      </Typography.Text>
    )
  } else {
    control = (
      <Input
        value={v === undefined || v === null ? '' : String(v)}
        onChange={(e) => onChange(e.target.value)}
      />
    )
  }

  return (
    <div style={{ marginBottom: 16 }}>
      <div style={{ marginBottom: 6, fontSize: 13, fontWeight: 500 }}>
        {title}{' '}
        <Typography.Text type="secondary" style={{ fontSize: 12, fontFamily: 'var(--mono)' }}>
          {name}
        </Typography.Text>
        {required && <span style={{ color: '#dc2626' }}> *</span>}
        <Tag style={{ marginLeft: 6 }}>{type}</Tag>
      </div>
      {control}
      {desc && <div style={{ fontSize: 12, color: '#9ca3af', marginTop: 5 }}>{desc}</div>}
    </div>
  )
}

export default function ConfigGroups() {
  const navigate = useNavigate()
  const [groups, setGroups] = useState<ConfigGroupView[]>([])
  const [deployments, setDeployments] = useState<DeploymentView[]>([])
  const [pkgUses, setPkgUses] = useState<Record<string, string[]>>({})
  const fetchedPkgs = useRef<Set<string>>(new Set())
  const [loading, setLoading] = useState(false)
  const [lastRefresh, setLastRefresh] = useState<Date | null>(null)
  const [search, setSearch] = useState('')
  const [busy, setBusy] = useState(false)
  // After an apply (202) keep refreshing so rollout progress is visible.
  const [pollUntil, setPollUntil] = useState(0)

  // Create modal.
  const [createOpen, setCreateOpen] = useState(false)
  const [ncName, setNcName] = useState('')
  const [ncDesc, setNcDesc] = useState('')
  const [ncValues, setNcValues] = useState('{}')
  const [ncSchema, setNcSchema] = useState('')
  const [ncSubmitted, setNcSubmitted] = useState(false)

  // Edit drawer (working copies, design: config-groups.html).
  const [editName, setEditName] = useState<string | null>(null)
  const [edSchemaText, setEdSchemaText] = useState('')
  const [edSchemaInitial, setEdSchemaInitial] = useState('')
  const [edValues, setEdValues] = useState<Record<string, unknown>>({})
  const [edJson, setEdJson] = useState('{}')
  const [jsonDirty, setJsonDirty] = useState(false)
  const [edTab, setEdTab] = useState('form')

  const refresh = useCallback(async (quiet = false) => {
    if (!quiet) setLoading(true)
    try {
      const [g, d] = await Promise.all([listConfigGroups(), listDeployments()])
      setGroups(g.data.config_groups ?? [])
      setDeployments(d.data.deployments ?? [])
      setLastRefresh(new Date())
    } catch (err) {
      if (!quiet) message.error(apiErrorMessage(err, '加载配置组失败'))
    } finally {
      if (!quiet) setLoading(false)
    }
  }, [])

  useEffect(() => {
    void refresh()
  }, [refresh])

  // Resolve package `uses` declarations so reference counts and the
  // affected-deployments panel can be computed client-side.
  useEffect(() => {
    const ids = Array.from(new Set(deployments.map((d) => d.package_id)))
    for (const id of ids) {
      if (fetchedPkgs.current.has(id)) continue
      fetchedPkgs.current.add(id)
      getPackage(id)
        .then((res) => {
          const uses = asStringList(yamlField(res.data.manifest, 'uses'))
          setPkgUses((prev) => ({ ...prev, [id]: uses }))
        })
        .catch(() => {
          setPkgUses((prev) => ({ ...prev, [id]: [] }))
        })
    }
  }, [deployments])

  // Short polling window after an async apply (design: 202 + 任务跟踪).
  useEffect(() => {
    if (!pollUntil) return
    const t = window.setInterval(() => {
      if (Date.now() >= pollUntil) {
        setPollUntil(0)
        return
      }
      void refresh(true)
    }, 3000)
    return () => window.clearInterval(t)
  }, [pollUntil, refresh])

  const trackAsyncAction = () => {
    void refresh()
    setPollUntil(Date.now() + 30_000)
  }

  const refsOf = useCallback(
    (name: string) => deployments.filter((d) => (pkgUses[d.package_id] ?? []).includes(name)),
    [deployments, pkgUses],
  )

  const totalRefs = useMemo(
    () => groups.reduce((sum, g) => sum + refsOf(g.name).length, 0),
    [groups, refsOf],
  )

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase()
    return groups.filter((g) => !q || g.name.toLowerCase().includes(q))
  }, [groups, search])

  const editGroup = editName ? groups.find((g) => g.name === editName) : undefined
  const affected = editName ? refsOf(editName) : []

  const edSchemaObj = useMemo(() => {
    try {
      return parseSchemaText(edSchemaText)
    } catch {
      return null
    }
  }, [edSchemaText])
  const edProperties = asRecord(edSchemaObj?.properties) ?? {}
  const edRequired = asStringList(edSchemaObj?.required)
  const edDesc = typeof edSchemaObj?.description === 'string' ? edSchemaObj.description : ''

  // ---- create ----

  const nameError = (v: string): string => {
    if (!v) return ncSubmitted ? '请输入配置组名称。' : ''
    if (!NAME_RE.test(v)) return '名称仅允许字母、数字、下划线，不能包含连字符或空格。'
    if (groups.some((g) => g.name === v)) return `配置组 ${v} 已存在。`
    return ''
  }

  const openCreate = () => {
    setNcName('')
    setNcDesc('')
    setNcValues('{}')
    setNcSchema('')
    setNcSubmitted(false)
    setCreateOpen(true)
  }

  const doCreate = async () => {
    setNcSubmitted(true)
    const v = ncName.trim()
    if (!v || nameError(v)) return
    let values: Record<string, unknown>
    try {
      const parsed = JSON.parse(ncValues || '{}')
      const r = asRecord(parsed)
      if (!r) {
        message.error('初始 Values 必须是 JSON 对象')
        return
      }
      values = r
    } catch {
      message.error('初始 Values JSON 格式错误')
      return
    }
    let schema: Record<string, unknown>
    try {
      schema = parseSchemaText(ncSchema)
    } catch {
      message.error('Schema 格式错误（支持 JSON 或 YAML）')
      return
    }
    if (ncDesc.trim()) schema.description = ncDesc.trim()
    setBusy(true)
    try {
      await createConfigGroup({ name: v, schema, values })
      message.success(`配置组 ${v} 已创建`)
      setCreateOpen(false)
      void refresh()
    } catch (err) {
      message.error(apiErrorMessage(err, '创建配置组失败'))
    } finally {
      setBusy(false)
    }
  }

  // ---- edit drawer ----

  const openEdit = (g: ConfigGroupView) => {
    const text = schemaText(g.schema)
    setEditName(g.name)
    setEdSchemaText(text)
    setEdSchemaInitial(text)
    setEdValues({ ...(g.values ?? {}) })
    setEdJson(JSON.stringify(g.values ?? {}, null, 2))
    setJsonDirty(false)
    setEdTab('form')
  }

  const setVal = (k: string, v: unknown) => {
    const next = { ...edValues }
    if (v === undefined) delete next[k]
    else next[k] = v
    setEdValues(next)
    setEdJson(JSON.stringify(next, null, 2))
    setJsonDirty(false)
  }

  // Tab switches keep form and JSON in sync (design: switchTab).
  const onTabChange = (tab: string) => {
    if (tab === 'json') {
      setEdJson(JSON.stringify(edValues, null, 2))
      setJsonDirty(false)
    }
    if (tab === 'form' && jsonDirty) {
      try {
        const r = asRecord(JSON.parse(edJson || '{}'))
        if (r) {
          setEdValues(r)
          setJsonDirty(false)
        } else {
          message.error('Values JSON 必须是对象，已保留表单值')
        }
      } catch {
        message.error('Values JSON 格式错误，已保留表单值')
      }
    }
    setEdTab(tab)
  }

  const collectValues = (): Record<string, unknown> | null => {
    if (!jsonDirty) return edValues
    try {
      const r = asRecord(JSON.parse(edJson || '{}'))
      if (!r) {
        message.error('Values 必须是 JSON 对象')
        return null
      }
      return r
    } catch {
      message.error('Values JSON 格式错误')
      return null
    }
  }

  const doSave = async (applyAfter: boolean) => {
    if (!editGroup) return
    const values = collectValues()
    if (!values) return
    // Unchanged schema text is sent back verbatim (object or YAML string,
    // both accepted); edited text must parse.
    let schema: unknown = editGroup.schema ?? {}
    if (edSchemaText !== edSchemaInitial) {
      try {
        schema = parseSchemaText(edSchemaText)
      } catch {
        message.error('Schema 格式错误（支持 JSON 或 YAML）')
        return
      }
    }
    setBusy(true)
    try {
      await updateConfigGroup(editGroup.name, { schema, values })
      if (applyAfter) {
        await applyConfigGroup(editGroup.name)
        message.success(`已提交应用任务，${affected.length} 个部署将重新渲染`)
        setEditName(null)
        trackAsyncAction()
      } else {
        message.success(`配置组 ${editGroup.name} 已保存（未生效，需应用到引用方）`)
        setEdValues(values)
        setEdJson(JSON.stringify(values, null, 2))
        setJsonDirty(false)
        void refresh()
      }
    } catch (err) {
      message.error(apiErrorMessage(err, applyAfter ? '应用到引用方失败' : '保存配置组失败'))
    } finally {
      setBusy(false)
    }
  }

  const doApplyRow = async (g: ConfigGroupView) => {
    try {
      await applyConfigGroup(g.name)
      message.success(`已提交应用任务，${refsOf(g.name).length} 个部署将重新渲染`)
      trackAsyncAction()
    } catch (err) {
      message.error(apiErrorMessage(err, '应用配置组失败'))
    }
  }

  const doDelete = async (g: ConfigGroupView) => {
    try {
      await deleteConfigGroup(g.name)
      message.info(`配置组 ${g.name} 已删除`)
      if (editName === g.name) setEditName(null)
      void refresh()
    } catch (err) {
      message.error(apiErrorMessage(err, '删除配置组失败'))
    }
  }

  // ---- table ----

  const columns: TableProps<ConfigGroupView>['columns'] = [
    {
      title: '名称',
      dataIndex: 'name',
      render: (name: string, g) => {
        let desc = ''
        try {
          const obj = typeof g.schema === 'string' ? parseSchemaText(g.schema) : asRecord(g.schema)
          if (obj && typeof obj.description === 'string') desc = obj.description
        } catch {
          // schema text not parseable client-side: show name only
        }
        return (
          <div>
            <Typography.Text strong style={{ fontFamily: 'var(--mono)' }}>
              {name}
            </Typography.Text>
            {desc && <div style={{ fontSize: 12, color: '#9ca3af', marginTop: 3 }}>{desc}</div>}
          </div>
        )
      },
    },
    {
      title: '引用部署',
      key: 'refs',
      width: 120,
      render: (_: unknown, g) => <Tag color="blue">{refsOf(g.name).length} 个部署</Tag>,
    },
    {
      title: '字段数',
      key: 'fields',
      width: 80,
      render: (_: unknown, g) => {
        let count = 0
        try {
          const obj = typeof g.schema === 'string' ? parseSchemaText(g.schema) : asRecord(g.schema)
          count = Object.keys(asRecord(obj?.properties) ?? {}).length
        } catch {
          // best-effort
        }
        return <span style={{ fontFamily: 'var(--mono)', fontSize: 12.5 }}>{count}</span>
      },
    },
    {
      title: '更新时间',
      dataIndex: 'updated_at',
      width: 170,
      render: (v: string) => (
        <Typography.Text type="secondary" style={{ fontSize: 12 }}>
          {formatTime(v)}
        </Typography.Text>
      ),
    },
    {
      title: '操作',
      key: 'actions',
      width: 200,
      render: (_: unknown, g) => (
        <span onClick={(e) => e.stopPropagation()}>
          <Space size={0}>
            <Button type="link" size="small" onClick={() => openEdit(g)}>
              编辑
            </Button>
            <Popconfirm
              title={`应用配置组 ${g.name}？`}
              description={`向 ${refsOf(g.name).length} 个引用部署发起配置-only 重部署。`}
              okText="确认应用"
              cancelText="取消"
              onConfirm={() => doApplyRow(g)}
            >
              <Button type="link" size="small">
                应用
              </Button>
            </Popconfirm>
            <Popconfirm
              title={`删除配置组 ${g.name}？`}
              description={`删除后 ${refsOf(g.name).length} 个引用方将因缺少配置组而渲染失败。此操作不可撤销。`}
              okText="删除"
              okButtonProps={{ danger: true }}
              cancelText="取消"
              onConfirm={() => doDelete(g)}
            >
              <Button type="link" size="small" danger>
                删除
              </Button>
            </Popconfirm>
          </Space>
        </span>
      ),
    },
  ]

  const ncErr = nameError(ncName.trim())

  return (
    <div>
      {/* Page head (design: config-groups.html). */}
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: 16,
          flexWrap: 'wrap',
          marginBottom: 16,
        }}
      >
        <Typography.Text type="secondary" style={{ fontSize: 13 }}>
          共 {groups.length} 个配置组 · 被 {totalRefs} 个部署引用 · 保存后需「应用到引用方」才会重新渲染生效
        </Typography.Text>
        <Button type="primary" onClick={openCreate}>
          <Plus size={16} />
          新建配置组
        </Button>
      </div>

      <Alert
        type="info"
        showIcon
        icon={<Info size={16} />}
        style={{ marginBottom: 16 }}
        message={
          <span>
            配置组由站点管理员统一维护，安装包通过 <Typography.Text code>uses: [组名]</Typography.Text> 引用，模板中写作{' '}
            <Typography.Text code>{'{{ .Config.组名.键 }}'}</Typography.Text>
            。组名仅允许字母、数字、下划线。修改并保存仅更新存储，点击「应用到引用方」才会向引用部署发起配置-only 重部署。
          </span>
        }
      />

      <Card size="small" style={{ marginBottom: 16 }} styles={{ body: { padding: 12 } }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
          <Input
            allowClear
            placeholder="搜索配置组名"
            prefix={<Search size={15} style={{ color: '#9ca3af' }} />}
            style={{ width: 260 }}
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
          <div style={{ flex: 1 }} />
          {lastRefresh && (
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
              上次刷新 {lastRefresh.toLocaleTimeString('zh-CN', { hour12: false })}
            </Typography.Text>
          )}
          <Button onClick={() => refresh()}>
            <RefreshCw size={14} />
            刷新
          </Button>
        </div>
      </Card>

      <Table
        rowKey="name"
        size="small"
        loading={loading}
        columns={columns}
        dataSource={filtered}
        onRow={(g) => ({ onClick: () => openEdit(g), style: { cursor: 'pointer' } })}
        scroll={{ y: TABLE_SCROLL_Y }}
        pagination={{ pageSize: 20, showSizeChanger: false }}
      />

      <div
        style={{
          marginTop: 12,
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
        }}
      >
        <Typography.Text type="secondary" style={{ fontSize: 12 }}>
          显示 {filtered.length} 条，共 {groups.length} 条 · 引用数按包 uses 声明统计
        </Typography.Text>
        <Button type="link" size="small" style={{ padding: 0 }} onClick={() => navigate('/instances')}>
          查看实例 →
        </Button>
      </div>

      {/* Create modal (design: config-groups.html). */}
      <Modal
        title="新建配置组"
        open={createOpen}
        width={560}
        onCancel={() => setCreateOpen(false)}
        footer={[
          <Button key="cancel" onClick={() => setCreateOpen(false)}>
            取消
          </Button>,
          <Button key="ok" type="primary" loading={busy} onClick={doCreate}>
            创建
          </Button>,
        ]}
      >
        <div style={{ marginBottom: 16 }}>
          <div style={{ fontSize: 13, fontWeight: 500, marginBottom: 6 }}>
            名称 <span style={{ color: '#dc2626' }}>*</span>
          </div>
          <Input
            placeholder="例如 agora_web"
            style={{ fontFamily: 'var(--mono)' }}
            status={ncErr ? 'error' : undefined}
            value={ncName}
            onChange={(e) => setNcName(e.target.value)}
          />
          <div style={{ fontSize: 12, color: '#9ca3af', marginTop: 5 }}>
            仅字母、数字、下划线（<Typography.Text code>^[A-Za-z0-9_]+$</Typography.Text>），以便在模板中直接访问。
          </div>
          {ncErr && (
            <div style={{ fontSize: 12, color: '#dc2626', marginTop: 5, display: 'flex', alignItems: 'center', gap: 5 }}>
              <AlertCircle size={13} />
              {ncErr}
            </div>
          )}
        </div>
        <div style={{ marginBottom: 16 }}>
          <div style={{ fontSize: 13, fontWeight: 500, marginBottom: 6 }}>描述</div>
          <Input placeholder="用途说明（可选）" value={ncDesc} onChange={(e) => setNcDesc(e.target.value)} />
        </div>
        <div style={{ marginBottom: 16 }}>
          <div style={{ fontSize: 13, fontWeight: 500, marginBottom: 6 }}>初始 Values（JSON）</div>
          <Input.TextArea
            rows={5}
            style={{ fontFamily: 'var(--mono)', fontSize: 12 }}
            value={ncValues}
            onChange={(e) => setNcValues(e.target.value)}
          />
          <div style={{ fontSize: 12, color: '#9ca3af', marginTop: 5 }}>
            创建后可在编辑抽屉中按 schema 表单补全字段。
          </div>
        </div>
        <div>
          <div style={{ fontSize: 13, fontWeight: 500, marginBottom: 6 }}>Schema（可选）</div>
          <Input.TextArea
            rows={4}
            placeholder="{}"
            style={{ fontFamily: 'var(--mono)', fontSize: 12 }}
            value={ncSchema}
            onChange={(e) => setNcSchema(e.target.value)}
          />
          <div style={{ fontSize: 12, color: '#9ca3af', marginTop: 5 }}>
            JSON Schema 子集（JSON 或 YAML）。未声明 schema 时初始 values 必须为空；也可创建后在编辑抽屉的 Schema 标签页补充。
          </div>
        </div>
      </Modal>

      {/* Edit drawer (design: config-groups.html). */}
      <Drawer
        title={
          editGroup ? (
            <div>
              <Space>
                <Typography.Text strong style={{ fontSize: 16, fontFamily: 'var(--mono)' }}>
                  {editGroup.name}
                </Typography.Text>
                <Tag color="blue">被 {affected.length} 个部署引用</Tag>
              </Space>
              <div style={{ fontSize: 12, color: '#6b7280', marginTop: 6, fontWeight: 400 }}>
                {edDesc ? `${edDesc} · ` : ''}更新于 {formatTime(editGroup.updated_at)}
              </div>
            </div>
          ) : (
            '编辑配置组'
          )
        }
        width={640}
        open={editName !== null}
        onClose={() => setEditName(null)}
        footer={
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10 }}>
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
              保存不会立即生效
            </Typography.Text>
            <Space>
              <Button onClick={() => setEditName(null)}>取消</Button>
              <Button loading={busy} onClick={() => doSave(false)}>
                保存
              </Button>
              <Popconfirm
                title={`应用到 ${affected.length} 个引用部署？`}
                description="将逐个发起配置-only 重部署（异步 202），重新渲染配置并下发。运行中的实例将滚动更新。"
                okText="确认应用"
                cancelText="取消"
                onConfirm={() => doSave(true)}
              >
                <Button type="primary" loading={busy}>
                  <Rocket size={15} />
                  应用到引用方
                </Button>
              </Popconfirm>
            </Space>
          </div>
        }
      >
        <Tabs
          activeKey={edTab}
          onChange={onTabChange}
          items={[
            {
              key: 'form',
              label: '表单编辑',
              children:
                Object.keys(edProperties).length > 0 ? (
                  <div>
                    {Object.entries(edProperties).map(([key, spec]) => (
                      <SchemaField
                        key={key}
                        name={key}
                        spec={asRecord(spec) ?? {}}
                        required={edRequired.includes(key)}
                        value={edValues[key]}
                        onChange={(v) => setVal(key, v)}
                      />
                    ))}
                  </div>
                ) : (
                  <Typography.Text type="secondary" style={{ fontSize: 13 }}>
                    该配置组尚未声明 schema 字段，可在「Schema」标签页定义后按表单编辑。
                  </Typography.Text>
                ),
            },
            {
              key: 'json',
              label: 'Values JSON',
              children: (
                <div>
                  <Input.TextArea
                    rows={14}
                    style={{ fontFamily: 'var(--mono)', fontSize: 12 }}
                    value={edJson}
                    onChange={(e) => {
                      setEdJson(e.target.value)
                      setJsonDirty(true)
                    }}
                  />
                  <div style={{ fontSize: 12, color: '#9ca3af', marginTop: 8, lineHeight: 1.6 }}>
                    与表单双向同步。未声明的键将被拒绝（防注入）；secret 字段值照常校验但保存后不可读。
                  </div>
                </div>
              ),
            },
            {
              key: 'refs',
              label: '受影响部署',
              children: (
                <div>
                  <Alert
                    type="info"
                    showIcon
                    icon={<Info size={16} />}
                    style={{ marginBottom: 16 }}
                    message={
                      <span>
                        以下部署的包声明了 <Typography.Text code>uses: [{editName}]</Typography.Text>
                        。应用后将逐个发起配置-only 重部署（异步任务），可在「任务」页跟踪。
                      </span>
                    }
                  />
                  {affected.length === 0 && (
                    <Typography.Text type="secondary" style={{ fontSize: 13 }}>
                      暂无部署引用该配置组。
                    </Typography.Text>
                  )}
                  {affected.map((d) => {
                    const s = aggregateStatus(d)
                    return (
                      <div
                        key={d.id}
                        style={{
                          display: 'flex',
                          alignItems: 'center',
                          justifyContent: 'space-between',
                          gap: 12,
                          padding: '12px 14px',
                          border: '1px solid #eef0f3',
                          borderRadius: 9,
                          marginBottom: 10,
                        }}
                      >
                        <div>
                          <div style={{ fontWeight: 600, fontSize: 13, fontFamily: 'var(--mono)' }}>{d.name}</div>
                          <div style={{ fontSize: 12, color: '#9ca3af', marginTop: 3 }}>
                            {d.targets?.group ? `分组 ${d.targets.group}` : `${(d.targets?.nodes ?? []).length} 个节点`} · 更新于{' '}
                            {formatTime(d.updated_at)}
                          </div>
                        </div>
                        <Tag color={s.color}>{s.label}</Tag>
                      </div>
                    )
                  })}
                </div>
              ),
            },
            {
              key: 'schema',
              label: 'Schema',
              children: (
                <div>
                  <Input.TextArea
                    rows={14}
                    style={{ fontFamily: 'var(--mono)', fontSize: 12 }}
                    value={edSchemaText}
                    onChange={(e) => setEdSchemaText(e.target.value)}
                  />
                  <div style={{ fontSize: 12, color: '#9ca3af', marginTop: 8, lineHeight: 1.6 }}>
                    JSON Schema 子集（JSON 或 YAML 均可）。声明 properties 后「表单编辑」按字段渲染；未声明的 values 键将被拒绝（防注入）。
                  </div>
                </div>
              ),
            },
          ]}
        />
      </Drawer>
    </div>
  )
}
