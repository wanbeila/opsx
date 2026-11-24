import { useCallback, useEffect, useRef, useState, type CSSProperties, type ReactNode } from 'react'
import { Link } from 'react-router-dom'
import {
  Alert,
  Button,
  Checkbox,
  Col,
  Collapse,
  Drawer,
  Input,
  InputNumber,
  Modal,
  Popconfirm,
  Progress,
  Radio,
  Row,
  Segmented,
  Select,
  Space,
  Spin,
  Switch,
  Tabs,
  Tag,
  Tooltip,
  Typography,
  Upload,
  message,
} from 'antd'
import axios from 'axios'
import {
  apiErrorMessage,
  buildPackage,
  getPackage,
  getSettings,
  isSilentAuthError,
  listArtifacts,
  listSigningKeys,
  redirectToLogin,
  totpStatus,
  uploadArtifact,
  validatePackage,
  type ArtifactView,
  type PackageBuildInput,
  type PackageExistingStatus,
  type PackageUsage,
  type PackageValidation,
  type SigningKeyView,
} from '../api/client'
import {
  buildStarterPreset,
  bumpCloneManifest,
  mergeFormIntoManifest,
  parseLockYaml,
  parseManifestToForm,
  serializeLockYaml,
  type JsonObject,
  type JsonValue,
  type LockArtifactRow,
  type PackageFormModel,
  type StarterPackage,
  type StarterPresetId,
} from '../lib/packageYaml'

// PackageBuilderModal edits a package as a form or as YAML, previews it, then
// downloads an archive or imports it into the current site. Signing uses a
// managed key plus a one-time TOTP code.

export interface PackageBuilderModalProps {
  open: boolean
  cloneFromId: string | null
  onClose: () => void
  onImportedAndDeploy: (packageId: string, deployNow: boolean) => void
}

type EditorMode = 'form' | 'yaml'
type ProbeKind = 'http' | 'tcp' | 'exec' | 'other'
type SourceResult = { ok: true; input: PackageBuildInput } | { ok: false; error: string }

interface Draft {
  manifest: string
  lock: string
  templates: Record<string, string>
  scripts: Record<string, string>
  form: PackageFormModel | null
  lockRows: LockArtifactRow[]
  editorMode: EditorMode
  manifestError: string
  lockError: string
}

interface ColumnSpec {
  key: string
  label: string
  placeholder?: string
}

const STARTER_PRESETS: StarterPresetId[] = ['blank', 'go-systemd', 'java-systemd', 'docker-compose']

const TEMPLATE_FIELDS = ['.Params', '.Version', '.Arch', '.Instance'] as const

const TEMPLATE_FUNCTIONS = [
  'default',
  'required',
  'quote',
  'squote',
  'b64enc',
  'b64dec',
  'toYaml',
  'toJson',
  'indent',
  'nindent',
  'join',
  'upper',
  'lower',
  'trim',
  'replace',
  'contains',
  'hasPrefix',
  'hasKey',
  'list',
  'dict',
  'hostport',
] as const

const PARAM_TYPES = ['string', 'integer', 'number', 'boolean']
const PROBE_KEYS = new Set(['http', 'tcp', 'exec', 'systemd', 'compose'])

const monoArea = { fontFamily: 'var(--mono)', fontSize: 12 }

function presetLabel(preset: StarterPresetId): string {
  switch (preset) {
    case 'blank':
      return '空白'
    case 'go-systemd':
      return 'Go 单二进制 (systemd)'
    case 'java-systemd':
      return 'Java JAR (systemd)'
    case 'docker-compose':
      return 'Docker Compose'
    default: {
      const unexpected: never = preset
      return unexpected
    }
  }
}

function isPreset(value: string): value is StarterPresetId {
  switch (value) {
    case 'blank':
    case 'go-systemd':
    case 'java-systemd':
    case 'docker-compose':
      return true
    default:
      return false
  }
}

function formatManifestError(error: string, line?: number): string {
  if (typeof line === 'number') return `package.yaml 第 ${line} 行：${error}`
  return `package.yaml：${error}`
}

function draftFromSource(source: StarterPackage): Draft {
  const parsed = parseManifestToForm(source.manifest)
  let lockRows: LockArtifactRow[] = []
  let lockError = ''
  try {
    lockRows = parseLockYaml(source.lock)
  } catch (err) {
    lockError = err instanceof Error ? err.message : String(err)
  }
  const manifestError = parsed.ok ? '' : formatManifestError(parsed.error, parsed.line)
  const editorMode: EditorMode = parsed.ok && !lockError ? 'form' : 'yaml'
  return {
    manifest: source.manifest,
    lock: source.lock,
    templates: source.templates,
    scripts: source.scripts,
    form: parsed.ok ? parsed.form : null,
    lockRows,
    editorMode,
    manifestError,
    lockError,
  }
}

function isObject(value: unknown): value is JsonObject {
  return value != null && typeof value === 'object' && !Array.isArray(value)
}

function isJsonValue(value: unknown): value is JsonValue {
  if (value === null) return true
  switch (typeof value) {
    case 'string':
    case 'number':
    case 'boolean':
      return true
    case 'object':
      if (Array.isArray(value)) return value.every(isJsonValue)
      return Object.values(value).every(isJsonValue)
    default:
      return false
  }
}

function stringField(obj: JsonObject | null, key: string): string {
  if (!obj) return ''
  const value = obj[key]
  if (typeof value === 'string') return value
  if (typeof value === 'number' || typeof value === 'boolean') return String(value)
  return ''
}

function assignText(obj: JsonObject, key: string, text: string): JsonObject {
  const next: JsonObject = { ...obj }
  if (text === '') {
    delete next[key]
    return next
  }
  const previous = obj[key]
  if (typeof previous === 'number' && /^-?\d+(\.\d+)?$/.test(text.trim())) {
    next[key] = Number(text.trim())
    return next
  }
  if (typeof previous === 'boolean' && (text === 'true' || text === 'false')) {
    next[key] = text === 'true'
    return next
  }
  next[key] = text
  return next
}

function memberPath(prefix: 'templates/' | 'scripts/', raw: string): string | null {
  let path = raw.trim().replace(/\\/g, '/')
  if (!path || path.startsWith('/')) return null
  if (!path.startsWith(prefix)) path = `${prefix}${path}`
  if (path.length <= prefix.length) return null
  const segments = path.split('/')
  if (segments.some((segment) => segment === '' || segment === '.' || segment === '..')) return null
  return path
}

function lockRowError(rows: LockArtifactRow[]): string | null {
  const seen = new Set<string>()
  for (const row of rows) {
    if (!row.key.trim()) return 'artifacts.lock 的包内 src 键名不能为空'
    if (seen.has(row.key)) return `artifacts.lock 键名重复：${row.key}`
    seen.add(row.key)
  }
  return null
}

function uniqueKey(rows: LockArtifactRow[], base: string): string {
  const used = new Set(rows.map((row) => row.key))
  const seed = base.trim() || 'artifact'
  if (!used.has(seed)) return seed
  let index = 2
  while (used.has(`${seed}-${index}`)) index += 1
  return `${seed}-${index}`
}

function isSixDigit(code: string): boolean {
  return /^\d{6}$/.test(code)
}

function asExistingStatus(value: string): PackageExistingStatus | null {
  switch (value) {
    case 'none':
    case 'replaceable':
    case 'in_use':
    case 'builtin':
      return value
    default:
      return null
  }
}

function existingStatusText(status: PackageExistingStatus): { label: string; block: string | null; color: string } {
  switch (status) {
    case 'none':
      return { label: '库中不存在', block: null, color: 'default' }
    case 'replaceable':
      return { label: '可覆盖', block: null, color: 'gold' }
    case 'in_use':
      return { label: '使用中', block: '目标安装包正在使用，不能覆盖导入', color: 'red' }
    case 'builtin':
      return { label: '内置安装包', block: '内置安装包不能覆盖导入', color: 'blue' }
    default: {
      const unexpected: never = status
      return unexpected
    }
  }
}

function needsReplaceConfirm(status: PackageExistingStatus | null): boolean {
  if (status == null) return false
  switch (status) {
    case 'replaceable':
      return true
    case 'none':
    case 'in_use':
    case 'builtin':
      return false
    default: {
      const unexpected: never = status
      return unexpected
    }
  }
}

function signingBlock(signing: boolean, totpEnrolled: boolean | null, keyId: string, code: string): string | null {
  if (!signing) return null
  if (totpEnrolled === false) return '请先绑定 TOTP 后再签名'
  if (!keyId) return '请选择签名密钥'
  if (!isSixDigit(code)) return '请输入 6 位动态码'
  return null
}

function importBlockReason(args: {
  ready: boolean
  loadError: string
  signing: boolean
  allowUnsigned: boolean | null
  hasScripts: boolean
  totpEnrolled: boolean | null
  keyId: string
  keyTrusted: boolean
  code: string
  status: PackageExistingStatus | null
}): string | null {
  if (!args.ready) return args.loadError || '正在加载安装包内容'
  const signed = signingBlock(args.signing, args.totpEnrolled, args.keyId, args.code)
  if (signed) return signed
  if (args.signing && !args.keyTrusted) return '签名密钥尚未受信，请先将其加入受信公钥后再导入'
  if (!args.signing) {
    if (args.allowUnsigned === false) return '当前站点不允许导入未签名安装包，请开启签名'
    if (args.hasScripts) return '包含 scripts/ 时不能未签名直接导入。请签名，或导出后在外部签名再导入'
  }
  if (args.status) return existingStatusText(args.status).block
  return null
}

async function readBlobError(data: Blob): Promise<string | null> {
  try {
    const raw = (await data.text()).trim()
    if (!raw) return null
    const body: unknown = JSON.parse(raw)
    if (!body || typeof body !== 'object' || !('error' in body)) return null
    const text = (body as { error?: unknown }).error
    if (typeof text !== 'string' || !text) return null
    return text
  } catch {
    return null
  }
}

async function actionFailureText(err: unknown, fallback: string): Promise<string> {
  if (isSilentAuthError(err)) return ''
  if (axios.isAxiosError(err) && err.response?.data instanceof Blob) {
    const decoded = await readBlobError(err.response.data)
    if (decoded === 'unauthorized') {
      redirectToLogin()
      return ''
    }
    if (decoded) return decoded
  }
  return apiErrorMessage(err, fallback)
}

function consumedTotp(err: unknown): boolean {
  if (!axios.isAxiosError(err)) return false
  const status = err.response?.status
  return status === 401 || status === 409
}

function downloadBlob(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  document.body.appendChild(link)
  link.click()
  link.remove()
  URL.revokeObjectURL(url)
}

function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <label style={{ display: 'block' }}>
      <div style={{ marginBottom: 4 }}>{label}</div>
      {children}
    </label>
  )
}

function RawJsonField({ value, onChange }: { value: JsonValue; onChange: (next: JsonValue) => void }) {
  const [text, setText] = useState(() => JSON.stringify(value, null, 2))
  const [error, setError] = useState('')
  return (
    <div>
      <Input.TextArea
        className="mono"
        style={monoArea}
        value={text}
        autoSize={{ minRows: 3, maxRows: 10 }}
        onChange={(event) => {
          const next = event.target.value
          setText(next)
          try {
            const parsed: unknown = JSON.parse(next)
            if (!isJsonValue(parsed)) {
              setError('仅支持 JSON 值')
              return
            }
            setError('')
            onChange(parsed)
          } catch (err) {
            setError(err instanceof Error ? err.message : 'JSON 无效')
          }
        }}
      />
      {error ? <Typography.Text type="danger">{error}</Typography.Text> : null}
    </div>
  )
}

function rowIsPlain(item: JsonObject, columns: ColumnSpec[], flag?: { key: string }): boolean {
  for (const column of columns) {
    const value = item[column.key]
    if (value != null && typeof value !== 'string' && typeof value !== 'number' && typeof value !== 'boolean') return false
  }
  if (flag) {
    const value = item[flag.key]
    if (value != null && typeof value !== 'boolean') return false
  }
  return true
}

function ObjectListEditor({
  rows,
  columns,
  flag,
  addLabel,
  onChange,
}: {
  rows: JsonValue[]
  columns: ColumnSpec[]
  flag?: { key: string; label: string }
  addLabel: string
  onChange: (rows: JsonValue[]) => void
}) {
  return (
    <Space direction="vertical" size={8} style={{ width: '100%' }}>
      {rows.map((item, index) => {
        const replace = (next: JsonValue) => onChange(rows.map((row, rowIndex) => (rowIndex === index ? next : row)))
        const remove = () => onChange(rows.filter((_, rowIndex) => rowIndex !== index))
        if (!isObject(item) || !rowIsPlain(item, columns, flag)) {
          return (
            <Space key={index} align="start">
              <RawJsonField value={item} onChange={replace} />
              <Button danger onClick={remove}>
                删除
              </Button>
            </Space>
          )
        }
        return (
          <Space key={index} wrap align="end">
            {columns.map((column) => (
              <Field key={column.key} label={column.label}>
                <Input
                  style={{ width: 220 }}
                  placeholder={column.placeholder}
                  value={stringField(item, column.key)}
                  onChange={(event) => replace(assignText(item, column.key, event.target.value))}
                />
              </Field>
            ))}
            {flag ? (
              <Field label={flag.label}>
                <Checkbox
                  checked={item[flag.key] === true}
                  onChange={(event) => {
                    const next: JsonObject = { ...item }
                    if (event.target.checked) next[flag.key] = true
                    else delete next[flag.key]
                    replace(next)
                  }}
                >
                  解压
                </Checkbox>
              </Field>
            ) : null}
            <Button danger onClick={remove}>
              删除
            </Button>
          </Space>
        )
      })}
      <Button onClick={() => onChange([...rows, {}])}>{addLabel}</Button>
    </Space>
  )
}

function JsonListField({
  value,
  columns,
  flag,
  addLabel,
  onChange,
}: {
  value: JsonValue | undefined
  columns: ColumnSpec[]
  flag?: { key: string; label: string }
  addLabel: string
  onChange: (next: JsonValue) => void
}) {
  if (value != null && !Array.isArray(value)) return <RawJsonField value={value} onChange={onChange} />
  return (
    <ObjectListEditor
      rows={Array.isArray(value) ? value : []}
      columns={columns}
      flag={flag}
      addLabel={addLabel}
      onChange={onChange}
    />
  )
}

function TemplateReference() {
  return (
    <Collapse
      size="small"
      items={[
        {
          key: 'ref',
          label: '模板速查',
          children: (
            <Space direction="vertical" size={8} style={{ width: '100%' }}>
              <div>
                <Typography.Text type="secondary">数据字段</Typography.Text>
                <div style={{ marginTop: 4 }}>
                  <Space size={[4, 4]} wrap>
                    {TEMPLATE_FIELDS.map((field) => (
                      <Tag key={field}>{field}</Tag>
                    ))}
                  </Space>
                </div>
                <Typography.Paragraph type="secondary" style={{ marginBottom: 0, marginTop: 8 }}>
                  .Params 与 .Instance 是对象，例如 {'{{ .Params.http_port }}'}、{'{{ .Instance.Current }}'}。
                </Typography.Paragraph>
              </div>
              <div>
                <Typography.Text type="secondary">可用函数</Typography.Text>
                <div style={{ marginTop: 4 }}>
                  <Space size={[4, 4]} wrap>
                    {TEMPLATE_FUNCTIONS.map((name) => (
                      <Tag key={name}>{name}</Tag>
                    ))}
                  </Space>
                </div>
              </div>
            </Space>
          ),
        },
      ]}
    />
  )
}

function MemberEditor({
  prefix,
  files,
  onChange,
  extra,
}: {
  prefix: 'templates/' | 'scripts/'
  files: Record<string, string>
  onChange: (next: Record<string, string>) => void
  extra?: ReactNode
}) {
  const paths = Object.keys(files).sort()
  const [active, setActive] = useState(paths[0] ?? '')
  const [draftName, setDraftName] = useState('')
  const [rename, setRename] = useState('')

  useEffect(() => {
    setActive((current) => {
      if (current && Object.prototype.hasOwnProperty.call(files, current)) return current
      return Object.keys(files).sort()[0] ?? ''
    })
  }, [files])

  const add = () => {
    const path = memberPath(prefix, draftName)
    if (!path) {
      message.error('路径无效。使用相对路径，不能包含 .. 或空段')
      return
    }
    if (Object.prototype.hasOwnProperty.call(files, path)) {
      message.error('文件已存在')
      return
    }
    onChange({ ...files, [path]: '' })
    setActive(path)
    setDraftName('')
  }

  const commitRename = () => {
    if (!active) return
    const path = memberPath(prefix, rename)
    if (!path) {
      message.error('路径无效')
      return
    }
    if (path === active) return
    if (Object.prototype.hasOwnProperty.call(files, path)) {
      message.error('文件已存在')
      return
    }
    const next: Record<string, string> = {}
    for (const [key, value] of Object.entries(files)) next[key === active ? path : key] = value
    onChange(next)
    setActive(path)
    setRename('')
  }

  const remove = () => {
    if (!active) return
    const next: Record<string, string> = {}
    for (const [key, value] of Object.entries(files)) {
      if (key !== active) next[key] = value
    }
    onChange(next)
  }

  return (
    <Space direction="vertical" size={8} style={{ width: '100%' }}>
      {extra}
      <Space wrap>
        <Select
          style={{ minWidth: 280 }}
          placeholder="选择文件"
          value={active || undefined}
          options={paths.map((path) => ({ value: path, label: path }))}
          onChange={setActive}
        />
        <Popconfirm title={`确认删除 ${active}？`} okText="删除" cancelText="取消" disabled={!active} onConfirm={remove}>
          <Button danger disabled={!active}>
            删除
          </Button>
        </Popconfirm>
      </Space>
      <Space wrap>
        <Input
          style={{ width: 280 }}
          placeholder={prefix === 'templates/' ? 'templates/app.conf.tmpl' : 'scripts/postinstall.sh'}
          value={draftName}
          onChange={(event) => setDraftName(event.target.value)}
          onPressEnter={add}
        />
        <Button onClick={add}>添加</Button>
      </Space>
      <Space wrap>
        <Input
          style={{ width: 280 }}
          placeholder={active || '新路径'}
          value={rename}
          onChange={(event) => setRename(event.target.value)}
          onPressEnter={commitRename}
        />
        <Button disabled={!active} onClick={commitRename}>
          重命名
        </Button>
      </Space>
      {active ? (
        <Input.TextArea
          className="mono"
          style={monoArea}
          value={files[active] ?? ''}
          autoSize={{ minRows: 8, maxRows: 18 }}
          onChange={(event) => onChange({ ...files, [active]: event.target.value })}
        />
      ) : (
        <Typography.Text type="secondary">还没有文件</Typography.Text>
      )}
    </Space>
  )
}

function BasicSection({
  form,
  onChange,
}: {
  form: PackageFormModel
  onChange: (patch: (current: PackageFormModel) => PackageFormModel) => void
}) {
  return (
    <section>
      <Typography.Title level={5}>基本信息</Typography.Title>
      <Row gutter={[12, 12]}>
        <Col span={8}>
          <Field label="name">
            <Input value={form.name} onChange={(event) => onChange((current) => ({ ...current, name: event.target.value }))} />
          </Field>
        </Col>
        <Col span={8}>
          <Field label="version">
            <Input value={form.version} onChange={(event) => onChange((current) => ({ ...current, version: event.target.value }))} />
          </Field>
        </Col>
        <Col span={8}>
          <Field label="revision">
            <InputNumber
              style={{ width: '100%' }}
              min={0}
              precision={0}
              value={form.revision}
              onChange={(revision) =>
                onChange((current) => ({ ...current, revision: typeof revision === 'number' ? revision : 0 }))
              }
            />
          </Field>
        </Col>
        <Col span={8}>
          <Field label="中文标题">
            <Input value={form.titleZh} onChange={(event) => onChange((current) => ({ ...current, titleZh: event.target.value }))} />
          </Field>
        </Col>
        <Col span={16}>
          <Field label="platforms">
            <Select
              mode="tags"
              style={{ width: '100%' }}
              value={form.platforms}
              options={['linux/amd64', 'linux/arm64', 'linux/loong64'].map((platform) => ({
                value: platform,
                label: platform,
              }))}
              onChange={(platforms) => onChange((current) => ({ ...current, platforms }))}
            />
          </Field>
        </Col>
        <Col span={8}>
          <Field label="scope">
            <Select
              allowClear
              style={{ width: '100%' }}
              value={form.scope || undefined}
              options={[
                { value: 'instance', label: 'instance' },
                { value: 'node', label: 'node' },
              ]}
              onChange={(scope) => onChange((current) => ({ ...current, scope: scope ?? '' }))}
            />
          </Field>
        </Col>
        <Col span={8}>
          <Field label="upgrade.rollback">
            <Select
              allowClear
              style={{ width: '100%' }}
              value={form.rollback || undefined}
              options={[
                { value: 'switch', label: 'switch' },
                { value: 'restore_required', label: 'restore_required' },
                { value: 'none', label: 'none' },
              ]}
              onChange={(rollback) => onChange((current) => ({ ...current, rollback: rollback ?? '' }))}
            />
          </Field>
        </Col>
      </Row>
    </section>
  )
}

function LockSection({
  artifacts,
  artifactsLoading,
  rows,
  onRows,
  onUpload,
}: {
  artifacts: ArtifactView[]
  artifactsLoading: boolean
  rows: LockArtifactRow[]
  onRows: (rows: LockArtifactRow[]) => void
  onUpload: () => void
}) {
  const toggle = (artifact: ArtifactView, checked: boolean) => {
    if (checked) {
      if (rows.some((row) => row.sha256 === artifact.sha256)) return
      onRows([
        ...rows,
        {
          key: uniqueKey(rows, artifact.name || artifact.sha256.slice(0, 12)),
          sha256: artifact.sha256,
          size: artifact.size,
          arch: '',
        },
      ])
      return
    }
    onRows(rows.filter((row) => row.sha256 !== artifact.sha256))
  }

  return (
    <section>
      <Typography.Title level={5}>制品与 artifacts.lock</Typography.Title>
      <Typography.Paragraph type="secondary">
        勾选制品库中的文件写入锁。包内 src 键名要和运行方式里的 src 或镜像 artifact 对应。
      </Typography.Paragraph>
      <Space style={{ marginBottom: 8 }}>
        <Button onClick={onUpload}>上传新制品</Button>
      </Space>
      {artifactsLoading ? (
        <Spin size="small" />
      ) : artifacts.length === 0 ? (
        <Typography.Text type="secondary">制品库为空</Typography.Text>
      ) : (
        <div style={{ maxHeight: 160, overflow: 'auto', marginBottom: 12 }}>
          {artifacts.map((artifact) => (
            <div key={artifact.sha256}>
              <Checkbox checked={rows.some((row) => row.sha256 === artifact.sha256)} onChange={(event) => toggle(artifact, event.target.checked)}>
                {artifact.name || artifact.sha256.slice(0, 12)}
                <Typography.Text type="secondary"> {artifact.sha256.slice(0, 12)}</Typography.Text>
              </Checkbox>
            </div>
          ))}
        </div>
      )}
      <Space direction="vertical" size={8} style={{ width: '100%' }}>
        {rows.map((row, index) => (
          <Space key={`${row.sha256}:${index}`} wrap>
            <Input
              style={{ width: 220 }}
              placeholder="包内 src 键名"
              value={row.key}
              onChange={(event) => onRows(rows.map((item, itemIndex) => (itemIndex === index ? { ...item, key: event.target.value } : item)))}
            />
            <Input
              style={{ width: 120 }}
              placeholder="arch"
              value={row.arch}
              onChange={(event) => onRows(rows.map((item, itemIndex) => (itemIndex === index ? { ...item, arch: event.target.value } : item)))}
            />
            <Typography.Text code>{row.sha256.slice(0, 12)}</Typography.Text>
            <Typography.Text type="secondary">{row.size} B</Typography.Text>
            <Button danger onClick={() => onRows(rows.filter((_, itemIndex) => itemIndex !== index))}>
              移除
            </Button>
          </Space>
        ))}
        {rows.length === 0 ? <Typography.Text type="secondary">锁里还没有制品</Typography.Text> : null}
      </Space>
    </section>
  )
}

function UnitFields({ unit, onChange }: { unit: JsonValue | undefined; onChange: (next: JsonObject) => void }) {
  if (unit != null && !isObject(unit)) {
    return (
      <RawJsonField
        value={unit}
        onChange={(next) => {
          if (isObject(next)) onChange(next)
        }}
      />
    )
  }
  const record = isObject(unit) ? unit : {}
  const set = (key: string, text: string) => onChange(assignText(record, key, text))
  return (
    <Row gutter={[12, 12]}>
      <Col span={24}>
        <Field label="启动命令 exec">
          <Input value={stringField(record, 'exec')} onChange={(event) => set('exec', event.target.value)} />
        </Field>
      </Col>
      <Col span={8}>
        <Field label="用户 user">
          <Input value={stringField(record, 'user')} onChange={(event) => set('user', event.target.value)} />
        </Field>
      </Col>
      <Col span={8}>
        <Field label="env_file">
          <Input value={stringField(record, 'env_file')} onChange={(event) => set('env_file', event.target.value)} />
        </Field>
      </Col>
        <Col span={8}>
          <Field label="单元名 name">
            <Input value={stringField(record, 'name')} onChange={(event) => set('name', event.target.value)} />
          </Field>
        </Col>
        <Col span={8}>
          <Field label="restart">
            <Input value={stringField(record, 'restart')} placeholder="on-failure" onChange={(event) => set('restart', event.target.value)} />
          </Field>
        </Col>
    </Row>
  )
}

function ResourcesFields({
  resources,
  onChange,
}: {
  resources: JsonObject | null
  onChange: (next: JsonObject | null) => void
}) {
  const write = (group: 'memory' | 'cpu', field: string, text: string) => {
    const base: JsonObject = { ...(resources ?? {}) }
    const current = base[group]
    const section: JsonObject = isObject(current) ? { ...current } : {}
    const nextSection = assignText(section, field, text)
    if (Object.keys(nextSection).length === 0) delete base[group]
    else base[group] = nextSection
    onChange(Object.keys(base).length === 0 ? null : base)
  }
  const memory = isObject(resources?.memory) ? resources.memory : null
  const cpu = isObject(resources?.cpu) ? resources.cpu : null
  return (
    <Row gutter={[12, 12]}>
      <Col span={8}>
        <Field label="resources.memory.limit">
          <Input value={stringField(memory, 'limit')} placeholder="512Mi" onChange={(event) => write('memory', 'limit', event.target.value)} />
        </Field>
      </Col>
      <Col span={8}>
        <Field label="resources.memory.request">
          <Input value={stringField(memory, 'request')} placeholder="256Mi" onChange={(event) => write('memory', 'request', event.target.value)} />
        </Field>
      </Col>
      <Col span={8}>
        <Field label="resources.cpu.limit">
          <Input value={stringField(cpu, 'limit')} placeholder="1" onChange={(event) => write('cpu', 'limit', event.target.value)} />
        </Field>
      </Col>
    </Row>
  )
}

function RuntimeSection({
  form,
  onChange,
}: {
  form: PackageFormModel
  onChange: (patch: (current: PackageFormModel) => PackageFormModel) => void
}) {
  const setRuntime = (key: 'systemd' | 'compose', enabled: boolean, empty: JsonObject) => {
    onChange((current) => ({
      ...current,
      [key]: enabled ? (current[key] ?? empty) : null,
    }))
  }
  return (
    <section>
      <Typography.Title level={5}>运行方式</Typography.Title>
      <Space size={16} style={{ marginBottom: 12 }}>
        <Checkbox checked={form.systemd != null} onChange={(event) => setRuntime('systemd', event.target.checked, { artifacts: [], files: [], unit: {} })}>
          systemd
        </Checkbox>
        <Checkbox checked={form.compose != null} onChange={(event) => setRuntime('compose', event.target.checked, { images: [], files: [] })}>
          compose
        </Checkbox>
      </Space>
      {form.systemd ? (
        <Space direction="vertical" size={8} style={{ width: '100%', marginBottom: 16 }}>
          <Typography.Text strong>systemd 制品落盘</Typography.Text>
          <JsonListField
            value={form.systemd.artifacts}
            columns={[
              { key: 'src', label: 'src', placeholder: '包内键名' },
              { key: 'dest', label: 'dest', placeholder: '落盘路径' },
            ]}
            flag={{ key: 'extract', label: 'extract' }}
            addLabel="添加制品映射"
            onChange={(artifacts) => onChange((current) => ({ ...current, systemd: { ...(current.systemd ?? {}), artifacts } }))}
          />
          <Typography.Text strong>systemd 模板</Typography.Text>
          <JsonListField
            value={form.systemd.files}
            columns={[
              { key: 'template', label: 'template', placeholder: 'templates/app.conf.tmpl' },
              { key: 'dest', label: 'dest', placeholder: 'config/app.conf' },
            ]}
            addLabel="添加模板文件"
            onChange={(files) => onChange((current) => ({ ...current, systemd: { ...(current.systemd ?? {}), files } }))}
          />
          <UnitFields
            unit={form.systemd.unit}
            onChange={(unit) => onChange((current) => ({ ...current, systemd: { ...(current.systemd ?? {}), unit } }))}
          />
        </Space>
      ) : null}
      {form.compose ? (
        <Space direction="vertical" size={8} style={{ width: '100%', marginBottom: 16 }}>
          <Typography.Text strong>compose 镜像列表</Typography.Text>
          <JsonListField
            value={form.compose.images}
            columns={[
              { key: 'ref', label: 'ref', placeholder: 'example/app:{{ .Version }}' },
              { key: 'artifact', label: 'artifact', placeholder: '镜像制品键名' },
            ]}
            addLabel="添加镜像"
            onChange={(images) => onChange((current) => ({ ...current, compose: { ...(current.compose ?? {}), images } }))}
          />
          <Typography.Text strong>compose 模板</Typography.Text>
          <JsonListField
            value={form.compose.files}
            columns={[
              { key: 'template', label: 'template', placeholder: 'templates/docker-compose.yml.tmpl' },
              { key: 'dest', label: 'dest', placeholder: 'docker-compose.yml' },
            ]}
            addLabel="添加模板文件"
            onChange={(files) => onChange((current) => ({ ...current, compose: { ...(current.compose ?? {}), files } }))}
          />
        </Space>
      ) : null}
      <Typography.Text strong>资源限额</Typography.Text>
      <div style={{ marginTop: 8 }}>
        <ResourcesFields resources={form.resources} onChange={(resources) => onChange((current) => ({ ...current, resources }))} />
      </div>
    </section>
  )
}

function paramSpec(raw: JsonValue): JsonObject | null {
  return isObject(raw) ? raw : null
}

function withDefault(spec: JsonObject, text: string): JsonObject {
  if (text === '') {
    const next = { ...spec }
    delete next.default
    return next
  }
  const type = typeof spec.type === 'string' ? spec.type : ''
  const trimmed = text.trim()
  let value: JsonValue = text
  if (type === 'integer' && /^-?\d+$/.test(trimmed)) value = Number(trimmed)
  else if (type === 'number' && trimmed !== '' && Number.isFinite(Number(trimmed))) value = Number(trimmed)
  else if (type === 'boolean' && (text === 'true' || text === 'false')) value = text === 'true'
  else if (text.trim().startsWith('{') || text.trim().startsWith('[')) {
    try {
      const parsed: unknown = JSON.parse(text)
      if (isJsonValue(parsed)) value = parsed
    } catch {
      value = text
    }
  }
  return { ...spec, default: value }
}

function defaultText(spec: JsonObject): string {
  if (!Object.prototype.hasOwnProperty.call(spec, 'default') || spec.default == null) return ''
  const value = spec.default
  if (typeof value === 'string') return value
  if (typeof value === 'number' || typeof value === 'boolean') return String(value)
  return JSON.stringify(value)
}

function ParamsEditor({ value, onChange }: { value: JsonObject; onChange: (next: JsonObject) => void }) {
  const entries = Object.entries(value)
  const rename = (from: string, to: string): boolean => {
    if (!to || to === from) return false
    if (Object.prototype.hasOwnProperty.call(value, to)) {
      message.error('参数名已存在')
      return false
    }
    const next: JsonObject = {}
    for (const [key, item] of Object.entries(value)) next[key === from ? to : key] = item
    onChange(next)
    return true
  }
  return (
    <Space direction="vertical" size={8} style={{ width: '100%' }}>
      {entries.map(([name, raw]) => {
        const spec = paramSpec(raw)
        return (
          <Space key={name} wrap align="end">
            <Field label="名称">
              <ParamName name={name} onCommit={(next) => rename(name, next)} />
            </Field>
            {spec ? (
              <>
                <Field label="type">
                  <Select
                    style={{ width: 120 }}
                    value={typeof spec.type === 'string' ? spec.type : undefined}
                    options={[...new Set([...PARAM_TYPES, typeof spec.type === 'string' ? spec.type : ''].filter(Boolean))].map((type) => ({
                      value: type,
                      label: type,
                    }))}
                    onChange={(type) => onChange({ ...value, [name]: { ...spec, type } })}
                  />
                </Field>
                <Field label="default">
                  <Input style={{ width: 180 }} value={defaultText(spec)} onChange={(event) => onChange({ ...value, [name]: withDefault(spec, event.target.value) })} />
                </Field>
                <Field label="description">
                  <Input
                    style={{ width: 180 }}
                    value={stringField(spec, 'description')}
                    onChange={(event) => onChange({ ...value, [name]: assignText(spec, 'description', event.target.value) })}
                  />
                </Field>
              </>
            ) : (
              <RawJsonField value={raw} onChange={(next) => onChange({ ...value, [name]: next })} />
            )}
            <Button
              danger
              onClick={() => {
                const next: JsonObject = {}
                for (const [key, item] of Object.entries(value)) {
                  if (key !== name) next[key] = item
                }
                onChange(next)
              }}
            >
              删除
            </Button>
          </Space>
        )
      })}
      <Button
        onClick={() => {
          let key = 'param'
          let index = 2
          while (Object.prototype.hasOwnProperty.call(value, key)) {
            key = `param_${index}`
            index += 1
          }
          onChange({ ...value, [key]: { type: 'string' } })
        }}
      >
        添加参数
      </Button>
    </Space>
  )
}

function ParamName({ name, onCommit }: { name: string; onCommit: (next: string) => boolean }) {
  const [draft, setDraft] = useState(name)
  useEffect(() => setDraft(name), [name])
  return (
    <Input
      style={{ width: 140 }}
      value={draft}
      onChange={(event) => setDraft(event.target.value)}
      onBlur={() => {
        const next = draft.trim()
        if (!next || next === name) {
          setDraft(name)
          return
        }
        if (!onCommit(next)) setDraft(name)
      }}
      onPressEnter={(event) => event.currentTarget.blur()}
    />
  )
}

function probeKind(value: JsonObject): ProbeKind {
  if (isObject(value.http)) return 'http'
  if (isObject(value.tcp)) return 'tcp'
  if (isObject(value.exec)) return 'exec'
  return 'other'
}

function setProbeKind(value: JsonObject, kind: 'http' | 'tcp' | 'exec'): JsonObject {
  const next: JsonObject = {}
  for (const [key, item] of Object.entries(value)) {
    if (!PROBE_KEYS.has(key)) next[key] = item
  }
  switch (kind) {
    case 'http':
      next.http = isObject(value.http) ? value.http : { url: '' }
      break
    case 'tcp':
      next.tcp = isObject(value.tcp) ? value.tcp : { addr: '127.0.0.1:8080' }
      break
    case 'exec':
      next.exec = isObject(value.exec) ? value.exec : { command: [] }
      break
    default: {
      const unexpected: never = kind
      throw new Error(String(unexpected))
    }
  }
  return next
}

function commandText(command: JsonValue | undefined): string | null {
  if (command == null) return ''
  if (!Array.isArray(command)) return null
  if (!command.every((item) => typeof item === 'string' || typeof item === 'number')) return null
  return command.map((item) => String(item)).join('\n')
}

function ReadinessEditor({ value, onChange }: { value: JsonObject | null; onChange: (next: JsonObject | null) => void }) {
  if (!value) return <Button onClick={() => onChange({ http: { url: '' } })}>添加就绪检查</Button>
  const kind = probeKind(value)
  let probe: ReactNode
  switch (kind) {
    case 'http': {
      const http = isObject(value.http) ? value.http : {}
      probe = (
        <Field label="http.url">
          <Input value={stringField(http, 'url')} onChange={(event) => onChange({ ...value, http: assignText(http, 'url', event.target.value) })} />
        </Field>
      )
      break
    }
    case 'tcp': {
      const tcp = isObject(value.tcp) ? value.tcp : {}
      probe = (
        <Space direction="vertical" style={{ width: '100%' }}>
          <Field label="tcp.addr">
            <Input value={stringField(tcp, 'addr')} onChange={(event) => onChange({ ...value, tcp: assignText(tcp, 'addr', event.target.value) })} />
          </Field>
          {'host' in tcp || 'port' in tcp ? (
            <Space>
              <Field label="tcp.host">
                <Input value={stringField(tcp, 'host')} onChange={(event) => onChange({ ...value, tcp: assignText(tcp, 'host', event.target.value) })} />
              </Field>
              <Field label="tcp.port">
                <Input value={stringField(tcp, 'port')} onChange={(event) => onChange({ ...value, tcp: assignText(tcp, 'port', event.target.value) })} />
              </Field>
            </Space>
          ) : null}
        </Space>
      )
      break
    }
    case 'exec': {
      const exec = isObject(value.exec) ? value.exec : {}
      const lines = commandText(exec.command)
      probe =
        lines == null ? (
          <RawJsonField
            value={exec}
            onChange={(next) => {
              if (isObject(next)) onChange({ ...value, exec: next })
            }}
          />
        ) : (
          <Field label="exec.command（一行一个参数）">
            <Input.TextArea
              className="mono"
              style={monoArea}
              value={lines}
              autoSize={{ minRows: 3, maxRows: 8 }}
              onChange={(event) => {
                const command = event.target.value.split('\n')
                while (command.length > 0 && command[command.length - 1] === '') command.pop()
                onChange({ ...value, exec: { ...exec, command } })
              }}
            />
          </Field>
        )
      break
    }
    case 'other':
      probe = <RawJsonField value={value} onChange={(next) => isObject(next) && onChange(next)} />
      break
    default: {
      const unexpected: never = kind
      probe = unexpected
    }
  }
  return (
    <Space direction="vertical" size={8} style={{ width: '100%' }}>
      <Space wrap>
        <Radio.Group
          value={kind === 'other' ? undefined : kind}
          onChange={(event) => {
            const next = event.target.value
            if (next === 'http' || next === 'tcp' || next === 'exec') onChange(setProbeKind(value, next))
          }}
        >
          <Radio.Button value="http">HTTP</Radio.Button>
          <Radio.Button value="tcp">TCP</Radio.Button>
          <Radio.Button value="exec">Exec</Radio.Button>
        </Radio.Group>
        <Button danger onClick={() => onChange(null)}>
          移除就绪检查
        </Button>
      </Space>
      {probe}
      {kind === 'other' ? null : (
      <Row gutter={[12, 12]}>
        <Col span={8}>
          <Field label="period">
            <Input value={stringField(value, 'period')} placeholder="10s" onChange={(event) => onChange(assignText(value, 'period', event.target.value))} />
          </Field>
        </Col>
        <Col span={8}>
          <Field label="timeout">
            <Input value={stringField(value, 'timeout')} placeholder="3s" onChange={(event) => onChange(assignText(value, 'timeout', event.target.value))} />
          </Field>
        </Col>
        <Col span={8}>
          <Field label="failures">
            {typeof value.failures === 'number' || value.failures == null ? (
              <InputNumber
                style={{ width: '100%' }}
                min={1}
                precision={0}
                value={typeof value.failures === 'number' ? value.failures : undefined}
                onChange={(failures) => {
                  const next = { ...value }
                  if (typeof failures === 'number') next.failures = failures
                  else delete next.failures
                  onChange(next)
                }}
              />
            ) : (
              <Input value={stringField(value, 'failures')} onChange={(event) => onChange(assignText(value, 'failures', event.target.value))} />
            )}
          </Field>
        </Col>
      </Row>
      )}
    </Space>
  )
}

function isPortRow(item: JsonValue): item is JsonObject {
  if (!isObject(item) || Object.keys(item).length !== 1 || !('port_free' in item)) return false
  const port = item.port_free
  return typeof port === 'string' || typeof port === 'number'
}

function isDiskRow(item: JsonValue): item is JsonObject {
  if (!isObject(item) || Object.keys(item).length !== 1 || !isObject(item.disk_free)) return false
  return Object.keys(item.disk_free).every((key) => key === 'path' || key === 'min')
}

function PreflightEditor({ value, onChange }: { value: JsonValue[] | null; onChange: (next: JsonValue[] | null) => void }) {
  const rows = value ?? []
  const update = (next: JsonValue[]) => onChange(next.length === 0 ? null : next)
  return (
    <Space direction="vertical" size={8} style={{ width: '100%' }}>
      {rows.map((item, index) => {
        const replace = (next: JsonValue) => update(rows.map((row, rowIndex) => (rowIndex === index ? next : row)))
        const remove = (
          <Button danger onClick={() => update(rows.filter((_, rowIndex) => rowIndex !== index))}>
            删除
          </Button>
        )
        if (isPortRow(item)) {
          return (
            <Space key={index} wrap>
              <Field label="port_free">
                <Input style={{ width: 220 }} value={stringField(item, 'port_free')} onChange={(event) => replace({ port_free: event.target.value })} />
              </Field>
              {remove}
            </Space>
          )
        }
        if (isDiskRow(item)) {
          const disk = isObject(item.disk_free) ? item.disk_free : {}
          const setDisk = (key: 'path' | 'min', text: string) => replace({ disk_free: assignText(disk, key, text) })
          return (
            <Space key={index} wrap>
              <Field label="disk_free.path">
                <Input style={{ width: 220 }} value={stringField(disk, 'path')} onChange={(event) => setDisk('path', event.target.value)} />
              </Field>
              <Field label="disk_free.min">
                <Input style={{ width: 120 }} value={stringField(disk, 'min')} placeholder="20Gi" onChange={(event) => setDisk('min', event.target.value)} />
              </Field>
              {remove}
            </Space>
          )
        }
        return (
          <Space key={index} align="start">
            <RawJsonField value={item} onChange={replace} />
            {remove}
          </Space>
        )
      })}
      <Space>
        <Button onClick={() => update([...rows, { port_free: '' }])}>添加端口检查</Button>
        <Button onClick={() => update([...rows, { disk_free: { path: '', min: '' } }])}>添加磁盘检查</Button>
      </Space>
    </Space>
  )
}

function HealthSection({
  form,
  onChange,
}: {
  form: PackageFormModel
  onChange: (patch: (current: PackageFormModel) => PackageFormModel) => void
}) {
  return (
    <section>
      <Typography.Title level={5}>参数与健康检查</Typography.Title>
      <Typography.Text strong>params.properties</Typography.Text>
      <div style={{ margin: '8px 0 16px' }}>
        <ParamsEditor value={form.params} onChange={(params) => onChange((current) => ({ ...current, params }))} />
      </div>
      <Typography.Text strong>health.readiness</Typography.Text>
      <div style={{ margin: '8px 0 16px' }}>
        <ReadinessEditor value={form.readiness} onChange={(readiness) => onChange((current) => ({ ...current, readiness }))} />
      </div>
      <Typography.Text strong>preflight</Typography.Text>
      <div style={{ marginTop: 8 }}>
        <PreflightEditor value={form.preflight} onChange={(preflight) => onChange((current) => ({ ...current, preflight }))} />
      </div>
    </section>
  )
}

function UsageLine({ used }: { used: PackageUsage }) {
  const deployments = used.deployments ?? []
  const adoptions = used.adoptions ?? []
  const bundles = used.bundles ?? []
  if (deployments.length + adoptions.length + bundles.length === 0) {
    return <Typography.Text type="secondary">未被引用</Typography.Text>
  }
  return (
    <Space size={[8, 8]} wrap>
      {deployments.map((name) => (
        <Tag key={`deployment:${name}`} color="blue">
          部署 {name}
        </Tag>
      ))}
      {adoptions.map((name) => (
        <Tag key={`adoption:${name}`} color="gold">
          纳管 {name}
        </Tag>
      ))}
      {bundles.map((name) => (
        <Tag key={`bundle:${name}`} color="purple">
          产品引用 {name}
        </Tag>
      ))}
    </Space>
  )
}

function PreviewStatus({ status }: { status: string }) {
  const known = asExistingStatus(status)
  if (!known) return <Tag>{status || '未知状态'}</Tag>
  const info = existingStatusText(known)
  return <Tag color={info.color}>{info.label}</Tag>
}

function previewStyle(): CSSProperties {
  return {
    margin: '8px 0 0',
    maxHeight: 240,
    overflow: 'auto',
    padding: 12,
    background: '#fafafa',
    border: '1px solid #f0f0f0',
    borderRadius: 6,
    whiteSpace: 'pre-wrap',
    wordBreak: 'break-word',
  }
}

function ArtifactUploadModal({
  open,
  onClose,
  onUploaded,
}: {
  open: boolean
  onClose: () => void
  onUploaded: (artifact: ArtifactView) => void
}) {
  const [file, setFile] = useState<File | null>(null)
  const [name, setName] = useState('')
  const [pct, setPct] = useState<number | null>(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    if (!open) return
    setFile(null)
    setName('')
    setPct(null)
    setError('')
    setBusy(false)
  }, [open])

  const submit = async () => {
    if (!file) {
      setError('请选择要上传的文件')
      return
    }
    setBusy(true)
    setError('')
    setPct(0)
    try {
      const res = await uploadArtifact(file, name.trim() || undefined, setPct)
      setPct(100)
      message.success(res.data.deduplicated ? '制品已在库中，已回填到锁' : '制品已上传并回填到锁')
      onUploaded(res.data.artifact)
      onClose()
    } catch (err) {
      setPct(null)
      const text = apiErrorMessage(err, '上传制品失败')
      if (text) setError(text)
    } finally {
      setBusy(false)
    }
  }

  return (
    <Modal
      title="上传新制品"
      open={open}
      onCancel={() => {
        if (!busy) onClose()
      }}
      maskClosable={!busy}
      closable={!busy}
      footer={
        <Space>
          <Button onClick={onClose} disabled={busy}>
            取消
          </Button>
          <Button type="primary" loading={busy} disabled={!file} onClick={() => void submit()}>
            上传并回填
          </Button>
        </Space>
      }
    >
      <Space direction="vertical" size={12} style={{ width: '100%' }}>
        {error ? <Alert type="error" showIcon message={error} /> : null}
        <Field label="显示名称（可选）">
          <Input value={name} onChange={(event) => setName(event.target.value)} />
        </Field>
        <Upload
          maxCount={1}
          fileList={file ? [{ uid: 'artifact', name: file.name, status: 'done' }] : []}
          beforeUpload={(next) => {
            setFile(next)
            setError('')
            return false
          }}
          onRemove={() => {
            setFile(null)
          }}
        >
          <Button>选择文件</Button>
        </Upload>
        {pct != null ? <Progress percent={pct} /> : null}
      </Space>
    </Modal>
  )
}

export default function PackageBuilderModal({ open, cloneFromId, onClose, onImportedAndDeploy }: PackageBuilderModalProps) {
  const [ready, setReady] = useState(false)
  const [loadError, setLoadError] = useState('')
  const [selectedPreset, setSelectedPreset] = useState<StarterPresetId>('blank')
  const [pendingPreset, setPendingPreset] = useState<StarterPresetId | null>(null)
  const [editorMode, setEditorMode] = useState<EditorMode>('form')
  const [manifestYaml, setManifestYaml] = useState('')
  const [lockYaml, setLockYaml] = useState('')
  const [form, setForm] = useState<PackageFormModel | null>(null)
  const [lockRows, setLockRows] = useState<LockArtifactRow[]>([])
  const [templates, setTemplates] = useState<Record<string, string>>({})
  const [scripts, setScripts] = useState<Record<string, string>>({})
  const [manifestError, setManifestError] = useState('')
  const [lockError, setLockError] = useState('')
  const [draftGeneration, setDraftGeneration] = useState(0)
  const [artifacts, setArtifacts] = useState<ArtifactView[]>([])
  const [artifactsLoading, setArtifactsLoading] = useState(false)
  const [keys, setKeys] = useState<SigningKeyView[]>([])
  const [keysLoading, setKeysLoading] = useState(false)
  const [allowUnsigned, setAllowUnsigned] = useState<boolean | null>(null)
  const [policyError, setPolicyError] = useState('')
  const [totpEnrolled, setTotpEnrolled] = useState<boolean | null>(null)
  const [signing, setSigning] = useState(false)
  const [keyId, setKeyId] = useState('')
  const [totpCode, setTotpCode] = useState('')
  const [preview, setPreview] = useState<PackageValidation | null>(null)
  const [previewStale, setPreviewStale] = useState(false)
  const [actionError, setActionError] = useState('')
  const [validating, setValidating] = useState(false)
  const [downloading, setDownloading] = useState(false)
  const [importing, setImporting] = useState(false)
  const [uploadOpen, setUploadOpen] = useState(false)
  const [replaceOpen, setReplaceOpen] = useState(false)
  const [importedId, setImportedId] = useState<string | null>(null)
  const previewEpoch = useRef(0)
  const validateToken = useRef(0)
  const session = useRef(0)
  const pendingImport = useRef<PackageBuildInput | null>(null)

  const commitDraft = useCallback((draft: Draft) => {
    previewEpoch.current += 1
    setManifestYaml(draft.manifest)
    setLockYaml(draft.lock)
    setTemplates(draft.templates)
    setScripts(draft.scripts)
    setForm(draft.form)
    setLockRows(draft.lockRows)
    setEditorMode(draft.editorMode)
    setManifestError(draft.manifestError)
    setLockError(draft.lockError)
    setPreview(null)
    setPreviewStale(false)
    setActionError('')
    setDraftGeneration((current) => current + 1)
    setReady(true)
    setLoadError('')
  }, [])

  useEffect(() => {
    if (!open) return
    const seen = ++session.current
    let cancelled = false
    setReady(false)
    setLoadError('')
    setActionError('')
    setSigning(false)
    setKeyId('')
    setTotpCode('')
    setImportedId(null)
    setReplaceOpen(false)
    setUploadOpen(false)
    setValidating(false)
    setDownloading(false)
    setImporting(false)
    const load = async () => {
      try {
        const source: StarterPackage = cloneFromId
          ? await getPackage(cloneFromId).then((res) => ({
              manifest: bumpCloneManifest(res.data.manifest ?? ''),
              lock: res.data.lock ?? '',
              templates: res.data.templates ?? {},
              scripts: {},
            }))
          : buildStarterPreset('blank')
        if (cancelled || seen !== session.current) return
        if (!cloneFromId) setSelectedPreset('blank')
        commitDraft(draftFromSource(source))
      } catch (err) {
        if (cancelled || seen !== session.current) return
        const text = apiErrorMessage(err, '加载安装包失败')
        setLoadError(text || '加载安装包失败')
        setReady(false)
      }
    }
    void load()
    setArtifactsLoading(true)
    void listArtifacts()
      .then((res) => {
        if (!cancelled && seen === session.current) setArtifacts(res.data.artifacts ?? [])
      })
      .catch((err) => {
        if (!cancelled && seen === session.current) {
          const text = apiErrorMessage(err, '加载制品库失败')
          if (text) message.error(text)
        }
      })
      .finally(() => {
        if (!cancelled && seen === session.current) setArtifactsLoading(false)
      })
    setKeysLoading(true)
    void listSigningKeys()
      .then((res) => {
        if (!cancelled && seen === session.current) setKeys(res.data.keys ?? [])
      })
      .catch((err) => {
        if (!cancelled && seen === session.current) {
          const text = apiErrorMessage(err, '加载签名密钥失败')
          if (text) message.error(text)
        }
      })
      .finally(() => {
        if (!cancelled && seen === session.current) setKeysLoading(false)
      })
    void getSettings()
      .then((res) => {
        if (cancelled || seen !== session.current) return
        setAllowUnsigned(res.data.settings.allow_unsigned_packages === 'true')
        setPolicyError('')
      })
      .catch(() => {
        if (cancelled || seen !== session.current) return
        setAllowUnsigned(null)
        setPolicyError('未能读取是否允许未签名安装包，导入时以服务端为准。')
      })
    void totpStatus()
      .then((res) => {
        if (!cancelled && seen === session.current) setTotpEnrolled(res.data.enabled)
      })
      .catch(() => {
        if (!cancelled && seen === session.current) setTotpEnrolled(null)
      })
    return () => {
      cancelled = true
    }
  }, [open, cloneFromId, commitDraft])

  const noteEdit = () => {
    previewEpoch.current += 1
    setPreviewStale(true)
  }

  const updateForm = (patch: (current: PackageFormModel) => PackageFormModel) => {
    noteEdit()
    setForm((current) => (current ? patch(current) : current))
  }

  const setRows = (rows: LockArtifactRow[]) => {
    noteEdit()
    setLockRows(rows)
    setLockYaml(serializeLockYaml(rows))
  }

  const currentSource = (): SourceResult => {
    switch (editorMode) {
      case 'yaml':
        return { ok: true, input: { manifest: manifestYaml, lock: lockYaml, templates, scripts } }
      case 'form': {
        if (!form) return { ok: false, error: '表单尚未解析，请先修正 YAML' }
        const rowError = lockRowError(lockRows)
        if (rowError) return { ok: false, error: rowError }
        return {
          ok: true,
          input: {
            manifest: mergeFormIntoManifest(manifestYaml, form),
            lock: serializeLockYaml(lockRows),
            templates,
            scripts,
          },
        }
      }
      default: {
        const unexpected: never = editorMode
        return { ok: false, error: String(unexpected) }
      }
    }
  }

  const switchMode = (next: EditorMode) => {
    if (next === editorMode) return
    switch (next) {
      case 'yaml':
        if (form) {
          setManifestYaml(mergeFormIntoManifest(manifestYaml, form))
          setLockYaml(serializeLockYaml(lockRows))
        }
        setManifestError('')
        setLockError('')
        setEditorMode('yaml')
        return
      case 'form': {
        const parsed = parseManifestToForm(manifestYaml)
        if (!parsed.ok) {
          setManifestError(formatManifestError(parsed.error, parsed.line))
          setEditorMode('yaml')
          return
        }
        try {
          setLockRows(parseLockYaml(lockYaml))
          setLockError('')
        } catch (err) {
          setManifestError('')
          setLockError(err instanceof Error ? err.message : String(err))
          setEditorMode('yaml')
          return
        }
        setForm(parsed.form)
        setManifestError('')
        setEditorMode('form')
        return
      }
      default: {
        const unexpected: never = next
        setActionError(String(unexpected))
      }
    }
  }

  const freshStatus = preview && !previewStale ? asExistingStatus(preview.existing_status) : null
  const importBlock = importBlockReason({
    ready,
    loadError,
    signing,
    allowUnsigned,
    hasScripts: Object.keys(scripts).length > 0,
    totpEnrolled,
    keyId,
    keyTrusted: keys.find((item) => item.key_id === keyId)?.trusted === true,
    code: totpCode,
    status: freshStatus,
  })
  const exportBlock = !ready ? loadError || '正在加载安装包内容' : signingBlock(signing, totpEnrolled, keyId, totpCode)
  const busy = validating || downloading || importing

  const signBody = () => (signing ? { sign: { key_id: keyId, totp_code: totpCode } } : {})

  const validateNow = async () => {
    const source = currentSource()
    if (!source.ok) {
      setActionError(source.error)
      return
    }
    const seen = session.current
    const token = ++validateToken.current
    const epoch = previewEpoch.current
    setValidating(true)
    setActionError('')
    try {
      const res = await validatePackage(source.input)
      if (seen !== session.current || token !== validateToken.current) return
      if (epoch !== previewEpoch.current) return
      setPreview(res.data)
      setPreviewStale(false)
    } catch (err) {
      if (seen !== session.current || token !== validateToken.current) return
      const text = await actionFailureText(err, '校验失败')
      if (text) setActionError(text)
    } finally {
      if (seen === session.current && token === validateToken.current) setValidating(false)
    }
  }

  const runDownload = async () => {
    const source = currentSource()
    if (!source.ok) {
      setActionError(source.error)
      return
    }
    const seen = session.current
    const signed = signing
    setDownloading(true)
    setActionError('')
    let clearCode = false
    try {
      const result = await buildPackage({ ...source.input, mode: 'download', ...signBody() })
      if (seen !== session.current) return
      clearCode = signed
      switch (result.mode) {
        case 'download':
          downloadBlob(result.blob, result.filename)
          message.success(`已下载 ${result.filename}`)
          break
        case 'import':
          break
        default: {
          const unexpected: never = result
          setActionError(String(unexpected))
        }
      }
    } catch (err) {
      if (seen !== session.current) return
      clearCode = signed && consumedTotp(err)
      const text = await actionFailureText(err, '导出失败')
      if (text) setActionError(text)
    } finally {
      if (seen === session.current) {
        if (clearCode) setTotpCode('')
        setDownloading(false)
      }
    }
  }

  const runImport = async (input: PackageBuildInput) => {
    const seen = session.current
    const signed = signing
    setReplaceOpen(false)
    setImporting(true)
    setActionError('')
    let clearCode = false
    try {
      const result = await buildPackage({ ...input, mode: 'import', ...signBody() })
      if (seen !== session.current) return
      clearCode = signed
      switch (result.mode) {
        case 'import':
          setImportedId(result.package.id)
          break
        case 'download':
          break
        default: {
          const unexpected: never = result
          setActionError(String(unexpected))
        }
      }
    } catch (err) {
      if (seen !== session.current) return
      clearCode = signed && consumedTotp(err)
      const text = await actionFailureText(err, '导入失败')
      if (text) setActionError(text)
    } finally {
      if (seen === session.current) {
        if (clearCode) setTotpCode('')
        setImporting(false)
      }
    }
  }

  const requestImport = () => {
    const source = currentSource()
    if (!source.ok) {
      setActionError(source.error)
      return
    }
    if (needsReplaceConfirm(freshStatus)) {
      pendingImport.current = source.input
      setReplaceOpen(true)
      return
    }
    void runImport(source.input)
  }

  const attachArtifact = (artifact: ArtifactView) => {
    setArtifacts((current) => [artifact, ...current.filter((item) => item.sha256 !== artifact.sha256)])
    if (editorMode === 'form') {
      if (lockRows.some((row) => row.sha256 === artifact.sha256)) return
      setRows([
        ...lockRows,
        { key: uniqueKey(lockRows, artifact.name || artifact.sha256.slice(0, 12)), sha256: artifact.sha256, size: artifact.size, arch: '' },
      ])
      return
    }
    try {
      const rows = parseLockYaml(lockYaml)
      if (rows.some((row) => row.sha256 === artifact.sha256)) return
      const next = [
        ...rows,
        { key: uniqueKey(rows, artifact.name || artifact.sha256.slice(0, 12)), sha256: artifact.sha256, size: artifact.size, arch: '' },
      ]
      noteEdit()
      setLockRows(next)
      setLockYaml(serializeLockYaml(next))
      setLockError('')
    } catch (err) {
      setLockError(err instanceof Error ? err.message : String(err))
      message.warning('制品已入库，但 artifacts.lock 无法解析，未能回填')
    }
  }

  const finishImport = (deployNow: boolean) => {
    if (!importedId) return
    const packageId = importedId
    setImportedId(null)
    onImportedAndDeploy(packageId, deployNow)
  }

  const selectedKey = keys.find((item) => item.key_id === keyId) ?? null
  const locked = busy || replaceOpen || importedId != null

  let editorBody: ReactNode
  switch (editorMode) {
    case 'form':
      editorBody = form ? (
        <Space direction="vertical" size={20} style={{ width: '100%' }}>
          <BasicSection form={form} onChange={updateForm} />
          <LockSection
            artifacts={artifacts}
            artifactsLoading={artifactsLoading}
            rows={lockRows}
            onRows={setRows}
            onUpload={() => setUploadOpen(true)}
          />
          <RuntimeSection form={form} onChange={updateForm} />
          <HealthSection form={form} onChange={updateForm} />
        </Space>
      ) : (
        <Alert type="error" showIcon message="表单尚未解析，请先修正 YAML" />
      )
      break
    case 'yaml':
      editorBody = (
        <Space direction="vertical" size={8} style={{ width: '100%' }}>
          <Button onClick={() => setUploadOpen(true)}>上传新制品</Button>
          <Tabs
            items={[
              {
                key: 'package.yaml',
                label: 'package.yaml',
                children: (
                  <Input.TextArea
                    className="mono"
                    style={monoArea}
                    value={manifestYaml}
                    autoSize={{ minRows: 16, maxRows: 28 }}
                    onChange={(event) => {
                      setManifestYaml(event.target.value)
                      setManifestError('')
                      noteEdit()
                    }}
                  />
                ),
              },
              {
                key: 'artifacts.lock',
                label: 'artifacts.lock',
                children: (
                  <Input.TextArea
                    className="mono"
                    style={monoArea}
                    value={lockYaml}
                    autoSize={{ minRows: 16, maxRows: 28 }}
                    onChange={(event) => {
                      setLockYaml(event.target.value)
                      setLockError('')
                      noteEdit()
                    }}
                  />
                ),
              },
            ]}
          />
        </Space>
      )
      break
    default: {
      const unexpected: never = editorMode
      editorBody = unexpected
    }
  }

  const rendered = preview ? Object.entries(preview.rendered_templates ?? {}) : []

  return (
    <>
      <Drawer
        title={cloneFromId ? '克隆制作' : '制作安装包'}
        open={open}
        width={980}
        maskClosable={!locked}
        closable={!locked}
        onClose={() => {
          if (!locked) onClose()
        }}
        footer={
          <Space direction="vertical" size={12} style={{ width: '100%' }}>
            {actionError ? <Alert type="error" showIcon message={actionError} /> : null}
            <Space wrap>
              <Switch
                checked={signing}
                onChange={(checked) => {
                  setSigning(checked)
                  if (checked && !keyId && keys[0]) setKeyId(keys[0].key_id)
                }}
              />
              <span>使用本站签名密钥签名</span>
              {selectedKey ? selectedKey.trusted ? <Tag color="green">已受信</Tag> : <Tag>未受信</Tag> : null}
            </Space>
            {signing ? (
              <Space direction="vertical" size={8} style={{ width: '100%' }}>
                {totpEnrolled === false ? (
                  <Alert
                    type="warning"
                    showIcon
                    message="当前账号尚未绑定 TOTP"
                    action={
                      <Link to="/security">
                        <Button size="small">前往绑定 TOTP</Button>
                      </Link>
                    }
                  />
                ) : null}
                <Space wrap>
                  <Select
                    showSearch
                    optionFilterProp="label"
                    loading={keysLoading}
                    style={{ minWidth: 320 }}
                    placeholder="选择签名密钥"
                    value={keyId || undefined}
                    options={keys.map((key) => ({
                      value: key.key_id,
                      label: `${key.name || key.key_id} · ${key.key_id} · ${key.trusted ? '已受信' : '未受信'}`,
                    }))}
                    onChange={setKeyId}
                  />
                  <Input
                    style={{ width: 160 }}
                    inputMode="numeric"
                    autoComplete="one-time-code"
                    maxLength={6}
                    placeholder="6 位动态码"
                    value={totpCode}
                    onChange={(event) => setTotpCode(event.target.value.replace(/\D/g, '').slice(0, 6))}
                  />
                </Space>
                {keys.length === 0 && !keysLoading ? <Typography.Text type="secondary">还没有托管签名密钥，请先在「签名与公钥」中创建。</Typography.Text> : null}
              </Space>
            ) : null}
            <Space wrap>
              <Button loading={validating} disabled={!ready || downloading || importing} onClick={() => void validateNow()}>
                校验并预览渲染
              </Button>
              <Tooltip title={exportBlock ?? undefined}>
                <span>
                  <Button disabled={exportBlock != null || downloading || importing || validating} loading={downloading} onClick={() => void runDownload()}>
                    导出安装包
                  </Button>
                </span>
              </Tooltip>
              <Tooltip title={importBlock ?? undefined}>
                <span>
                  <Button type="primary" disabled={importBlock != null || busy} loading={importing} onClick={requestImport}>
                    直接导入当前站点
                  </Button>
                </span>
              </Tooltip>
            </Space>
          </Space>
        }
      >
        <Space direction="vertical" size={16} style={{ width: '100%' }}>
          <Space wrap>
            {cloneFromId ? (
              <Tag>克隆自 {cloneFromId}，修订号 +1，脚本为空</Tag>
            ) : (
              <Select
                style={{ width: 280 }}
                value={selectedPreset}
                options={STARTER_PRESETS.map((preset) => ({ value: preset, label: presetLabel(preset) }))}
                onChange={(value) => {
                  if (!isPreset(value) || value === selectedPreset) return
                  setPendingPreset(value)
                }}
              />
            )}
            <Segmented
              value={editorMode}
              options={[
                { label: '表单模式', value: 'form' },
                { label: 'YAML 源码', value: 'yaml' },
              ]}
              onChange={(value) => {
                if (value === 'form' || value === 'yaml') switchMode(value)
              }}
            />
          </Space>
          {policyError ? <Alert type="warning" showIcon message={policyError} /> : null}
          {manifestError ? <Alert type="error" showIcon message={manifestError} /> : null}
          {lockError ? <Alert type="error" showIcon message={`artifacts.lock：${lockError}`} /> : null}
          {!ready ? (
            loadError ? <Alert type="error" showIcon message={loadError} /> : <Spin />
          ) : (
            <div key={draftGeneration}>
              {editorBody}
              <div style={{ marginTop: 20 }}>
                <Tabs
                  items={[
                    {
                      key: 'templates',
                      label: `templates (${Object.keys(templates).length})`,
                      children: (
                        <MemberEditor
                          prefix="templates/"
                          files={templates}
                          extra={<TemplateReference />}
                          onChange={(next) => {
                            noteEdit()
                            setTemplates(next)
                          }}
                        />
                      ),
                    },
                    {
                      key: 'scripts',
                      label: `scripts (${Object.keys(scripts).length})`,
                      children: (
                        <MemberEditor
                          prefix="scripts/"
                          files={scripts}
                          extra={
                            Object.keys(scripts).length > 0 ? (
                              <Alert
                                type="warning"
                                showIcon
                                message="包含 scripts/ 时不能未签名直接导入"
                                description="未签名安装包禁止直接导入当前站点。请使用本站签名密钥并填写 TOTP 动态码签名，或导出安装包后在外部签名再导入。"
                              />
                            ) : null
                          }
                          onChange={(next) => {
                            noteEdit()
                            setScripts(next)
                          }}
                        />
                      ),
                    },
                  ]}
                />
              </div>
            </div>
          )}
          {preview ? (
            <Collapse
              defaultActiveKey={previewStale ? [] : ['preview']}
              items={[
                {
                  key: 'preview',
                  label: (
                    <Space wrap>
                      <span>渲染预览</span>
                      {preview.target_id ? <Typography.Text code>{preview.target_id}</Typography.Text> : <span>无目标 ID</span>}
                      <PreviewStatus status={preview.existing_status} />
                      {previewStale ? <Tag>内容已变更</Tag> : null}
                    </Space>
                  ),
                  children: (
                    <Space direction="vertical" size={8} style={{ width: '100%' }}>
                      {previewStale ? <Alert type="info" showIcon message="内容已修改。导入冲突以重新校验后的结果为准；未重新校验时，服务端 409 会显示在这里。" /> : null}
                      {(preview.errors ?? []).length > 0 ? <Alert type="error" showIcon message={(preview.errors ?? []).join('；')} /> : null}
                      {(preview.missing_artifacts ?? []).length > 0 ? (
                        <Alert type="warning" showIcon message={`缺少制品：${(preview.missing_artifacts ?? []).join(', ')}`} />
                      ) : null}
                      <div>脚本：{preview.has_scripts ? '有' : '无'}</div>
                      <UsageLine used={preview.used_by} />
                      {rendered.length === 0 ? (
                        <Typography.Text type="secondary">没有渲染出的模板</Typography.Text>
                      ) : (
                        rendered.map(([path, text]) => (
                          <div key={path}>
                            <Typography.Text code>{path}</Typography.Text>
                            <pre className="mono" style={previewStyle()}>
                              {text}
                            </pre>
                          </div>
                        ))
                      )}
                    </Space>
                  ),
                },
              ]}
            />
          ) : null}
        </Space>
      </Drawer>
      <ArtifactUploadModal open={uploadOpen} onClose={() => setUploadOpen(false)} onUploaded={attachArtifact} />
      <Modal
        open={pendingPreset != null}
        title="更换起步模板"
        okText="替换"
        cancelText="取消"
        onCancel={() => setPendingPreset(null)}
        onOk={() => {
          if (!pendingPreset) return
          commitDraft(draftFromSource(buildStarterPreset(pendingPreset)))
          setSelectedPreset(pendingPreset)
          setPendingPreset(null)
        }}
      >
        更换为「{pendingPreset ? presetLabel(pendingPreset) : ''}」会替换当前清单、锁、模板和脚本。
      </Modal>
      <Modal
        open={replaceOpen}
        title="覆盖已有安装包"
        okText="覆盖导入"
        cancelText="取消"
        confirmLoading={importing}
        onCancel={() => {
          if (!importing) setReplaceOpen(false)
        }}
        onOk={() => {
          const input = pendingImport.current
          if (input) void runImport(input)
        }}
      >
        目标 {preview?.target_id || '安装包'} 已在库中且可以替换。导入会覆盖该版本。
      </Modal>
      <Modal
        open={importedId != null}
        title="已导入安装包"
        maskClosable={false}
        onCancel={() => finishImport(false)}
        footer={
          <Space>
            <Button onClick={() => finishImport(false)}>完成</Button>
            <Button type="primary" onClick={() => finishImport(true)}>
              立即部署
            </Button>
          </Space>
        }
      >
        安装包 <Typography.Text code>{importedId}</Typography.Text> 已写入当前站点。
      </Modal>
    </>
  )
}
