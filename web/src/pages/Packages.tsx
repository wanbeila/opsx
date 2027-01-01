import { useCallback, useEffect, useState, type ReactNode } from 'react'
import { Link } from 'react-router-dom'
import {
  Alert,
  Button,
  Checkbox,
  Drawer,
  Input,
  Modal,
  Popconfirm,
  Progress,
  Radio,
  Select,
  Space,
  Spin,
  Table,
  Tabs,
  Tag,
  Tooltip,
  Typography,
  Upload,
  message,
} from 'antd'
import type { TableProps } from 'antd'
import axios from 'axios'
import {
  apiErrorMessage,
  notifyError,
  isSilentAuthError,
  redirectToLogin,
  addTrustedKey,
  createSigningKey,
  deleteArtifact,
  deletePackage,
  deleteSigningKey,
  getPackage,
  getSettings,
  importPackage,
  listArtifacts,
  listPackages,
  listSigningKeys,
  listTrustedKeys,
  removeTrustedKey,
  signPackage,
  totpStatus,
  uploadArtifact,
  type ArtifactView,
  type PackageDetail,
  type PackageUsage,
  type PackageView,
  type SigningKeyView,
  type TrustedKeyView,
} from '../api/client'
import { TABLE_SCROLL_Y } from '../layout'
import DeployPackageModal from '../components/DeployPackageModal'
import PackageBuilderModal from '../components/PackageBuilderModal'

type PackagesTab = 'packages' | 'artifacts' | 'keys'
type UnsignedPolicy = 'loading' | 'allowed' | 'denied' | 'unknown'
type SigningSource = 'generate' | 'import'
type ImportDecision = 'cancel' | 'import' | 'replace' | 'unreadable'

const UNREADABLE_PACKAGE_ID =
  '无法读取安装包 ID，导入未发送。请确认归档是 gzip 或 tar，且 package.yaml 的 metadata 含有 name、version、revision。'

const trustColors: Record<string, string> = {
  builtin: 'blue',
  signed: 'green',
  unsigned: 'default',
}

function formatTime(iso: string): string {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return '—'
  return d.toLocaleString('zh-CN', { hour12: false })
}

function formatBytes(n: number): string {
  if (!Number.isFinite(n) || n < 0) return '—'
  if (n === 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB']
  let value = n
  let index = 0
  while (value >= 1024 && index < units.length - 1) {
    value /= 1024
    index += 1
  }
  const digits = value >= 100 || index === 0 ? 0 : 1
  return `${value.toFixed(digits)} ${units[index]}`
}

function parsePackagesTab(value: string): PackagesTab {
  switch (value) {
    case 'packages':
    case 'artifacts':
    case 'keys':
      return value
    default:
      return 'packages'
  }
}

function isSixDigit(code: string): boolean {
  return /^\d{6}$/.test(code)
}

async function blobErrorMessage(data: Blob): Promise<string | null> {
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

// signPackage uses responseType blob, so a failed sign leaves {error} inside
// a Blob that apiErrorMessage cannot read.
async function signFailureText(err: unknown, fallback: string): Promise<string> {
  if (isSilentAuthError(err)) return ''
  if (axios.isAxiosError(err) && err.response?.data instanceof Blob) {
    const decoded = await blobErrorMessage(err.response.data)
    if (decoded === 'unauthorized') {
      redirectToLogin()
      return ''
    }
    if (decoded) return decoded
  }
  return apiErrorMessage(err, fallback)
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

function signatureFilename(archiveName: string): string {
  const base = archiveName.trim() || 'package.opsx'
  return base.toLowerCase().endsWith('.opsx') ? `${base}.sig` : `${base}.opsx.sig`
}

function pemFilename(name: string, keyID: string): string {
  const raw = (name.trim() || keyID).replace(/[\\/:*?"<>|]+/g, '_')
  return raw.toLowerCase().endsWith('.pem') ? raw : `${raw}.pem`
}

function downloadText(filename: string, content: string) {
  const body = content.endsWith('\n') ? content : `${content}\n`
  downloadBlob(new Blob([body], { type: 'application/x-pem-file' }), filename)
}

function concatBytes(chunks: Uint8Array[]): Uint8Array {
  let total = 0
  for (const chunk of chunks) total += chunk.byteLength
  const out = new Uint8Array(total)
  let offset = 0
  for (const chunk of chunks) {
    out.set(chunk, offset)
    offset += chunk.byteLength
  }
  return out
}

function cString(bytes: Uint8Array): string {
  const end = bytes.indexOf(0)
  return new TextDecoder().decode(end >= 0 ? bytes.subarray(0, end) : bytes)
}

// safePlain is a single-line plain scalar whose text is the string
// go.yaml.in/yaml/v3 stores for a string field. Quotes, anchors, aliases,
// tags, and block scalars are refused: those forms are not decoded here,
// and a guessed value can name a different package than ParsePackage.
function safePlain(raw: string): string | null {
  let value = raw.trim()
  const hash = value.search(/[ \t]#/)
  if (hash >= 0) value = value.slice(0, hash).trim()
  if (!/^[A-Za-z0-9][A-Za-z0-9._+-]*$/.test(value)) return null
  return value
}

function packageIDFromFields(name: string, version: string, revision: string): string | null {
  if (!/^[A-Za-z0-9][A-Za-z0-9._+-]*$/.test(name)) return null
  if (!/^[A-Za-z0-9][A-Za-z0-9._+-]*$/.test(version)) return null
  // Canonical decimal only. Leading zeros are octal to ParseInt(..., 0),
  // and floats are truncated when unmarshalled into an int.
  if (!/^(?:0|[1-9][0-9]*)$/.test(revision)) return null
  const revisionNumber = Number(revision)
  if (!Number.isSafeInteger(revisionNumber) || revisionNumber < 0) return null
  return `${name}-${version}-${revisionNumber}`
}

// flowIdentity reads `{ name: ..., version: ..., revision: ... }` when every
// value is a safe plain scalar. Nested flow, quotes, and anchors are refused.
function flowIdentity(text: string): Record<string, string> | null {
  const start = text.indexOf('{')
  if (start < 0) return null
  let depth = 0
  let end = -1
  for (let i = start; i < text.length; i++) {
    const ch = text[i]
    if (ch === '{') depth += 1
    if (ch === '}') {
      depth -= 1
      if (depth === 0) {
        end = i
        break
      }
    }
  }
  if (end < 0 || depth !== 0) return null
  const inner = text.slice(start + 1, end)
  if (inner.includes('{') || /[[\]&*!|>#"'`\\]/.test(inner)) return null
  const fields: Record<string, string> = {}
  for (const part of inner.split(',')) {
    const trimmed = part.trim()
    if (!trimmed) continue
    const match = /^([A-Za-z0-9_]+):\s*(.*)$/.exec(trimmed)
    if (!match) return null
    const key = match[1]
    const value = safePlain(match[2] ?? '')
    if (!key || value == null) return null
    if (key !== 'name' && key !== 'version' && key !== 'revision') continue
    if (fields[key] != null) return null
    fields[key] = value
  }
  return fields
}

function packageIDFromManifest(text: string): string | null {
  if (text.includes('\0')) return null
  let inMeta = false
  let metaIndent = 0
  let childIndent = -1
  let started = false
  let name = ''
  let version = ''
  let revision = ''
  const seen = { name: false, version: false, revision: false }
  for (const line of text.split(/\r?\n/)) {
    if (line.includes('\t')) return null
    if (!line.trim() || line.trimStart().startsWith('#')) continue
    const indent = line.length - line.trimStart().length
    const trimmed = line.trim()
    if (trimmed === '---' || trimmed === '...') {
      if (!started) continue
      break
    }
    if (trimmed.startsWith('%')) return null
    started = true
    if (!inMeta) {
      if (trimmed === 'metadata:' || trimmed.startsWith('metadata:')) {
        const rest = trimmed.slice('metadata:'.length).trim()
        if (rest.startsWith('{')) {
          const fields = flowIdentity(rest)
          if (!fields) return null
          return packageIDFromFields(fields.name ?? '', fields.version ?? '', fields.revision ?? '')
        }
        if (rest.startsWith('#') || rest === '') {
          inMeta = true
          metaIndent = indent
          continue
        }
        return null
      }
      continue
    }
    if (indent <= metaIndent) break
    if (childIndent < 0) childIndent = indent
    if (indent > childIndent) continue
    if (indent < childIndent) return null
    const match = /^([A-Za-z0-9_]+):\s*(.*)$/.exec(trimmed)
    if (!match) return null
    const key = match[1]
    if (key === 'name' || key === 'version' || key === 'revision') {
      if (seen[key]) return null
      const value = safePlain(match[2] ?? '')
      if (value == null) return null
      seen[key] = true
      switch (key) {
        case 'name':
          name = value
          break
        case 'version':
          version = value
          break
        case 'revision':
          revision = value
          break
        default: {
          const unexpected: never = key
          return unexpected
        }
      }
    }
  }
  return packageIDFromFields(name, version, revision)
}

const PEEK_LIMIT = 2 * 1024 * 1024
const TAR_BLOCK = 512

function isZeroBlock(header: Uint8Array): boolean {
  for (const byte of header) {
    if (byte !== 0) return false
  }
  return true
}

function trimTarNumeric(field: Uint8Array): string {
  let start = 0
  let end = field.length
  while (start < end && (field[start] === 0x20 || field[start] === 0)) start += 1
  while (end > start && (field[end - 1] === 0x20 || field[end - 1] === 0)) end -= 1
  return cString(field.subarray(start, end))
}

// headerChecksumOK matches archive/tar: the checksum field is treated as
// spaces, and either the unsigned or the historic signed sum is accepted.
function headerChecksumOK(header: Uint8Array): boolean {
  let unsigned = 0
  let signed = 0
  for (let i = 0; i < TAR_BLOCK; i += 1) {
    const raw = i >= 148 && i < 156 ? 0x20 : (header[i] ?? 0)
    unsigned += raw
    signed += raw < 128 ? raw : raw - 256
  }
  const digits = trimTarNumeric(header.subarray(148, 156))
  if (!/^[0-7]+$/.test(digits)) return false
  const value = Number.parseInt(digits, 8)
  return value === unsigned || value === signed
}

// tarOctalSize reads the ustar size field. A base-256 size is refused
// rather than guessed.
function tarOctalSize(header: Uint8Array): number | null {
  const field = header.subarray(124, 136)
  if ((field[0] ?? 0) & 0x80) return null
  const text = trimTarNumeric(field)
  if (text === '') return 0
  if (!/^[0-7]+$/.test(text)) return null
  const size = Number.parseInt(text, 8)
  if (!Number.isSafeInteger(size) || size < 0) return null
  return size
}

// tarMemberName returns the ustar name. GNU headers store a different
// prefix layout, so they are refused (null) instead of decoded.
function tarMemberName(header: Uint8Array): string | null {
  const name = cString(header.subarray(0, 100))
  const magic = header.subarray(257, 263)
  const ustar =
    magic[0] === 0x75 && magic[1] === 0x73 && magic[2] === 0x74 && magic[3] === 0x61 && magic[4] === 0x72
  if (!ustar) return name
  if (magic[5] !== 0) return null
  const prefix = cString(header.subarray(345, 500))
  return prefix ? `${prefix}/${name}` : name
}

// cleanArchiveName matches pkgimport.cleanEntryName for names the importer
// will keep. Anything it would reject is null.
function cleanArchiveName(name: string): string | null {
  if (name === '' || name.includes('\\') || name.startsWith('/')) return null
  if (name.length >= 2 && name.charCodeAt(1) === 0x3a) return null
  const parts: string[] = []
  for (const elem of name.split('/')) {
    if (elem === '..') return null
    if (elem === '' || elem === '.') continue
    parts.push(elem)
  }
  const cleaned = parts.join('/')
  if (cleaned === '' || cleaned === '..' || cleaned.startsWith('../')) return null
  return cleaned
}

// readPackageYAML returns the regular package.yaml member. Pax and GNU
// long-name headers are hidden by archive/tar and can rename the next
// member, so the peek stops instead of posting a different id. Other
// non-regular headers are not the manifest; the importer rejects them.
function readPackageYAML(tar: Uint8Array): Uint8Array | null {
  let offset = 0
  while (offset + TAR_BLOCK <= tar.length) {
    const header = tar.subarray(offset, offset + TAR_BLOCK)
    if (isZeroBlock(header)) return null
    if (!headerChecksumOK(header)) return null
    const size = tarOctalSize(header)
    if (size == null) return null
    const dataStart = offset + TAR_BLOCK
    const padded = Math.ceil(size / TAR_BLOCK) * TAR_BLOCK
    const typeflag = header[156] ?? 0
    // 'x' pax, 'g' global pax, 'L' GNU long name, 'K' GNU long link.
    if (typeflag === 0x78 || typeflag === 0x67 || typeflag === 0x4c || typeflag === 0x4b) return null
    const rawName = tarMemberName(header)
    if (rawName == null) return null
    const directory = typeflag === 0x35 || (typeflag === 0x00 && rawName.endsWith('/'))
    const regular = typeflag === 0x30 || (typeflag === 0x00 && !rawName.endsWith('/'))
    if (!regular && !directory) return null
    if (regular) {
      const cleaned = cleanArchiveName(rawName)
      if (cleaned == null) return null
      if (cleaned === 'package.yaml') {
        if (size > 1024 * 1024 || dataStart + size > tar.length) return null
        return tar.subarray(dataStart, dataStart + size)
      }
    }
    if (dataStart + padded > tar.length) return null
    offset = dataStart + padded
  }
  return null
}

function idFromTar(tar: Uint8Array): string | null {
  const yaml = readPackageYAML(tar)
  if (!yaml) return null
  let text: string
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(yaml)
  } catch {
    return null
  }
  return packageIDFromManifest(text)
}

async function inflateGzipPrefix(file: File): Promise<Uint8Array | null> {
  if (typeof DecompressionStream === 'undefined') return null
  let reader: ReadableStreamDefaultReader<Uint8Array> | null = null
  const chunks: Uint8Array[] = []
  let total = 0
  try {
    reader = file.stream().pipeThrough(new DecompressionStream('gzip')).getReader()
    while (total < PEEK_LIMIT) {
      const { done, value } = await reader.read()
      if (done) break
      if (!value) continue
      chunks.push(value)
      total += value.byteLength
    }
  } catch {
    if (chunks.length === 0) return null
  } finally {
    await reader?.cancel().catch(() => undefined)
  }
  if (chunks.length === 0) return null
  return concatBytes(chunks)
}

async function peekPackageID(file: File): Promise<string | null> {
  const head = new Uint8Array(await file.slice(0, 2).arrayBuffer())
  const gzip = head.length >= 2 && head[0] === 0x1f && head[1] === 0x8b
  if (gzip) {
    const inflated = await inflateGzipPrefix(file)
    if (!inflated) return null
    return idFromTar(inflated)
  }
  const raw = new Uint8Array(await file.slice(0, PEEK_LIMIT).arrayBuffer())
  return idFromTar(raw)
}

function confirmOverwrite(id: string): Promise<boolean> {
  return new Promise((resolve) => {
    let settled = false
    const finish = (ok: boolean) => {
      if (settled) return
      settled = true
      resolve(ok)
    }
    Modal.confirm({
      title: '覆盖已有安装包',
      content: `安装包 ${id} 已存在且未被部署或纳管引用。继续导入将覆盖它。`,
      okText: '覆盖',
      cancelText: '取消',
      onOk: () => finish(true),
      onCancel: () => finish(false),
    })
  })
}

async function replaceDecision(archive: File, known: PackageView[]): Promise<ImportDecision> {
  let id: string | null
  try {
    id = await peekPackageID(archive)
  } catch {
    id = null
  }
  // A same-id reimport of an unreferenced package is HTTP 200, not 409.
  // Uploading without an id would overwrite that package with no prompt.
  if (!id) return 'unreadable'
  const existing = known.find((pkg) => pkg.id === id)
  if (existing?.trust === 'builtin') return 'import'
  try {
    const res = await getPackage(id)
    if (res.data.package.trust === 'builtin') return 'import'
    const used = res.data.used_by
    const deployments = used?.deployments ?? []
    const adoptions = used?.adoptions ?? []
    if (deployments.length > 0 || adoptions.length > 0) return 'import'
  } catch (err) {
    if (axios.isAxiosError(err) && err.response?.status === 404) return 'import'
    notifyError(message, err, '读取安装包引用失败')
    return 'cancel'
  }
  const ok = await confirmOverwrite(id)
  return ok ? 'replace' : 'cancel'
}

function unsignedBanner(policy: UnsignedPolicy): ReactNode {
  switch (policy) {
    case 'loading':
      return <Alert type="info" showIcon message="正在读取是否允许未签名安装包…" />
    case 'denied':
      return (
        <Alert
          type="warning"
          showIcon
          message="当前站点拒绝未签名安装包"
          description={
            <>
              未附带 .sig 的安装包会被拒绝。可在 <Link to="/settings">系统设置</Link> 中开启「允许未签名安装包」。
            </>
          }
        />
      )
    case 'allowed':
      return (
        <Alert
          type="info"
          showIcon
          message="当前站点允许导入未签名安装包"
          description="包含 scripts/ 的未签名安装包仍会被拒绝。"
        />
      )
    case 'unknown':
      return (
        <Alert
          type="warning"
          showIcon
          message="未能读取「允许未签名安装包」设置"
          description={
            <>
              请到 <Link to="/settings">系统设置</Link> 确认后再导入未签名安装包。
            </>
          }
        />
      )
    default: {
      const unexpected: never = policy
      return unexpected
    }
  }
}

function signingSourceBody(source: SigningSource, pem: string, onPem: (value: string) => void): ReactNode {
  switch (source) {
    case 'generate':
      return <Typography.Text type="secondary">将在本站生成新的 ed25519 签名密钥，私钥密封保存。</Typography.Text>
    case 'import':
      return (
        <Input.TextArea
          rows={8}
          value={pem}
          placeholder={'-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----'}
          onChange={(event) => onPem(event.target.value)}
        />
      )
    default: {
      const unexpected: never = source
      return unexpected
    }
  }
}

function TotpDisabledAlert({ enabled }: { enabled: boolean | null }) {
  if (enabled !== false) return null
  return (
    <Alert
      type="warning"
      showIcon
      message="当前账号未开启两步验证"
      description={
        <>
          请先到 <Link to="/security">个人安全</Link> 开启 TOTP，再执行签名或托管密钥操作。
        </>
      }
    />
  )
}

function FileText({ text }: { text: string }) {
  return (
    <pre
      style={{
        margin: 0,
        maxHeight: 480,
        overflow: 'auto',
        padding: 12,
        background: '#fafafa',
        border: '1px solid #f0f0f0',
        borderRadius: 6,
        fontFamily: "'JetBrains Mono', ui-monospace, monospace",
        fontSize: 12,
        whiteSpace: 'pre-wrap',
        wordBreak: 'break-word',
      }}
    >
      {text || '（空）'}
    </pre>
  )
}

function UsageTags({ used }: { used: PackageUsage }) {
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

function archiveFileList(file: File | null, uid: string) {
  if (!file) return []
  return [{ uid, name: file.name, status: 'done' as const }]
}

export default function Packages() {
  const [tab, setTab] = useState<PackagesTab>('packages')
  const [packages, setPackages] = useState<PackageView[]>([])
  const [packageLoading, setPackageLoading] = useState(false)
  const [artifacts, setArtifacts] = useState<ArtifactView[]>([])
  const [artifactLoading, setArtifactLoading] = useState(false)
  const [signingKeys, setSigningKeys] = useState<SigningKeyView[]>([])
  const [trustedKeys, setTrustedKeys] = useState<TrustedKeyView[]>([])
  const [keysLoading, setKeysLoading] = useState(false)
  const [totpEnabled, setTotpEnabled] = useState<boolean | null>(null)
  const [trustingID, setTrustingID] = useState<string | null>(null)
  const [deployID, setDeployID] = useState<string | null>(null)
  const [builderOpen, setBuilderOpen] = useState(false)
  const [builderCloneId, setBuilderCloneId] = useState<string | null>(null)
  const [detailID, setDetailID] = useState<string | null>(null)
  const [detail, setDetail] = useState<PackageDetail | null>(null)
  const [detailLoading, setDetailLoading] = useState(false)

  const [importOpen, setImportOpen] = useState(false)
  const [archive, setArchive] = useState<File | null>(null)
  const [sig, setSig] = useState<File | null>(null)
  const [unsignedPolicy, setUnsignedPolicy] = useState<UnsignedPolicy>('loading')
  const [importBusy, setImportBusy] = useState(false)
  const [importError, setImportError] = useState('')

  const [signOpen, setSignOpen] = useState(false)
  const [signArchive, setSignArchive] = useState<File | null>(null)
  const [signKeyID, setSignKeyID] = useState('')
  const [signCode, setSignCode] = useState('')
  const [signBusy, setSignBusy] = useState(false)
  const [signError, setSignError] = useState('')

  const [artifactOpen, setArtifactOpen] = useState(false)
  const [artifactFile, setArtifactFile] = useState<File | null>(null)
  const [artifactName, setArtifactName] = useState('')
  const [artifactPct, setArtifactPct] = useState<number | null>(null)
  const [artifactResult, setArtifactResult] = useState<{ sha256: string; deduplicated: boolean } | null>(null)
  const [artifactBusy, setArtifactBusy] = useState(false)
  const [artifactError, setArtifactError] = useState('')

  const [createKeyOpen, setCreateKeyOpen] = useState(false)
  const [keyName, setKeyName] = useState('')
  const [keySource, setKeySource] = useState<SigningSource>('generate')
  const [keyPem, setKeyPem] = useState('')
  const [autoTrust, setAutoTrust] = useState(false)
  const [keyCode, setKeyCode] = useState('')
  const [keyBusy, setKeyBusy] = useState(false)
  const [keyError, setKeyError] = useState('')

  const [deleteKey, setDeleteKey] = useState<SigningKeyView | null>(null)
  const [deleteCode, setDeleteCode] = useState('')
  const [deleteBusy, setDeleteBusy] = useState(false)
  const [deleteError, setDeleteError] = useState('')

  const [trustOpen, setTrustOpen] = useState(false)
  const [trustName, setTrustName] = useState('')
  const [trustPem, setTrustPem] = useState('')
  const [trustBusy, setTrustBusy] = useState(false)
  const [trustError, setTrustError] = useState('')

  const refreshPackages = useCallback(async () => {
    setPackageLoading(true)
    try {
      const res = await listPackages()
      setPackages(res.data.packages ?? [])
    } catch (err) {
      notifyError(message, err, '加载安装包列表失败')
    } finally {
      setPackageLoading(false)
    }
  }, [])

  const refreshArtifacts = useCallback(async () => {
    setArtifactLoading(true)
    try {
      const res = await listArtifacts()
      setArtifacts(res.data.artifacts ?? [])
    } catch (err) {
      notifyError(message, err, '加载制品列表失败')
    } finally {
      setArtifactLoading(false)
    }
  }, [])

  const refreshKeys = useCallback(async () => {
    setKeysLoading(true)
    try {
      const [signing, trusted] = await Promise.all([listSigningKeys(), listTrustedKeys()])
      setSigningKeys(signing.data.keys ?? [])
      setTrustedKeys(trusted.data.keys ?? [])
    } catch (err) {
      notifyError(message, err, '加载签名密钥失败')
    } finally {
      setKeysLoading(false)
    }
  }, [])

  const refreshTotp = useCallback(async () => {
    try {
      const res = await totpStatus()
      setTotpEnabled(res.data.enabled)
    } catch (err) {
      notifyError(message, err, '读取两步验证状态失败')
    }
  }, [])

  const loadTab = useCallback(
    async (next: PackagesTab) => {
      switch (next) {
        case 'packages':
          await refreshPackages()
          return
        case 'artifacts':
          await refreshArtifacts()
          return
        case 'keys':
          await refreshKeys()
          return
        default: {
          const unexpected: never = next
          return unexpected
        }
      }
    },
    [refreshPackages, refreshArtifacts, refreshKeys],
  )

  useEffect(() => {
    void loadTab(tab)
  }, [tab, loadTab])

  useEffect(() => {
    if (!detailID) {
      setDetail(null)
      return
    }
    let cancelled = false
    setDetailLoading(true)
    setDetail(null)
    getPackage(detailID)
      .then((res) => {
        if (!cancelled) setDetail(res.data)
      })
      .catch((err) => {
        if (!cancelled) notifyError(message, err, '加载安装包详情失败')
      })
      .finally(() => {
        if (!cancelled) setDetailLoading(false)
      })
    return () => {
      cancelled = true
    }
  }, [detailID])

  const removePackage = async (id: string) => {
    try {
      await deletePackage(id)
      message.success('已删除安装包')
      await refreshPackages()
    } catch (err) {
      // 409 body names the referencing deployment, adoption, or bundle.
      notifyError(message, err, '删除安装包失败')
    }
  }

  const removeArtifact = async (sha256: string) => {
    try {
      await deleteArtifact(sha256)
      message.success('已删除制品')
      await refreshArtifacts()
    } catch (err) {
      // 409 body lists the package ids that still reference this digest.
      notifyError(message, err, '删除制品失败')
    }
  }

  const removeTrusted = async (keyID: string) => {
    try {
      await removeTrustedKey(keyID)
      message.success('已删除受信公钥')
      await refreshKeys()
    } catch (err) {
      notifyError(message, err, '删除受信公钥失败')
    }
  }

  const trustSigningKey = async (row: SigningKeyView) => {
    setTrustingID(row.key_id)
    try {
      await addTrustedKey(row.name, row.pubkey_pem)
      message.success('已加入受信公钥')
      await refreshKeys()
    } catch (err) {
      notifyError(message, err, '加入受信公钥失败')
    } finally {
      setTrustingID(null)
    }
  }

  const openImport = () => {
    setArchive(null)
    setSig(null)
    setImportError('')
    setUnsignedPolicy('loading')
    setImportOpen(true)
    void getSettings()
      .then((res) => {
        setUnsignedPolicy(res.data.settings.allow_unsigned_packages === 'true' ? 'allowed' : 'denied')
      })
      .catch((err) => {
        setUnsignedPolicy('unknown')
        notifyError(message, err, '读取站点设置失败')
      })
  }

  const submitImport = async () => {
    if (!archive) {
      setImportError('请选择 .opsx 安装包')
      return
    }
    setImportBusy(true)
    setImportError('')
    try {
      const decision = await replaceDecision(archive, packages)
      switch (decision) {
        case 'cancel':
          return
        case 'unreadable':
          setImportError(UNREADABLE_PACKAGE_ID)
          return
        case 'import':
        case 'replace':
          break
        default: {
          const unexpected: never = decision
          return unexpected
        }
      }
      const res = await importPackage(archive, sig)
      const verb = decision === 'replace' ? '已覆盖安装包' : '已导入安装包'
      message.success(`${verb} ${res.data.package.id}`)
      setImportOpen(false)
      await refreshPackages()
    } catch (err) {
      const text = apiErrorMessage(err, '导入安装包失败')
      if (text) setImportError(text)
    } finally {
      setImportBusy(false)
    }
  }

  const openSign = () => {
    setSignArchive(null)
    setSignKeyID('')
    setSignCode('')
    setSignError('')
    setSignOpen(true)
    void refreshKeys()
    void refreshTotp()
  }

  const submitSign = async () => {
    if (!signArchive) {
      setSignError('请选择 .opsx 安装包')
      return
    }
    if (!signKeyID) {
      setSignError('请选择托管签名密钥')
      return
    }
    if (!isSixDigit(signCode)) {
      setSignError('请输入 6 位动态码')
      return
    }
    setSignBusy(true)
    setSignError('')
    try {
      const res = await signPackage(signArchive, signKeyID, signCode)
      downloadBlob(res.data, signatureFilename(signArchive.name))
      message.success('已下载签名文件')
      setSignOpen(false)
    } catch (err) {
      const text = await signFailureText(err, '签名失败')
      if (text) setSignError(text)
    } finally {
      setSignBusy(false)
    }
  }

  const openArtifact = () => {
    setArtifactFile(null)
    setArtifactName('')
    setArtifactPct(null)
    setArtifactResult(null)
    setArtifactError('')
    setArtifactOpen(true)
  }

  const submitArtifact = async () => {
    if (!artifactFile) {
      setArtifactError('请选择要上传的文件')
      return
    }
    setArtifactBusy(true)
    setArtifactError('')
    setArtifactResult(null)
    setArtifactPct(0)
    try {
      const name = artifactName.trim()
      const res = await uploadArtifact(artifactFile, name || undefined, setArtifactPct)
      setArtifactPct(100)
      setArtifactResult({ sha256: res.data.artifact.sha256, deduplicated: res.data.deduplicated })
      message.success('制品已上传')
      await refreshArtifacts()
    } catch (err) {
      setArtifactPct(null)
      const text = apiErrorMessage(err, '上传制品失败')
      if (text) setArtifactError(text)
    } finally {
      setArtifactBusy(false)
    }
  }

  const openCreateKey = () => {
    setKeyName('')
    setKeySource('generate')
    setKeyPem('')
    setAutoTrust(false)
    setKeyCode('')
    setKeyError('')
    setCreateKeyOpen(true)
    void refreshTotp()
  }

  const submitCreateKey = async () => {
    const name = keyName.trim()
    if (!name) {
      setKeyError('请填写密钥名称')
      return
    }
    if (keySource === 'import' && !keyPem.includes('PRIVATE KEY')) {
      setKeyError('请粘贴 PKCS8 PEM 私钥')
      return
    }
    if (!isSixDigit(keyCode)) {
      setKeyError('请输入 6 位动态码')
      return
    }
    setKeyBusy(true)
    setKeyError('')
    try {
      await createSigningKey({
        name,
        totp_code: keyCode,
        private_key_pem: keySource === 'import' ? keyPem.trim() : undefined,
        auto_trust: autoTrust,
      })
      message.success('已保存签名密钥')
      setCreateKeyOpen(false)
      await refreshKeys()
    } catch (err) {
      const text = apiErrorMessage(err, '保存签名密钥失败')
      if (text) setKeyError(text)
    } finally {
      setKeyBusy(false)
    }
  }

  const submitDeleteKey = async () => {
    if (!deleteKey) return
    if (!isSixDigit(deleteCode)) {
      setDeleteError('请输入 6 位动态码')
      return
    }
    setDeleteBusy(true)
    setDeleteError('')
    try {
      await deleteSigningKey(deleteKey.key_id, deleteCode)
      message.success('已删除签名密钥')
      setDeleteKey(null)
      await refreshKeys()
    } catch (err) {
      const text = apiErrorMessage(err, '删除签名密钥失败')
      if (text) setDeleteError(text)
    } finally {
      setDeleteBusy(false)
    }
  }

  const openTrust = () => {
    setTrustName('')
    setTrustPem('')
    setTrustError('')
    setTrustOpen(true)
  }

  const submitTrust = async () => {
    const name = trustName.trim()
    const pem = trustPem.trim()
    if (!name) {
      setTrustError('请填写公钥名称')
      return
    }
    if (!pem.includes('PUBLIC KEY')) {
      setTrustError('请粘贴或选择 PEM 公钥')
      return
    }
    setTrustBusy(true)
    setTrustError('')
    try {
      await addTrustedKey(name, pem)
      message.success('已添加受信公钥')
      setTrustOpen(false)
      await refreshKeys()
    } catch (err) {
      const text = apiErrorMessage(err, '添加受信公钥失败')
      if (text) setTrustError(text)
    } finally {
      setTrustBusy(false)
    }
  }

  const openBuilder = (cloneFromId: string | null) => {
    setBuilderCloneId(cloneFromId)
    setBuilderOpen(true)
  }

  const packageColumns: TableProps<PackageView>['columns'] = [
    { title: 'ID', dataIndex: 'id', render: (v: string) => <Typography.Text code>{v}</Typography.Text> },
    { title: '名称', dataIndex: 'name' },
    { title: '版本', dataIndex: 'version', render: (v: string, row) => `${v}-${row.revision}` },
    {
      title: '信任级别',
      dataIndex: 'trust',
      width: 110,
      render: (trust: string) => <Tag color={trustColors[trust] ?? 'default'}>{trust}</Tag>,
    },
    {
      title: '签名者 Key ID',
      dataIndex: 'signer_key_id',
      render: (v: string) => (v ? <Typography.Text code>{v}</Typography.Text> : '—'),
    },
    { title: '创建时间', dataIndex: 'created_at', width: 180, render: (v: string) => formatTime(v) },
    {
      title: '操作',
      width: 300,
      render: (_: unknown, row) => (
        <Space size={4} wrap>
          <Button size="small" onClick={() => setDetailID(row.id)}>
            详情
          </Button>
          <Button size="small" onClick={() => openBuilder(row.id)}>
            克隆制作
          </Button>
          <Button size="small" type="primary" onClick={() => setDeployID(row.id)}>
            部署
          </Button>
          <Tooltip title={row.trust === 'builtin' ? '内置安装包不可删除' : undefined}>
            <span>
              <Popconfirm
                title={`确认删除安装包 ${row.id}？`}
                okText="删除"
                cancelText="取消"
                disabled={row.trust === 'builtin'}
                onConfirm={() => removePackage(row.id)}
              >
                <Button size="small" danger disabled={row.trust === 'builtin'}>
                  删除
                </Button>
              </Popconfirm>
            </span>
          </Tooltip>
        </Space>
      ),
    },
  ]

  const artifactColumns: TableProps<ArtifactView>['columns'] = [
    { title: '名称', dataIndex: 'name' },
    {
      title: 'SHA-256',
      dataIndex: 'sha256',
      render: (sha: string) => (
        <Typography.Text code copyable ellipsis={{ tooltip: sha }} style={{ maxWidth: 280 }}>
          {sha}
        </Typography.Text>
      ),
    },
    { title: '大小', dataIndex: 'size', width: 110, render: (size: number) => formatBytes(size) },
    { title: '上传时间', dataIndex: 'created_at', width: 180, render: (v: string) => formatTime(v) },
    {
      title: '操作',
      width: 90,
      render: (_: unknown, row) => (
        <Popconfirm title="确认删除该制品？" okText="删除" cancelText="取消" onConfirm={() => removeArtifact(row.sha256)}>
          <Button size="small" danger>
            删除
          </Button>
        </Popconfirm>
      ),
    },
  ]

  const signingColumns: TableProps<SigningKeyView>['columns'] = [
    { title: '名称', dataIndex: 'name' },
    { title: 'Key ID', dataIndex: 'key_id', render: (v: string) => <Typography.Text code>{v}</Typography.Text> },
    {
      title: '公钥状态',
      dataIndex: 'trusted',
      width: 150,
      render: (trusted: boolean, row) =>
        trusted ? (
          <Tag color="green">已加入受信</Tag>
        ) : (
          <Button size="small" loading={trustingID === row.key_id} onClick={() => void trustSigningKey(row)}>
            加入受信公钥
          </Button>
        ),
    },
    { title: '创建时间', dataIndex: 'created_at', width: 180, render: (v: string) => formatTime(v) },
    {
      title: '操作',
      width: 200,
      render: (_: unknown, row) => (
        <Space size={4} wrap>
          <Button size="small" onClick={() => downloadText(pemFilename(row.name, row.key_id), row.pubkey_pem)}>
            下载公钥 PEM
          </Button>
          <Button
            size="small"
            danger
            onClick={() => {
              setDeleteCode('')
              setDeleteError('')
              setDeleteKey(row)
              void refreshTotp()
            }}
          >
            删除
          </Button>
        </Space>
      ),
    },
  ]

  const trustedColumns: TableProps<TrustedKeyView>['columns'] = [
    { title: '名称', dataIndex: 'name' },
    { title: 'Key ID', dataIndex: 'key_id', render: (v: string) => <Typography.Text code>{v}</Typography.Text> },
    { title: '创建时间', dataIndex: 'created_at', width: 180, render: (v: string) => formatTime(v) },
    {
      title: '操作',
      width: 90,
      render: (_: unknown, row) => (
        <Popconfirm title={`确认删除受信公钥 ${row.name}？`} okText="删除" cancelText="取消" onConfirm={() => removeTrusted(row.key_id)}>
          <Button size="small" danger>
            删除
          </Button>
        </Popconfirm>
      ),
    },
  ]

  const templateTabs = Object.keys(detail?.templates ?? {})
    .sort()
    .map((path) => ({
      key: path,
      label: path,
      children: <FileText text={detail?.templates[path] ?? ''} />,
    }))

  const packagesPane = (
    <>
      <Space style={{ marginBottom: 16 }}>
        <Button type="primary" onClick={() => openBuilder(null)}>
          制作安装包
        </Button>
        <Button type="primary" onClick={openImport}>
          导入安装包
        </Button>
        <Button onClick={openSign}>独立签名</Button>
        <Button onClick={() => void refreshPackages()}>刷新</Button>
      </Space>
      <Table
        rowKey="id"
        size="small"
        loading={packageLoading}
        columns={packageColumns}
        dataSource={packages}
        pagination={false}
        scroll={{ x: 1160, y: TABLE_SCROLL_Y }}
      />
    </>
  )

  const artifactsPane = (
    <>
      <Space style={{ marginBottom: 16 }}>
        <Button type="primary" onClick={openArtifact}>
          上传制品
        </Button>
        <Button onClick={() => void refreshArtifacts()}>刷新</Button>
      </Space>
      <Table
        rowKey="sha256"
        size="small"
        loading={artifactLoading}
        columns={artifactColumns}
        dataSource={artifacts}
        pagination={false}
        scroll={{ x: 860, y: TABLE_SCROLL_Y }}
      />
    </>
  )

  const keysPane = (
    <Space direction="vertical" size={24} style={{ width: '100%' }}>
      <div>
        <Space style={{ marginBottom: 12, width: '100%', justifyContent: 'space-between' }}>
          <Typography.Title level={5} style={{ margin: 0 }}>
            本站托管签名密钥
          </Typography.Title>
          <Space>
            <Button type="primary" onClick={openCreateKey}>
              新建/导入签名密钥
            </Button>
            <Button onClick={() => void refreshKeys()}>刷新</Button>
          </Space>
        </Space>
        <Table
          rowKey="key_id"
          size="small"
          loading={keysLoading}
          columns={signingColumns}
          dataSource={signingKeys}
          pagination={false}
          scroll={{ x: 860 }}
        />
      </div>
      <div>
        <Space style={{ marginBottom: 12, width: '100%', justifyContent: 'space-between' }}>
          <Typography.Title level={5} style={{ margin: 0 }}>
            受信发布者公钥
          </Typography.Title>
          <Button type="primary" onClick={openTrust}>
            添加受信公钥
          </Button>
        </Space>
        <Table
          rowKey="key_id"
          size="small"
          loading={keysLoading}
          columns={trustedColumns}
          dataSource={trustedKeys}
          pagination={false}
          scroll={{ x: 720 }}
        />
      </div>
    </Space>
  )

  let pane: ReactNode
  switch (tab) {
    case 'packages':
      pane = packagesPane
      break
    case 'artifacts':
      pane = artifactsPane
      break
    case 'keys':
      pane = keysPane
      break
    default: {
      const unexpected: never = tab
      pane = unexpected
    }
  }

  return (
    <div>
      <Tabs
        activeKey={tab}
        onChange={(key) => setTab(parsePackagesTab(key))}
        items={[
          { key: 'packages', label: '安装包' },
          { key: 'artifacts', label: '制品库' },
          { key: 'keys', label: '签名与公钥' },
        ]}
      />
      {pane}
      <DeployPackageModal packageID={deployID} onClose={() => setDeployID(null)} />
      <PackageBuilderModal
        open={builderOpen}
        cloneFromId={builderCloneId}
        onClose={() => setBuilderOpen(false)}
        onImportedAndDeploy={(packageId, deployNow) => {
          setBuilderOpen(false)
          void refreshPackages()
          if (deployNow) setDeployID(packageId)
        }}
      />
      <Drawer
        title={detail?.package.id ?? '安装包详情'}
        open={detailID !== null}
        width={760}
        destroyOnClose
        onClose={() => setDetailID(null)}
      >
        {detailLoading ? (
          <Spin />
        ) : detail ? (
          <Space direction="vertical" size={16} style={{ width: '100%' }}>
            <Space size={[16, 8]} wrap>
              <span>名称 {detail.package.name}</span>
              <span>
                版本 {detail.package.version}-{detail.package.revision}
              </span>
              <Tag color={trustColors[detail.package.trust] ?? 'default'}>{detail.package.trust}</Tag>
              <span>签名者 {detail.package.signer_key_id || '—'}</span>
              <span>创建于 {formatTime(detail.package.created_at)}</span>
            </Space>
            <Typography.Text type="secondary">升级或回滚结果不明确时，节点状态显示为待核实。仅推包后当前版本保持不变，待装版本单独显示。</Typography.Text>
            <div>
              <Typography.Text strong>引用</Typography.Text>
              <div style={{ marginTop: 8 }}>
                <UsageTags used={detail.used_by} />
              </div>
            </div>
            <Tabs
              size="small"
              items={[
                { key: 'package.yaml', label: 'package.yaml', children: <FileText text={detail.manifest} /> },
                { key: 'artifacts.lock', label: 'artifacts.lock', children: <FileText text={detail.lock} /> },
                ...templateTabs,
              ]}
            />
          </Space>
        ) : (
          <Typography.Text type="secondary">未能加载安装包详情</Typography.Text>
        )}
      </Drawer>

      <Modal
        title="导入安装包"
        open={importOpen}
        onCancel={() => {
          if (!importBusy) setImportOpen(false)
        }}
        maskClosable={!importBusy}
        closable={!importBusy}
        footer={
          <Space>
            <Button onClick={() => setImportOpen(false)} disabled={importBusy}>
              取消
            </Button>
            <Button type="primary" loading={importBusy} disabled={!archive} onClick={() => void submitImport()}>
              导入
            </Button>
          </Space>
        }
      >
        <Space direction="vertical" size={12} style={{ width: '100%' }}>
          {unsignedBanner(unsignedPolicy)}
          {importError ? <Alert type="error" showIcon message={importError} /> : null}
          <div>
            <Typography.Text>安装包 (.opsx)</Typography.Text>
            <Upload
              accept=".opsx"
              maxCount={1}
              fileList={archiveFileList(archive, 'archive')}
              beforeUpload={(file) => {
                if (!file.name.toLowerCase().endsWith('.opsx')) {
                  message.error('请选择 .opsx 安装包')
                  return Upload.LIST_IGNORE
                }
                setArchive(file)
                setImportError('')
                return false
              }}
              onRemove={() => {
                setArchive(null)
              }}
            >
              <Button>选择 .opsx</Button>
            </Upload>
          </div>
          <div>
            <Typography.Text>分离签名 (.sig，可选)</Typography.Text>
            <Upload
              accept=".sig"
              maxCount={1}
              fileList={archiveFileList(sig, 'sig')}
              beforeUpload={(file) => {
                if (!file.name.toLowerCase().endsWith('.sig')) {
                  message.error('签名文件需为 .sig')
                  return Upload.LIST_IGNORE
                }
                setSig(file)
                setImportError('')
                return false
              }}
              onRemove={() => {
                setSig(null)
              }}
            >
              <Button>选择 .sig</Button>
            </Upload>
          </div>
        </Space>
      </Modal>

      <Modal
        title="独立签名"
        open={signOpen}
        onCancel={() => {
          if (!signBusy) setSignOpen(false)
        }}
        maskClosable={!signBusy}
        closable={!signBusy}
        footer={
          <Space>
            <Button onClick={() => setSignOpen(false)} disabled={signBusy}>
              取消
            </Button>
            <Button
              type="primary"
              loading={signBusy}
              disabled={!signArchive || !signKeyID || !isSixDigit(signCode) || totpEnabled === false}
              onClick={() => void submitSign()}
            >
              签名并下载
            </Button>
          </Space>
        }
      >
        <Space direction="vertical" size={12} style={{ width: '100%' }}>
          <TotpDisabledAlert enabled={totpEnabled} />
          {signError ? <Alert type="error" showIcon message={signError} /> : null}
          <Upload
            accept=".opsx"
            maxCount={1}
            fileList={archiveFileList(signArchive, 'sign-archive')}
            beforeUpload={(file) => {
              if (!file.name.toLowerCase().endsWith('.opsx')) {
                message.error('请选择 .opsx 安装包')
                return Upload.LIST_IGNORE
              }
              setSignArchive(file)
              setSignError('')
              return false
            }}
            onRemove={() => {
              setSignArchive(null)
            }}
          >
            <Button>选择 .opsx</Button>
          </Upload>
          <Select
            showSearch
            optionFilterProp="label"
            placeholder="选择托管签名密钥"
            style={{ width: '100%' }}
            value={signKeyID || undefined}
            onChange={(value) => setSignKeyID(value)}
            options={signingKeys.map((key) => ({
              value: key.key_id,
              label: `${key.name} · ${key.key_id}${key.trusted ? ' · 已加入受信' : ''}`,
            }))}
            notFoundContent="还没有托管签名密钥"
          />
          <Input
            inputMode="numeric"
            autoComplete="one-time-code"
            maxLength={6}
            placeholder="6 位动态码"
            value={signCode}
            onChange={(event) => setSignCode(event.target.value.replace(/\D/g, '').slice(0, 6))}
          />
        </Space>
      </Modal>

      <Modal
        title="上传制品"
        open={artifactOpen}
        onCancel={() => {
          if (!artifactBusy) setArtifactOpen(false)
        }}
        maskClosable={!artifactBusy}
        closable={!artifactBusy}
        footer={
          <Space>
            <Button onClick={() => setArtifactOpen(false)} disabled={artifactBusy}>
              {artifactResult ? '完成' : '取消'}
            </Button>
            {artifactResult ? null : (
              <Button type="primary" loading={artifactBusy} disabled={!artifactFile} onClick={() => void submitArtifact()}>
                上传
              </Button>
            )}
          </Space>
        }
      >
        <Space direction="vertical" size={12} style={{ width: '100%' }}>
          {artifactError ? <Alert type="error" showIcon message={artifactError} /> : null}
          <Upload.Dragger
            maxCount={1}
            multiple={false}
            disabled={artifactBusy}
            fileList={archiveFileList(artifactFile, 'artifact')}
            beforeUpload={(file) => {
              setArtifactFile(file)
              setArtifactResult(null)
              setArtifactError('')
              setArtifactPct(null)
              return false
            }}
            onRemove={() => {
              setArtifactFile(null)
              setArtifactResult(null)
              setArtifactPct(null)
            }}
          >
            <p className="ant-upload-text">点击或拖拽制品文件到此处</p>
            <p className="ant-upload-hint">相同内容会按 SHA-256 去重，已存在时复用原制品</p>
          </Upload.Dragger>
          <Input
            placeholder="自定义制品名称（可选，留空使用文件名）"
            value={artifactName}
            disabled={artifactBusy}
            onChange={(event) => setArtifactName(event.target.value)}
          />
          {artifactPct !== null ? <Progress percent={artifactPct} /> : null}
          {artifactResult ? (
            <Space direction="vertical" size={8} style={{ width: '100%' }}>
              <Typography.Text>
                SHA-256 <Typography.Text code copyable>{artifactResult.sha256}</Typography.Text>
              </Typography.Text>
              {artifactResult.deduplicated ? <Alert type="info" showIcon message="内容已存在，已按 SHA-256 去重复用" /> : null}
            </Space>
          ) : null}
        </Space>
      </Modal>

      <Modal
        title="新建/导入签名密钥"
        open={createKeyOpen}
        onCancel={() => {
          if (!keyBusy) setCreateKeyOpen(false)
        }}
        maskClosable={!keyBusy}
        closable={!keyBusy}
        footer={
          <Space>
            <Button onClick={() => setCreateKeyOpen(false)} disabled={keyBusy}>
              取消
            </Button>
            <Button
              type="primary"
              loading={keyBusy}
              disabled={totpEnabled === false || !isSixDigit(keyCode)}
              onClick={() => void submitCreateKey()}
            >
              保存
            </Button>
          </Space>
        }
      >
        <Space direction="vertical" size={12} style={{ width: '100%' }}>
          <TotpDisabledAlert enabled={totpEnabled} />
          {keyError ? <Alert type="error" showIcon message={keyError} /> : null}
          <Input placeholder="密钥名称" value={keyName} onChange={(event) => setKeyName(event.target.value)} />
          <Radio.Group
            value={keySource}
            onChange={(event) => {
              const value = event.target.value
              if (value === 'generate' || value === 'import') setKeySource(value)
            }}
          >
            <Radio value="generate">自动生成</Radio>
            <Radio value="import">粘贴 PKCS8 PEM</Radio>
          </Radio.Group>
          {signingSourceBody(keySource, keyPem, setKeyPem)}
          <Checkbox checked={autoTrust} onChange={(event) => setAutoTrust(event.target.checked)}>
            创建后把公钥加入受信
          </Checkbox>
          <Input
            inputMode="numeric"
            autoComplete="one-time-code"
            maxLength={6}
            placeholder="6 位动态码"
            value={keyCode}
            onChange={(event) => setKeyCode(event.target.value.replace(/\D/g, '').slice(0, 6))}
          />
        </Space>
      </Modal>

      <Modal
        title={deleteKey ? `删除签名密钥 ${deleteKey.name}` : '删除签名密钥'}
        open={deleteKey !== null}
        onCancel={() => {
          if (!deleteBusy) setDeleteKey(null)
        }}
        maskClosable={!deleteBusy}
        closable={!deleteBusy}
        footer={
          <Space>
            <Button onClick={() => setDeleteKey(null)} disabled={deleteBusy}>
              取消
            </Button>
            <Button
              danger
              type="primary"
              loading={deleteBusy}
              disabled={totpEnabled === false || !isSixDigit(deleteCode)}
              onClick={() => void submitDeleteKey()}
            >
              删除
            </Button>
          </Space>
        }
      >
        <Space direction="vertical" size={12} style={{ width: '100%' }}>
          <TotpDisabledAlert enabled={totpEnabled} />
          <Typography.Text type="secondary">受信公钥会保留，已经签过的安装包仍可验签。</Typography.Text>
          {deleteError ? <Alert type="error" showIcon message={deleteError} /> : null}
          <Input
            inputMode="numeric"
            autoComplete="one-time-code"
            maxLength={6}
            placeholder="6 位动态码"
            value={deleteCode}
            onChange={(event) => setDeleteCode(event.target.value.replace(/\D/g, '').slice(0, 6))}
          />
        </Space>
      </Modal>

      <Modal
        title="添加受信公钥"
        open={trustOpen}
        onCancel={() => {
          if (!trustBusy) setTrustOpen(false)
        }}
        maskClosable={!trustBusy}
        closable={!trustBusy}
        footer={
          <Space>
            <Button onClick={() => setTrustOpen(false)} disabled={trustBusy}>
              取消
            </Button>
            <Button type="primary" loading={trustBusy} onClick={() => void submitTrust()}>
              添加
            </Button>
          </Space>
        }
      >
        <Space direction="vertical" size={12} style={{ width: '100%' }}>
          {trustError ? <Alert type="error" showIcon message={trustError} /> : null}
          <Input placeholder="公钥名称" value={trustName} onChange={(event) => setTrustName(event.target.value)} />
          <Upload
            accept=".pem"
            maxCount={1}
            beforeUpload={(file) => {
              if (!file.name.toLowerCase().endsWith('.pem')) {
                message.error('请选择 .pem 文件')
                return Upload.LIST_IGNORE
              }
              void file.text().then(
                (text) => {
                  setTrustPem(text)
                  setTrustError('')
                },
                () => message.error('读取 PEM 文件失败'),
              )
              return false
            }}
          >
            <Button>选择 .pem 文件</Button>
          </Upload>
          <Input.TextArea
            rows={8}
            value={trustPem}
            placeholder={'或粘贴 PEM 公钥\n-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----'}
            onChange={(event) => setTrustPem(event.target.value)}
          />
        </Space>
      </Modal>
    </div>
  )
}
