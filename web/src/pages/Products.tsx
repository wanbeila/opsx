import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import type { CSSProperties, ReactNode } from 'react'
import {
  Alert,
  Button,
  Card,
  Checkbox,
  Descriptions,
  Drawer,
  Input,
  InputNumber,
  Modal,
  Popconfirm,
  Progress,
  Select,
  Space,
  Spin,
  Upload as FileUpload,
  Steps,
  Switch,
  Table,
  Tag,
  Tooltip,
  Typography,
  message,
} from 'antd'
import type { TableProps } from 'antd'
import { useNavigate } from 'react-router-dom'
import {
  AlertTriangle,
  ArrowRight,
  ArrowUpCircle,
  Boxes,
  Check,
  CheckCircle2,
  Clock,
  DatabaseBackup,
  FileText,
  Info,
  Layers,
  Lock,
  Package,
  Play,
  Plus,
  RefreshCw,
  RotateCcw,
  Shield,
  Upload,
  X,
} from 'lucide-react'
import {
  apiErrorMessage,
  importBundle,
  isSilentAuthError,
  notifyError,
  approvalPending,
  checkRouteConflicts,
  confirmBackup,
  deleteProduct,
  getEnvironments,
  getPackage,
  getProduct,
  installProduct,
  listBundles,
  listExternalServices,
  listGatewayRoutes,
  listNodes,
  listPackages,
  listProducts,
  pendingBackups,
  productPlan,
  retryWhenApproved,
  resumeProduct,
  rollbackProductComponent,
  upgradeProduct,
  type BackupRequest,
  type BundleImportResult,
  type BundleView,
  type EnvironmentView,
  type ExternalServiceView,
  type GatewayRouteView,
  type NodeView,
  type PackageView,
  type ProductView,
  type RouteConflict,
  type RouteEntry,
  type UpgradePlan,
} from '../api/client'
import { asRecord, asStringList, yamlField } from '../lib/yamlmini'
import { TABLE_SCROLL_Y } from '../layout'

// =========================================================================
// Bundle / package manifest parsing
//
// The web bundle ships no YAML library. yamlmini reads block mappings and
// scalar sequences, but bundle manifests lean on flow mappings
// (`postgres: { package: postgres, version: 17.5.0 }`) and sequences of
// maps (`- name: middleware`), which it rejects. The helpers below do a
// scoped, indentation-aware line scan (same philosophy as detectRuntimes
// in Instances.tsx) and fall back to yamlmini for the plain blocks
// (metadata / upgrade / bindings / params). Best-effort throughout: a
// parse failure degrades to manual input, never a crash.
// =========================================================================

interface SLine {
  indent: number
  text: string
}

// stripComment removes a trailing `# ...` comment outside quotes.
function stripComment(line: string): string {
  let inSingle = false
  let inDouble = false
  for (let i = 0; i < line.length; i++) {
    const c = line[i]
    if (inDouble) {
      if (c === '\\') i++
      else if (c === '"') inDouble = false
      continue
    }
    if (inSingle) {
      if (c === "'") inSingle = false
      continue
    }
    if (c === '"') inDouble = true
    else if (c === "'") inSingle = true
    else if (c === '#' && (i === 0 || /\s/.test(line[i - 1]))) return line.slice(0, i)
  }
  return line
}

function manifestLines(src: string): SLine[] {
  const out: SLine[] = []
  for (const raw of src.split(/\r?\n/)) {
    const stripped = stripComment(raw)
    if (!stripped.trim()) continue
    if (/^\s*(---|\.\.\.)\s*$/.test(stripped)) continue
    const indent = stripped.length - stripped.trimStart().length
    out.push({ indent, text: stripped.trim() })
  }
  return out
}

// blockOf collects the indented body of a top-level `key:` block.
function blockOf(lines: SLine[], key: string): SLine[] | null {
  const re = new RegExp(`^${key}:\\s*(.*)$`)
  for (let i = 0; i < lines.length; i++) {
    if (lines[i].indent !== 0) continue
    const m = re.exec(lines[i].text)
    if (!m) continue
    const body: SLine[] = []
    for (let j = i + 1; j < lines.length && lines[j].indent > 0; j++) body.push(lines[j])
    return body
  }
  return null
}

// splitTopLevel splits on a separator outside quotes and nested brackets.
function splitTopLevel(s: string, sep: string): string[] {
  const parts: string[] = []
  let depth = 0
  let inSingle = false
  let inDouble = false
  let start = 0
  for (let i = 0; i < s.length; i++) {
    const c = s[i]
    if (inDouble) {
      if (c === '\\') i++
      else if (c === '"') inDouble = false
      continue
    }
    if (inSingle) {
      if (c === "'") inSingle = false
      continue
    }
    if (c === '"') inDouble = true
    else if (c === "'") inSingle = true
    else if (c === '[' || c === '{') depth++
    else if (c === ']' || c === '}') depth--
    else if (c === sep && depth === 0) {
      parts.push(s.slice(start, i))
      start = i + 1
    }
  }
  parts.push(s.slice(start))
  return parts.map((p) => p.trim()).filter((p) => p !== '')
}

function unquote(s: string): string {
  const t = s.trim()
  if (t.startsWith('"') && t.endsWith('"')) {
    try {
      return String(JSON.parse(t))
    } catch {
      return t.slice(1, -1)
    }
  }
  if (t.startsWith("'") && t.endsWith("'")) return t.slice(1, -1).replace(/''/g, "'")
  return t
}

// flowMap reads a one-line flow mapping `{ k: v, ... }` into string values
// (scalars only; nested flow values stay raw strings).
function flowMap(raw: string): Record<string, string> {
  const t = raw.trim()
  if (!t.startsWith('{') || !t.endsWith('}')) return {}
  const out: Record<string, string> = {}
  for (const part of splitTopLevel(t.slice(1, -1), ',')) {
    const idx = part.indexOf(':')
    if (idx < 0) continue
    const k = unquote(part.slice(0, idx))
    if (k) out[k] = unquote(part.slice(idx + 1))
  }
  return out
}

// flowList reads `[a, b]` (or a bare scalar) into a string list.
function flowList(raw: string): string[] {
  const t = raw.trim()
  if (t.startsWith('[') && t.endsWith(']')) {
    return splitTopLevel(t.slice(1, -1), ',').map(unquote).filter(Boolean)
  }
  return t ? [unquote(t)] : []
}

export interface BundleComponentSpec {
  name: string
  pkg: string
  version: string
  replaceableByExternal: boolean
  independentRollback: boolean
}

export interface BundleStageSpec {
  name: string
  components: string[]
}

export interface BundlePlaceSpec {
  count: number
  spread: boolean
  cluster: boolean
}

export interface BundleTopologySpec {
  nodes: number
  place: Record<string, BundlePlaceSpec>
}

export interface BundleInfo {
  name: string
  version: string
  components: BundleComponentSpec[]
  stages: BundleStageSpec[]
  boundaryStage: string
  upgradeFrom: string[]
  topologies: Record<string, BundleTopologySpec>
  bindings: Record<string, Record<string, string>>
}

// parseComponents reads the components block (flow or block form).
function parseComponents(lines: SLine[]): BundleComponentSpec[] {
  const block = blockOf(lines, 'components')
  if (!block || block.length === 0) return []
  const base = Math.min(...block.map((l) => l.indent))
  const out: BundleComponentSpec[] = []
  for (let i = 0; i < block.length; i++) {
    const l = block[i]
    if (l.indent !== base) continue
    const m = /^([^:]+):\s*(.*)$/.exec(l.text)
    if (!m) continue
    const name = unquote(m[1])
    const inline = m[2].trim()
    let fields: Record<string, string> = {}
    if (inline.startsWith('{')) {
      fields = flowMap(inline)
    } else {
      for (let j = i + 1; j < block.length && block[j].indent > base; j++) {
        const mm = /^([^:]+):\s*(.*)$/.exec(block[j].text)
        if (mm) fields[unquote(mm[1])] = unquote(mm[2])
      }
    }
    out.push({
      name,
      pkg: fields.package ?? '',
      version: fields.version ?? '',
      replaceableByExternal: fields.replaceable_by_external === 'true',
      independentRollback: fields.independent_rollback === 'true',
    })
  }
  return out
}

// parseStages reads the ordered stage list (`- name: x` + components).
function parseStages(lines: SLine[]): BundleStageSpec[] {
  const block = blockOf(lines, 'stages')
  if (!block || block.length === 0) return []
  const base = Math.min(...block.map((l) => l.indent))
  const out: BundleStageSpec[] = []
  let cur: BundleStageSpec | null = null
  for (const l of block) {
    if (l.indent === base && /^-(\s|$)/.test(l.text)) {
      const item = l.text.slice(1).trim()
      cur = { name: '', components: [] }
      out.push(cur)
      const m = /^name:\s*(.*)$/.exec(item)
      if (m) cur.name = unquote(m[1])
      const c = /^components:\s*(.*)$/.exec(item)
      if (c) cur.components = flowList(c[1])
    } else if (cur && l.indent > base) {
      const m = /^name:\s*(.*)$/.exec(l.text)
      if (m && !cur.name) cur.name = unquote(m[1])
      const c = /^components:\s*(.*)$/.exec(l.text)
      if (c) cur.components = flowList(c[1])
    }
  }
  return out.filter((s) => s.name)
}

// parseTopologies reads the scale templates (nodes + per-component place).
function parseTopologies(lines: SLine[]): Record<string, BundleTopologySpec> {
  const block = blockOf(lines, 'topologies')
  if (!block || block.length === 0) return {}
  const base = Math.min(...block.map((l) => l.indent))
  const out: Record<string, BundleTopologySpec> = {}
  let cur: BundleTopologySpec | null = null
  let placeIndent = -1
  let pendingPlace: { name: string; fields: Record<string, string> } | null = null

  const flushPlace = () => {
    if (!cur || !pendingPlace) return
    const f = pendingPlace.fields
    const cluster = f.cluster !== undefined && f.cluster !== ''
    cur.place[pendingPlace.name] = {
      count: cluster ? 0 : Math.max(1, parseInt(f.count ?? '1', 10) || 1),
      spread: f.spread === 'true',
      cluster,
    }
    pendingPlace = null
  }

  for (const l of block) {
    if (l.indent === base) {
      flushPlace()
      placeIndent = -1
      const m = /^([^:]+):\s*(.*)$/.exec(l.text)
      if (!m) continue
      cur = { nodes: 1, place: {} }
      out[unquote(m[1])] = cur
      continue
    }
    if (!cur) continue
    if (placeIndent < 0) {
      const n = /^nodes:\s*(.*)$/.exec(l.text)
      if (n) {
        cur.nodes = parseInt(n[1], 10) || 1
        continue
      }
      if (/^place:\s*$/.test(l.text)) {
        placeIndent = l.indent
        continue
      }
      continue
    }
    // Inside the place mapping.
    if (l.indent <= placeIndent) {
      flushPlace()
      placeIndent = -1
      const n = /^nodes:\s*(.*)$/.exec(l.text)
      if (n) cur.nodes = parseInt(n[1], 10) || 1
      continue
    }
    const m = /^([^:]+):\s*(.*)$/.exec(l.text)
    if (!m) continue
    if (pendingPlace && l.indent > placeIndent + 2) {
      // block-form place entry continuation (count/spread/cluster lines)
      const mm = /^([^:]+):\s*(.*)$/.exec(l.text)
      if (mm) pendingPlace.fields[unquote(mm[1])] = unquote(mm[2])
      continue
    }
    flushPlace()
    const name = unquote(m[1])
    const inline = m[2].trim()
    if (inline.startsWith('{')) {
      const f = flowMap(inline)
      const cluster = f.cluster !== undefined && f.cluster !== ''
      cur.place[name] = {
        count: cluster ? 0 : Math.max(1, parseInt(f.count ?? '1', 10) || 1),
        spread: f.spread === 'true',
        cluster,
      }
    } else {
      pendingPlace = { name, fields: {} }
    }
  }
  flushPlace()
  return out
}

// parseBundleManifest extracts everything the wizard / timeline need from
// a bundle.yaml. Each section is best-effort and independent.
export function parseBundleManifest(manifest: string): BundleInfo {
  const lines = manifestLines(manifest)
  let name = ''
  let version = ''
  try {
    const meta = asRecord(yamlField(manifest, 'metadata'))
    if (meta) {
      name = typeof meta.name === 'string' ? meta.name : ''
      version = typeof meta.version === 'string' ? meta.version : ''
    }
  } catch {
    /* best-effort */
  }
  let boundaryStage = ''
  let upgradeFrom: string[] = []
  try {
    const up = asRecord(yamlField(manifest, 'upgrade'))
    if (up) {
      upgradeFrom = asStringList(up.from)
      const rb = typeof up.rollback_boundary === 'string' ? up.rollback_boundary.trim() : ''
      const m = /^after_stage\s+(.+)$/.exec(rb)
      if (m) boundaryStage = m[1].trim()
    }
  } catch {
    /* best-effort */
  }
  const bindings: Record<string, Record<string, string>> = {}
  try {
    const raw = asRecord(yamlField(manifest, 'bindings'))
    if (raw) {
      for (const [comp, v] of Object.entries(raw)) {
        const rec = asRecord(v)
        if (!rec) continue
        const m: Record<string, string> = {}
        for (const [k, t] of Object.entries(rec)) if (typeof t === 'string') m[k] = t
        bindings[comp] = m
      }
    }
  } catch {
    /* best-effort */
  }
  return {
    name,
    version,
    components: parseComponents(lines),
    stages: parseStages(lines),
    boundaryStage,
    upgradeFrom,
    topologies: parseTopologies(lines),
    bindings,
  }
}

// PackageRouteSpec is one gateway route a package declares (spec 03 §12).
export interface PackageRouteSpec {
  path: string
  port: string
  snippet: string
}

// parsePackageGateway reads the gateway.routes block of a package.yaml
// (sequences of maps with an inline first key, which yamlmini rejects).
export function parsePackageGateway(manifest: string): PackageRouteSpec[] {
  const lines = manifestLines(manifest)
  const gw = blockOf(lines, 'gateway')
  if (!gw || gw.length === 0) return []
  let routesIndent = -1
  for (const l of gw) {
    if (/^routes:\s*$/.test(l.text)) {
      routesIndent = l.indent
      break
    }
  }
  if (routesIndent < 0) return []
  const items = gw.filter((l) => l.indent > routesIndent)
  if (items.length === 0) return []
  const itemIndent = Math.min(...items.map((l) => l.indent))
  const out: PackageRouteSpec[] = []
  let cur: PackageRouteSpec | null = null
  for (const l of items) {
    if (l.indent === itemIndent && /^-(\s|$)/.test(l.text)) {
      cur = { path: '', port: '', snippet: '' }
      out.push(cur)
      const item = l.text.slice(1).trim()
      const m = /^([^:]+):\s*(.*)$/.exec(item)
      if (m) {
        const k = unquote(m[1])
        const v = unquote(m[2])
        if (k === 'path') cur.path = v
        else if (k === 'port') cur.port = v
        else if (k === 'snippet') cur.snippet = v
      }
    } else if (cur && l.indent > itemIndent) {
      const m = /^([^:]+):\s*(.*)$/.exec(l.text)
      if (!m) continue
      const k = unquote(m[1])
      const v = unquote(m[2])
      if (k === 'path') cur.path = v
      else if (k === 'port') cur.port = v
      else if (k === 'snippet') cur.snippet = v
    }
  }
  return out.filter((r) => r.path)
}

// ParamSpec is one package parameter (params JSON-Schema subset, spec §5).
export interface ParamSpec {
  name: string
  type: string
  title: string
  description: string
  hasDefault: boolean
  defaultText: string
  required: boolean
  secret: boolean
  generate: string
  scope: string
  siteKey: string
}

// parseParamSpecs reads the params schema, accepting both block-form
// properties and flow-mapping properties (`{ type: string, default: x }`).
export function parseParamSpecs(manifest: string): ParamSpec[] {
  let raw: unknown
  try {
    raw = yamlField(manifest, 'params')
  } catch {
    return []
  }
  const schema = asRecord(raw)
  if (!schema) return []
  const props = asRecord(schema.properties) ?? {}
  const required = asStringList(schema.required)
  const out: ParamSpec[] = []
  for (const [name, v] of Object.entries(props)) {
    let spec = asRecord(v)
    let flow: Record<string, string> | null = null
    if (!spec && typeof v === 'string' && v.trim().startsWith('{')) {
      flow = flowMap(v)
      spec = flow
    }
    if (!spec) continue
    const str = (k: string): string => {
      const x = spec?.[k]
      return x === undefined || x === null ? '' : String(x)
    }
    const hasDefault = flow ? flow.default !== undefined : spec.default !== undefined
    out.push({
      name,
      type: str('type') || 'string',
      title: str('title') || name,
      description: str('description'),
      hasDefault,
      defaultText: str('default'),
      required: required.includes(name),
      secret: spec.secret === true || spec.secret === 'true',
      generate: str('generate'),
      scope: str('scope'),
      siteKey: str('siteKey'),
    })
  }
  return out
}

// paramDefaults collects the declared default values of a package.
export function paramDefaults(manifest: string): Record<string, unknown> {
  const out: Record<string, unknown> = {}
  for (const s of parseParamSpecs(manifest)) {
    if (!s.hasDefault) continue
    const t = s.defaultText
    if (t === 'true') out[s.name] = true
    else if (t === 'false') out[s.name] = false
    else if (/^-?\d+(\.\d+)?$/.test(t)) out[s.name] = Number(t)
    else out[s.name] = t
  }
  return out
}

// renderPortTemplate substitutes `{{ .Params.x }}` in a route port template
// (best-effort; unresolved placeholders stay verbatim).
export function renderPortTemplate(port: string, values: Record<string, unknown>): string {
  return port.replace(/\{\{\s*\.Params\.([A-Za-z0-9_]+)\s*\}\}/g, (whole, key: string) => {
    const v = values[key]
    return v === undefined || v === null ? whole : String(v)
  })
}

// =========================================================================
// Status presentation
// =========================================================================

const productStatusMeta: Record<string, { label: string; color: string }> = {
  installing: { label: '安装中', color: 'processing' },
  running: { label: '运行中', color: 'success' },
  upgrading: { label: '升级中', color: 'processing' },
  awaiting_backup: { label: '等待备份确认', color: 'warning' },
  failed: { label: '升级失败', color: 'error' },
}

const compStatusMeta: Record<string, { label: string; color: string }> = {
  pending: { label: '等待中', color: 'default' },
  deploying: { label: '进行中', color: 'processing' },
  running: { label: '成功', color: 'success' },
  failed: { label: '失败', color: 'error' },
  rolled_back: { label: '已回滚', color: 'warning' },
  awaiting_backup: { label: '等待备份', color: 'warning' },
}

type StageState = 'done' | 'active' | 'fail' | 'wait' | 'rolled' | 'pending'

// stageState folds component states into one stage indicator (design:
// products.html stagebar / timeline node aggregation).
function stageState(statuses: string[]): StageState {
  if (statuses.length > 0 && statuses.every((s) => s === 'running')) return 'done'
  if (statuses.includes('failed')) return 'fail'
  if (statuses.includes('awaiting_backup')) return 'wait'
  if (statuses.includes('deploying')) return 'active'
  if (statuses.includes('running')) return 'active'
  if (statuses.includes('rolled_back')) return 'rolled'
  return 'pending'
}

const stageColors: Record<StageState, string> = {
  done: '#16a34a',
  active: '#5e6ad2',
  fail: '#dc2626',
  wait: '#d97706',
  rolled: '#d97706',
  pending: '#f3f4f6',
}

function formatTime(iso: string): string {
  if (!iso) return '-'
  return new Date(iso).toLocaleString('zh-CN', { hour12: false })
}

// cmpVersion orders dotted numeric versions (2.10.0 > 2.9.0), falling back
// to locale order for non-numeric suffixes.
function cmpVersion(a: string, b: string): number {
  const pa = a.split('.')
  const pb = b.split('.')
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const na = parseInt(pa[i] ?? '0', 10)
    const nb = parseInt(pb[i] ?? '0', 10)
    if (Number.isNaN(na) || Number.isNaN(nb)) return (pa[i] ?? '').localeCompare(pb[i] ?? '')
    if (na !== nb) return na - nb
  }
  return 0
}

// jsonSection normalizes a store JSON section that may arrive as an object
// or as the stored JSON text.
function jsonSection<T>(raw: T | string | undefined): T | null {
  if (raw === undefined || raw === null) return null
  if (typeof raw === 'string') {
    try {
      return JSON.parse(raw) as T
    } catch {
      return null
    }
  }
  return raw
}

function placementOf(p: ProductView): Record<string, string[]> {
  return jsonSection<Record<string, string[]>>(p.placement) ?? {}
}

function replacementsOf(p: ProductView): Record<string, string> {
  return jsonSection<Record<string, string>>(p.replacements) ?? {}
}

function nodeCountOf(p: ProductView): number {
  const set = new Set<string>()
  for (const ids of Object.values(placementOf(p))) for (const id of ids) set.add(id)
  return set.size
}

// StageBar is the list-level stage progress indicator (design: stagebar).
function StageBar({ states, names }: { states: StageState[]; names: string[] }) {
  const done = states.filter((s) => s === 'done').length
  return (
    <div style={{ display: 'flex', gap: 3, alignItems: 'center' }}>
      {states.map((s, i) => (
        <Tooltip key={i} title={names[i] ?? `阶段 ${i + 1}`}>
          <div
            style={{
              width: 26,
              height: 6,
              borderRadius: 3,
              background: stageColors[s],
            }}
          />
        </Tooltip>
      ))}
      <span style={{ fontSize: 11, color: '#9ca3af', marginLeft: 6, fontFamily: 'var(--mono)' }}>
        {done}/{states.length}
      </span>
    </div>
  )
}

// PickCard is the wizard's selectable card (design: pick-card).
function PickCard({
  selected,
  onClick,
  title,
  tag,
  children,
}: {
  selected: boolean
  onClick: () => void
  title: ReactNode
  tag?: ReactNode
  children?: ReactNode
}) {
  return (
    <div
      onClick={onClick}
      style={{
        border: `1.5px solid ${selected ? '#5e6ad2' : '#e5e7eb'}`,
        borderRadius: 10,
        padding: 14,
        cursor: 'pointer',
        position: 'relative',
        background: selected ? '#eef0fb' : '#fff',
        transition: 'border-color .12s, background .12s',
      }}
    >
      {selected && (
        <span
          style={{
            position: 'absolute',
            top: 12,
            right: 12,
            width: 20,
            height: 20,
            borderRadius: '50%',
            background: '#5e6ad2',
            color: '#fff',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
          }}
        >
          <Check size={12} />
        </span>
      )}
      <div style={{ fontSize: 14, fontWeight: 600, display: 'flex', alignItems: 'center', gap: 8 }}>
        {title}
        {tag}
      </div>
      <div style={{ fontSize: 12, color: '#6b7280', marginTop: 6, lineHeight: 1.6 }}>{children}</div>
    </div>
  )
}

// KV is a key/value row (design: kv).
function KV({ k, v, mono, danger }: { k: ReactNode; v: ReactNode; mono?: boolean; danger?: boolean }) {
  return (
    <div
      style={{
        display: 'flex',
        justifyContent: 'space-between',
        gap: 12,
        padding: '7px 0',
        borderBottom: '1px solid #f3f4f6',
        fontSize: 13,
      }}
    >
      <span style={{ color: '#6b7280' }}>{k}</span>
      <span
        style={{
          fontWeight: 500,
          textAlign: 'right',
          fontFamily: mono ? 'var(--mono)' : undefined,
          color: danger ? '#dc2626' : undefined,
        }}
      >
        {v}
      </span>
    </div>
  )
}

// =========================================================================
// Upgrade timeline (design: products.html drawer timeline)
// =========================================================================

interface TimelineComp {
  name: string
  from: string
  to: string
  independent: boolean
  status: string
  previousVersion: string
  deploymentId: string
}

interface TimelineStage {
  name: string
  comps: TimelineComp[]
  boundaryAfter: boolean
}

// buildTimeline merges the upgrade plan (in-flight target) or the current
// bundle manifest with the live component state.
function buildTimeline(
  p: ProductView,
  info: BundleInfo | null,
  plan: UpgradePlan | null,
): TimelineStage[] {
  const live = new Map((p.components ?? []).map((c) => [c.component, c]))
  if (plan && plan.stages?.length) {
    return plan.stages.map((s) => ({
      name: s.name,
      boundaryAfter: Boolean(s.boundary_after),
      comps: (s.components ?? []).map((c) => {
        const lc = live.get(c.component)
        return {
          name: c.component,
          from: c.from_version || lc?.previous_version || '',
          to: c.to_version || lc?.current_version || '',
          independent: Boolean(c.independent_rollback),
          status: lc?.status ?? 'pending',
          previousVersion: lc?.previous_version ?? '',
          deploymentId: lc?.deployment_id ?? '',
        }
      }),
    }))
  }
  if (!info || info.stages.length === 0) return []
  return info.stages.map((s) => ({
    name: s.name,
    boundaryAfter: s.name === info.boundaryStage,
    comps: s.components.map((name) => {
      const bc = info.components.find((c) => c.name === name)
      const lc = live.get(name)
      const current = lc?.current_version || bc?.version || ''
      return {
        name,
        from: lc?.previous_version || current,
        to: current,
        independent: Boolean(bc?.independentRollback),
        status: lc?.status ?? 'pending',
        previousVersion: lc?.previous_version ?? '',
        deploymentId: lc?.deployment_id ?? '',
      }
    }),
  }))
}

// inferTargetVersion recovers the in-flight upgrade target the same way
// the backend Resume does: upgraded components (previous_version set) must
// match one registered bundle's component versions.
function inferTargetVersion(p: ProductView, bundles: BundleView[]): string | undefined {
  const signals = (p.components ?? []).filter((c) => c.deployment_id && c.previous_version)
  if (signals.length === 0) return undefined
  for (const b of bundles) {
    if (b.name !== p.name || b.version === p.bundle_version || !b.manifest) continue
    const info = parseBundleManifest(b.manifest)
    const match = signals.every((c) => {
      const bc = info.components.find((x) => x.name === c.component)
      return bc && bc.version === c.current_version
    })
    if (match) return b.version
  }
  return undefined
}

const WIZ_STEPS = ['Bundle 版本', '部署拓扑', '节点分配', '外部替代', '必填参数', '预检结果', '执行安装']

const TOPO_DESC: Record<string, string> = {
  single: '演示与测试 · 无高可用',
  small: '小型生产 · 入口单网关',
  medium: '中型生产 · 中间件主从 + 哨兵',
}

// defaultAlloc mirrors the backend round-robin allocation (shared cursor,
// spread prefers distinct nodes) so the wizard starts from the template.
function defaultAlloc(
  info: BundleInfo,
  topo: string,
  nodeIds: string[],
  external: Record<string, boolean>,
): Record<string, string[]> {
  const t = info.topologies[topo]
  const out: Record<string, string[]> = {}
  let cursor = 0
  for (const c of info.components) {
    if (external[c.name] || nodeIds.length === 0) {
      out[c.name] = []
      continue
    }
    const place = t?.place[c.name]
    const count = Math.max(1, place?.count ?? 1)
    const assigned: string[] = []
    const seen = new Set<string>()
    while (assigned.length < count) {
      const id = nodeIds[cursor % nodeIds.length]
      cursor++
      if (place?.spread && seen.has(id) && seen.size < nodeIds.length) continue
      seen.add(id)
      assigned.push(id)
    }
    out[c.name] = assigned
  }
  return out
}

type BundleImportPhase =
  | { kind: 'pick' }
  | { kind: 'uploading'; pct: number }
  | { kind: 'processing' }
  | { kind: 'done'; result: BundleImportResult }
  | { kind: 'error'; message: string }

function BundleImportSummary({ result }: { result: BundleImportResult }) {
  const registered = result.bundle ? `${result.bundle.name}@${result.bundle.version}` : ''
  return (
    <Space direction="vertical" style={{ width: '100%' }} size={12}>
      {registered ? (
        <Alert type="success" showIcon message={`已登记产品版本 ${registered}`} />
      ) : (
        <Alert type="info" showIcon message="该离线包没有产品清单，未登记产品版本" />
      )}
      <Typography.Text strong>已导入安装包（{result.packages.length}）</Typography.Text>
      {result.packages.length === 0 ? (
        <Typography.Text type="secondary">本次没有导入安装包</Typography.Text>
      ) : (
        <ul style={{ margin: 0, paddingLeft: 18 }}>
          {result.packages.map((pkg) => (
            <li key={pkg.id}>
              <Typography.Text code>{pkg.id}</Typography.Text> {pkg.name} {pkg.version}-{pkg.revision} · {pkg.trust}
            </li>
          ))}
        </ul>
      )}
    </Space>
  )
}

function BundleImportBody({
  phase,
  file,
  onFile,
}: {
  phase: BundleImportPhase
  file: File | null
  onFile: (file: File | null) => void
}): ReactNode {
  switch (phase.kind) {
    case 'pick':
    case 'error':
      return (
        <Space direction="vertical" style={{ width: '100%' }} size={12}>
          {phase.kind === 'error' ? <Alert type="error" showIcon message={phase.message} /> : null}
          <FileUpload.Dragger
            accept=".tar"
            maxCount={1}
            multiple={false}
            fileList={file ? [{ uid: 'bundle', name: file.name, status: 'done' }] : []}
            beforeUpload={(next) => {
              if (!next.name.toLowerCase().endsWith('.tar')) {
                message.error('请选择 .tar 离线包')
                return FileUpload.LIST_IGNORE
              }
              onFile(next)
              return false
            }}
            onRemove={() => {
              onFile(null)
              return true
            }}
          >
            <p className="ant-upload-drag-icon">
              <Upload size={28} />
            </p>
            <p className="ant-upload-text">点击或拖拽 .tar 离线包到此处</p>
            <p className="ant-upload-hint">服务端会校验签名，再登记产品版本并导入其中的安装包</p>
          </FileUpload.Dragger>
        </Space>
      )
    case 'uploading':
      return (
        <Space direction="vertical" style={{ width: '100%' }} size={8}>
          <Typography.Text>正在上传{file ? ` ${file.name}` : ''}</Typography.Text>
          <Progress percent={phase.pct} />
        </Space>
      )
    case 'processing':
      return (
        <div style={{ textAlign: 'center', padding: '28px 0' }}>
          <Spin />
          <div style={{ marginTop: 12 }}>服务端正在校验签名与入库，请勿关闭窗口</div>
        </div>
      )
    case 'done':
      return <BundleImportSummary result={phase.result} />
    default: {
      const unexpected: never = phase
      return unexpected
    }
  }
}

function bundleImportFooter(
  phase: BundleImportPhase,
  file: File | null,
  onClose: () => void,
  onStart: () => void,
  onRetry: () => void,
): ReactNode {
  switch (phase.kind) {
    case 'pick':
      return (
        <Space>
          <Button onClick={onClose}>取消</Button>
          <Button type="primary" disabled={!file} onClick={onStart}>
            开始导入
          </Button>
        </Space>
      )
    case 'uploading':
    case 'processing':
      return <Button disabled>请稍候</Button>
    case 'done':
      return (
        <Button type="primary" onClick={onClose}>
          完成
        </Button>
      )
    case 'error':
      return (
        <Space>
          <Button onClick={onClose}>关闭</Button>
          <Button type="primary" disabled={!file} onClick={onRetry}>
            重试
          </Button>
        </Space>
      )
    default: {
      const unexpected: never = phase
      return unexpected
    }
  }
}

export default function Products() {
  const navigate = useNavigate()
  const [products, setProducts] = useState<ProductView[]>([])
  const [bundles, setBundles] = useState<BundleView[]>([])
  const [packages, setPackages] = useState<PackageView[]>([])
  const [nodes, setNodes] = useState<NodeView[]>([])
  const [extServices, setExtServices] = useState<ExternalServiceView[]>([])
  const [customRoutes, setCustomRoutes] = useState<GatewayRouteView[]>([])
  const [loading, setLoading] = useState(false)
  const [lastRefresh, setLastRefresh] = useState<Date | null>(null)
  const [pollUntil, setPollUntil] = useState(0)
  const [busy, setBusy] = useState(false)
  const [changeOverride, setChangeOverride] = useState(false)

  // Filters (design: products.html filter bar).
  const [search, setSearch] = useState('')
  const [topoFilter, setTopoFilter] = useState<string>()
  const [statusFilter, setStatusFilter] = useState<string>()

  // Detail drawer.
  const [detail, setDetail] = useState<ProductView | null>(null)
  const [detailOpen, setDetailOpen] = useState(false)
  const [drawerPlan, setDrawerPlan] = useState<UpgradePlan | null>(null)
  const [backups, setBackups] = useState<BackupRequest[]>([])
  const [backupIds, setBackupIds] = useState<Record<string, string>>({})

  // Upgrade modal.
  const [upProduct, setUpProduct] = useState<ProductView | null>(null)
  const [uVersion, setUVersion] = useState<string>()
  const [uPlan, setUPlan] = useState<UpgradePlan | null>(null)
  const [uPlanLoading, setUPlanLoading] = useState(false)
  const [uPlanError, setUPlanError] = useState('')
  const [uValues, setUValues] = useState<Record<string, string>>({})

  // Install wizard.
  const [wizOpen, setWizOpen] = useState(false)
  const [wStep, setWStep] = useState(0)
  const [wBundleKey, setWBundleKey] = useState<string>()
  const [wTopo, setWTopo] = useState('small')
  const [wAlloc, setWAlloc] = useState<Record<string, string[]>>({})
  const [wExternal, setWExternal] = useState<Record<string, boolean>>({})
  const [wExtTarget, setWExtTarget] = useState<Record<string, string>>({})
  const [wValues, setWValues] = useState<Record<string, Record<string, string>>>({})
  const [wManifests, setWManifests] = useState<Record<string, string>>({})
  const [wManifestLoading, setWManifestLoading] = useState(false)
  const [wInstalling, setWInstalling] = useState(false)
  const [wInstallDone, setWInstallDone] = useState(false)
  const [wInstallError, setWInstallError] = useState('')
  const [wEnv, setWEnv] = useState('default')
  const [environments, setEnvironments] = useState<EnvironmentView[]>([])
  const [wPreflight, setWPreflight] = useState<{
    loading: boolean
    ran: boolean
    conflicts: RouteConflict[]
    error: string
  }>({ loading: false, ran: false, conflicts: [], error: '' })
  const wizBundleRef = useRef<string>()

  const [bundleImportOpen, setBundleImportOpen] = useState(false)
  const [bundleFile, setBundleFile] = useState<File | null>(null)
  const [bundlePhase, setBundlePhase] = useState<BundleImportPhase>({ kind: 'pick' })

  const refresh = useCallback(async (quiet = false) => {
    if (!quiet) setLoading(true)
    try {
      const res = await listProducts()
      setProducts(res.data.products ?? [])
      setLastRefresh(new Date())
    } catch (err) {
      if (!quiet) notifyError(message, err, '加载产品列表失败')
    } finally {
      if (!quiet) setLoading(false)
    }
  }, [])

  const bundleImporting = useRef(false)
  const bundleImportBusy = bundlePhase.kind === 'uploading' || bundlePhase.kind === 'processing'

  const reloadAfterBundleImport = () => {
    void refresh()
    listBundles()
      .then((res) => setBundles(res.data.bundles ?? []))
      .catch(() => undefined)
    listPackages()
      .then((res) => setPackages(res.data.packages ?? []))
      .catch(() => undefined)
  }

  const closeBundleImport = () => {
    const imported = bundlePhase.kind === 'done'
    setBundleImportOpen(false)
    setBundleFile(null)
    setBundlePhase({ kind: 'pick' })
    if (imported) reloadAfterBundleImport()
  }

  const openBundleImport = () => {
    if (bundleImportBusy) {
      setBundleImportOpen(true)
      return
    }
    if (bundlePhase.kind === 'done') reloadAfterBundleImport()
    setBundleFile(null)
    setBundlePhase({ kind: 'pick' })
    setBundleImportOpen(true)
  }

  const startBundleImport = async () => {
    if (!bundleFile || bundleImporting.current) return
    bundleImporting.current = true
    const file = bundleFile
    setBundlePhase({ kind: 'uploading', pct: 0 })
    try {
      const res = await importBundle(file, (pct) => {
        setBundlePhase((prev) => {
          if (prev.kind !== 'uploading' && prev.kind !== 'processing') return prev
          if (pct >= 100) return { kind: 'processing' }
          if (prev.kind === 'processing') return prev
          return { kind: 'uploading', pct }
        })
      })
      setBundlePhase({ kind: 'done', result: res.data })
    } catch (err) {
      if (isSilentAuthError(err)) {
        setBundlePhase({ kind: 'pick' })
        return
      }
      setBundlePhase({ kind: 'error', message: apiErrorMessage(err, '导入离线包失败') })
    } finally {
      bundleImporting.current = false
    }
  }

  useEffect(() => {
    void refresh()
    listBundles()
      .then((res) => setBundles(res.data.bundles ?? []))
      .catch(() => undefined)
    listPackages()
      .then((res) => setPackages(res.data.packages ?? []))
      .catch(() => undefined)
    listNodes()
      .then((res) => setNodes(res.data.nodes ?? []))
      .catch(() => undefined)
    listExternalServices()
      .then((res) => setExtServices(res.data.external_services ?? []))
      .catch(() => undefined)
    listGatewayRoutes()
      .then((res) => setCustomRoutes(res.data.gateway_routes ?? res.data.routes ?? []))
      .catch(() => undefined)
    getEnvironments()
      .then((res) => setEnvironments(res.data.environments ?? []))
      .catch(() => undefined)
  }, [refresh])

  // Short list-polling window after an async action (upgrade/resume/rollback).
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

  // While the drawer is open, poll product state every 3s; awaiting_backup
  // also refreshes the pending backup list. Errors stay silent (last known
  // state remains on screen).
  const detailName = detail?.name
  const detailStatus = detail?.status
  useEffect(() => {
    if (!detailOpen || !detailName) return
    const tick = async () => {
      try {
        const res = await getProduct(detailName)
        setDetail(res.data)
        setProducts((prev) => prev.map((p) => (p.name === detailName ? res.data : p)))
        if (res.data.status === 'awaiting_backup') {
          const b = await pendingBackups(detailName).catch(() => null)
          if (b) setBackups(b.data.backups ?? [])
        }
      } catch {
        // keep last known state
      }
    }
    const t = window.setInterval(() => void tick(), 3000)
    return () => window.clearInterval(t)
  }, [detailOpen, detailName, detailStatus])

  // Bundle manifest of the drawer product's current version.
  const detailInfo = useMemo(() => {
    if (!detail) return null
    const b = bundles.find((x) => x.name === detail.name && x.version === detail.bundle_version)
    return b?.manifest ? parseBundleManifest(b.manifest) : null
  }, [detail, bundles])

  // In-flight upgrades show the target plan timeline; recover the target
  // version from component state (same rule as backend Resume).
  useEffect(() => {
    if (!detailOpen || !detail) return
    if (detail.status !== 'upgrading' && detail.status !== 'failed' && detail.status !== 'awaiting_backup') {
      setDrawerPlan(null)
      return
    }
    const target = inferTargetVersion(detail, bundles)
    if (!target) {
      setDrawerPlan(null)
      return
    }
    let cancelled = false
    productPlan(detail.name, target)
      .then((res) => {
        if (!cancelled) setDrawerPlan(res.data)
      })
      .catch(() => {
        if (!cancelled) setDrawerPlan(null)
      })
    return () => {
      cancelled = true
    }
    // detail is refreshed by polling; re-resolving on every tick would spam
    // the plan API, so the deps intentionally track only name/status/version
    // transitions (the plan itself is static; live state merges at render).
  }, [detailOpen, detailName, detailStatus, detail?.bundle_version, bundles])

  // ---- list derivations ----

  const bundleByName = useMemo(() => {
    const m = new Map<string, BundleView[]>()
    for (const b of bundles) {
      const arr = m.get(b.name) ?? []
      arr.push(b)
      m.set(b.name, arr)
    }
    for (const arr of m.values()) arr.sort((a, b) => cmpVersion(b.version, a.version))
    return m
  }, [bundles])

  // upgradeTo is the newest other registered version of the product's bundle.
  const upgradeTargetOf = useCallback(
    (p: ProductView): string | undefined => {
      const arr = bundleByName.get(p.name) ?? []
      return arr.find((b) => b.version !== p.bundle_version)?.version
    },
    [bundleByName],
  )

  const infoOf = useCallback(
    (p: ProductView): BundleInfo | null => {
      const b = bundles.find((x) => x.name === p.name && x.version === p.bundle_version)
      return b?.manifest ? parseBundleManifest(b.manifest) : null
    },
    [bundles],
  )

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase()
    return products.filter((p) => {
      if (topoFilter && p.topology !== topoFilter) return false
      if (statusFilter && p.status !== statusFilter) return false
      if (q && !`${p.name} ${p.bundle_version}`.toLowerCase().includes(q)) return false
      return true
    })
  }, [products, search, topoFilter, statusFilter])

  const stats = useMemo(() => {
    let running = 0
    let failed = 0
    let upgradable = 0
    for (const p of products) {
      if (p.status === 'running') running++
      if (p.status === 'failed') failed++
      if (upgradeTargetOf(p)) upgradable++
    }
    return { running, failed, upgradable }
  }, [products, upgradeTargetOf])

  // ---- actions ----

  const openDetail = async (name: string) => {
    try {
      const res = await getProduct(name)
      setDetail(res.data)
      setDrawerPlan(null)
      setBackupIds({})
      setBackups([])
      setDetailOpen(true)
      if (res.data.status === 'awaiting_backup') {
        pendingBackups(name)
          .then((b) => setBackups(b.data.backups ?? []))
          .catch(() => undefined)
      }
    } catch (err) {
      notifyError(message, err, '加载产品详情失败')
    }
  }

  const doResume = async (p: ProductView) => {
    setBusy(true)
    try {
      await resumeProduct(p.name, changeOverride)
      message.success('已从失败阶段继续，已成功的阶段不重复执行')
      trackAsyncAction()
      if (detailOpen && detail?.name === p.name) {
        const res = await getProduct(p.name).catch(() => null)
        if (res) setDetail(res.data)
      }
    } catch (err) {
      notifyError(message, err, '继续升级失败')
    } finally {
      setBusy(false)
    }
  }

  const doRollbackComponent = async (p: ProductView, component: string) => {
    setBusy(true)
    try {
      await rollbackProductComponent(p.name, component, changeOverride)
      message.success(`已提交 ${component} 单独回滚，状态将自动刷新`)
      trackAsyncAction()
    } catch (err) {
      notifyError(message, err, '提交回滚失败')
    } finally {
      setBusy(false)
    }
  }

  const doConfirmBackup = async (p: ProductView, component: string) => {
    const id = (backupIds[component] ?? '').trim()
    if (!id) {
      message.warning('请填写备份标识')
      return
    }
    setBusy(true)
    try {
      await confirmBackup(p.name, component, id, changeOverride)
      message.success('备份确认已记入审计，流程继续')
      setBackupIds((prev) => ({ ...prev, [component]: '' }))
      trackAsyncAction()
      const res = await getProduct(p.name).catch(() => null)
      if (res) setDetail(res.data)
      const b = await pendingBackups(p.name).catch(() => null)
      setBackups(b?.data.backups ?? [])
    } catch (err) {
      notifyError(message, err, '确认备份失败')
    } finally {
      setBusy(false)
    }
  }

  const doDelete = async (p: ProductView) => {
    try {
      await deleteProduct(p.name)
      message.success(`产品 ${p.name} 已删除`)
      if (detail?.name === p.name) {
        setDetailOpen(false)
        setDetail(null)
      }
      void refresh()
    } catch (err) {
      notifyError(message, err, '删除产品失败')
    }
  }

  // ---- upgrade modal ----

  const upgradeCandidates = useMemo(() => {
    if (!upProduct) return []
    return (bundleByName.get(upProduct.name) ?? []).filter((b) => b.version !== upProduct.bundle_version)
  }, [upProduct, bundleByName])

  const loadPlan = useCallback(
    async (p: ProductView, version: string) => {
      setUPlanLoading(true)
      setUPlanError('')
      setUPlan(null)
      try {
        const res = await productPlan(p.name, version)
        setUPlan(res.data)
      } catch (err) {
        setUPlanError(apiErrorMessage(err, '生成升级计划失败'))
      } finally {
        setUPlanLoading(false)
      }
    },
    [],
  )

  const openUpgrade = (p: ProductView) => {
    setUpProduct(p)
    setUValues({})
    const candidates = (bundleByName.get(p.name) ?? []).filter((b) => b.version !== p.bundle_version)
    const target = candidates[0]?.version
    setUVersion(target)
    setUPlan(null)
    setUPlanError('')
    if (target) void loadPlan(p, target)
  }

  const onPickUpgradeVersion = (v: string) => {
    setUVersion(v)
    setUValues({})
    if (upProduct) void loadPlan(upProduct, v)
  }

  // newRequiredParams groups the plan's new required parameters by component.
  const newRequiredParams = useMemo(() => {
    const out: { component: string; param: string }[] = []
    for (const s of uPlan?.stages ?? []) {
      for (const c of s.components ?? []) {
        for (const param of c.new_required_params ?? []) out.push({ component: c.component, param })
      }
    }
    return out
  }, [uPlan])

  const planBlockingConflicts = (uPlan?.route_conflicts ?? []).filter((c) => !c.nested)
  const planNestedConflicts = (uPlan?.route_conflicts ?? []).filter((c) => c.nested)
  const planBackups = (uPlan?.stages ?? []).flatMap((s) => s.components ?? []).flatMap((c) => c.backups ?? [])

  const doUpgrade = async () => {
    if (!upProduct || !uVersion) {
      message.warning('请选择目标 Bundle 版本')
      return
    }
    for (const { component, param } of newRequiredParams) {
      if (!(uValues[`${component}/${param}`] ?? '').trim()) {
        message.warning(`请填写新必填参数 ${component}.${param}`)
        return
      }
    }
    const values: Record<string, Record<string, unknown>> = {}
    for (const { component, param } of newRequiredParams) {
      const v = (uValues[`${component}/${param}`] ?? '').trim()
      if (!v) continue
      values[component] = { ...(values[component] ?? {}), [param]: v }
    }
    setBusy(true)
    try {
      const started = await retryWhenApproved((id) => upgradeProduct(upProduct.name, uVersion, values, changeOverride, id))
      if (approvalPending(started)) {
        message.info('已提交审批，等待另一位有权限的人')
        return
      }
      message.success('升级任务已提交，按阶段执行')
      const name = upProduct.name
      setUpProduct(null)
      trackAsyncAction()
      void openDetail(name)
    } catch (err) {
      notifyError(message, err, '提交升级失败')
    } finally {
      setBusy(false)
    }
  }

  // ---- install wizard ----

  const wBundle = useMemo(
    () => bundles.find((b) => `${b.name}@${b.version}` === wBundleKey),
    [bundles, wBundleKey],
  )
  const wInfo = useMemo(
    () => (wBundle?.manifest ? parseBundleManifest(wBundle.manifest) : null),
    [wBundle],
  )

  const nodeIds = useMemo(() => nodes.map((n) => n.id), [nodes])

  // Selecting a bundle resets the downstream steps and prefetches every
  // component package manifest (params + gateway routes).
  useEffect(() => {
    if (!wizOpen || !wBundle) return
    wizBundleRef.current = wBundleKey
    const info = wBundle.manifest ? parseBundleManifest(wBundle.manifest) : null
    const topo = info?.topologies.small ? 'small' : Object.keys(info?.topologies ?? {})[0] ?? 'single'
    setWTopo(topo)
    setWExternal({})
    setWExtTarget({})
    setWValues({})
    setWManifests({})
    setWManifestLoading(false)
    setWInstallDone(false)
    setWInstallError('')
    setWPreflight({ loading: false, ran: false, conflicts: [], error: '' })
    setWAlloc(info ? defaultAlloc(info, topo, nodeIds, {}) : {})
    if (!info) return
    setWManifestLoading(true)
    const key = wBundleKey
    void (async () => {
      const entries: [string, string][] = []
      for (const c of info.components) {
        const candidates = packages.filter((p) => p.name === c.pkg && p.version === c.version)
        candidates.sort((a, b) => b.revision - a.revision)
        const pkg = candidates[0]
        if (!pkg) continue
        try {
          const res = await getPackage(pkg.id)
          entries.push([c.name, res.data.manifest])
        } catch {
          /* package unavailable: params step degrades */
        }
      }
      if (wizBundleRef.current !== key) return
      setWManifests(Object.fromEntries(entries))
      setWManifestLoading(false)
    })()
  }, [wizOpen, wBundleKey, wBundle, nodeIds, packages])

  const openWizard = () => {
    setWStep(0)
    setWBundleKey(bundles[0] ? `${bundles[0].name}@${bundles[0].version}` : undefined)
    setWAlloc({})
    setWExternal({})
    setWExtTarget({})
    setWValues({})
    setWManifests({})
    setWManifestLoading(false)
    setWInstalling(false)
    setWInstallDone(false)
    setWInstallError('')
    setWEnv('default')
    setWPreflight({ loading: false, ran: false, conflicts: [], error: '' })
    setWizOpen(true)
  }

  const selectTopology = (t: string) => {
    setWTopo(t)
    if (wInfo) setWAlloc(defaultAlloc(wInfo, t, nodeIds, wExternal))
  }

  const toggleAlloc = (comp: string, node: string) => {
    setWAlloc((prev) => {
      const arr = prev[comp] ?? []
      const next = arr.includes(node) ? arr.filter((n) => n !== node) : [...arr, node]
      return { ...prev, [comp]: next }
    })
  }

  const toggleExternal = (comp: string) => {
    setWExternal((prev) => {
      const next = { ...prev, [comp]: !prev[comp] }
      // Turning replacement off restores a default allocation.
      if (!next[comp] && wInfo && (wAlloc[comp] ?? []).length === 0) {
        const place = wInfo.topologies[wTopo]?.place[comp]
        const count = Math.max(1, place?.count ?? 1)
        const assigned: string[] = []
        for (let i = 0; i < count && nodeIds.length > 0; i++) assigned.push(nodeIds[i % nodeIds.length])
        setWAlloc((a) => ({ ...a, [comp]: assigned }))
      }
      return next
    })
  }

  const deployableComps = useMemo(
    () => (wInfo?.components ?? []).filter((c) => !wExternal[c.name]),
    [wInfo, wExternal],
  )

  const clusterComps = useMemo(
    () =>
      deployableComps.filter((c) => wInfo?.topologies[wTopo]?.place[c.name]?.cluster),
    [deployableComps, wInfo, wTopo],
  )

  // specsOf reads the parameter schema of a component's package manifest.
  const specsOf = useCallback(
    (comp: string): ParamSpec[] => {
      const m = wManifests[comp]
      return m ? parseParamSpecs(m) : []
    },
    [wManifests],
  )

  const requiredMissing = useMemo(() => {
    const out: string[] = []
    for (const c of deployableComps) {
      for (const s of specsOf(c.name)) {
        if (!s.required || s.hasDefault) continue
        if (s.secret && s.generate) continue
        if (!(wValues[c.name]?.[s.name] ?? '').trim()) out.push(`${c.name}.${s.name}`)
      }
    }
    return out
  }, [deployableComps, specsOf, wValues])

  // runPreflight collects the install route set (component package routes +
  // registered custom routes) and asks the backend for conflicts (D-32).
  const runPreflight = useCallback(async () => {
    if (!wInfo) return
    setWPreflight({ loading: true, ran: false, conflicts: [], error: '' })
    const entries: RouteEntry[] = []
    for (const c of deployableComps) {
      const m = wManifests[c.name]
      if (!m) continue
      for (const r of parsePackageGateway(m)) entries.push({ host: '', path: r.path, source: c.name })
    }
    for (const r of customRoutes) entries.push({ host: r.host, path: r.path, source: r.name })
    try {
      const res = await checkRouteConflicts(entries)
      setWPreflight({ loading: false, ran: true, conflicts: res.data.conflicts ?? [], error: '' })
    } catch (err) {
      setWPreflight({
        loading: false,
        ran: true,
        conflicts: [],
        error: apiErrorMessage(err, '路由冲突检查失败'),
      })
    }
  }, [wInfo, deployableComps, wManifests, customRoutes])

  useEffect(() => {
    if (wizOpen && wStep === 5 && !wPreflight.ran && !wPreflight.loading) void runPreflight()
  }, [wizOpen, wStep, wPreflight.ran, wPreflight.loading, runPreflight])

  const wizBlocking = wPreflight.conflicts.filter((c) => !c.nested)
  const wizNested = wPreflight.conflicts.filter((c) => c.nested)

  const validateStep = (step: number): boolean => {
    if (step === 0) {
      if (!wBundle) {
        message.warning('请选择 Bundle 版本')
        return false
      }
      if (!wInfo || wInfo.components.length === 0) {
        message.warning('Bundle manifest 不可用，无法解析组件')
        return false
      }
      return true
    }
    if (step === 1) {
      if (!wInfo?.topologies[wTopo]) {
        message.warning('请选择部署拓扑')
        return false
      }
      if (nodes.length < (wInfo.topologies[wTopo]?.nodes ?? 1)) {
        message.warning(`拓扑 ${wTopo} 需要 ${wInfo.topologies[wTopo].nodes} 台节点，当前仅 ${nodes.length} 台`)
        return false
      }
      return true
    }
    if (step === 2) {
      for (const c of deployableComps) {
        if ((wAlloc[c.name] ?? []).length === 0) {
          message.warning(`请为组件 ${c.name} 分配至少一个节点`)
          return false
        }
      }
      return true
    }
    if (step === 3) {
      for (const c of wInfo?.components ?? []) {
        if (wExternal[c.name] && !wExtTarget[c.name]) {
          message.warning(`请为组件 ${c.name} 选择外部服务`)
          return false
        }
      }
      return true
    }
    if (step === 4) {
      if (requiredMissing.length > 0) {
        message.warning(`请填写必填参数：${requiredMissing.join('、')}`)
        return false
      }
      return true
    }
    if (step === 5) {
      if (wPreflight.loading || !wPreflight.ran) {
        message.info('预检进行中，请稍候')
        return false
      }
      if (wizBlocking.length > 0) {
        message.warning('存在相同路径冲突，请先修改路由后再安装')
        return false
      }
      return true
    }
    return true
  }

  const wizNext = () => {
    if (!validateStep(wStep)) return
    if (wStep < WIZ_STEPS.length - 1) setWStep(wStep + 1)
    else void doInstall()
  }

  const doInstall = async () => {
    if (!wBundle || !wInfo || wInstalling || wInstallDone) return
    const placement: Record<string, string[]> = {}
    const replacements: Record<string, string> = {}
    const values: Record<string, Record<string, unknown>> = {}
    for (const c of wInfo.components) {
      if (wExternal[c.name]) {
        replacements[c.name] = wExtTarget[c.name]
        continue
      }
      placement[c.name] = wAlloc[c.name] ?? []
      const v: Record<string, unknown> = {}
      for (const s of specsOf(c.name)) {
        if (s.secret && s.generate) continue // platform-generated
        const raw = (wValues[c.name]?.[s.name] ?? '').trim()
        if (!raw) continue
        if (s.type === 'integer' || s.type === 'number') {
          const n = Number(raw)
          v[s.name] = Number.isNaN(n) ? raw : n
        } else if (s.type === 'boolean') {
          v[s.name] = raw === 'true'
        } else {
          v[s.name] = raw
        }
      }
      if (Object.keys(v).length > 0) values[c.name] = v
    }
    setWInstalling(true)
    setWInstallError('')
    try {
      const installed = await retryWhenApproved((id) =>
        installProduct(
          {
            bundle: wBundle.name,
            version: wBundle.version,
            topology: wTopo,
            placement,
            replacements,
            values,
            environment: wEnv || 'default',
          },
          changeOverride,
          id,
        ),
      )
      if (approvalPending(installed)) {
        message.info('已提交审批，等待另一位有权限的人')
        return
      }
      setWInstallDone(true)
      message.success(`产品 ${wBundle.name} ${wBundle.version} 安装完成`)
      trackAsyncAction()
    } catch (err) {
      setWInstallError(apiErrorMessage(err, '安装失败'))
    } finally {
      setWInstalling(false)
    }
  }

  // ---- wizard step bodies ----

  const wizVersions = () => {
    if (bundles.length === 0) {
      return <Alert type="info" message="暂无已登记的 Bundle，请先通过离线包导入登记产品版本。" />
    }
    const latestByKey = new Map<string, string>()
    for (const [name, arr] of bundleByName) latestByKey.set(name, arr[0]?.version ?? '')
    return (
      <>
        <div style={{ fontSize: 12, color: '#6b7280', marginBottom: 16 }}>
          选择要安装的 Bundle 版本。Bundle 定义了一组组件版本、部署阶段与拓扑模板。
        </div>
        <Space direction="vertical" style={{ width: '100%' }} size={10}>
          {bundles.map((b) => {
            const key = `${b.name}@${b.version}`
            const info = b.manifest ? parseBundleManifest(b.manifest) : null
            return (
              <PickCard
                key={key}
                selected={wBundleKey === key}
                onClick={() => setWBundleKey(key)}
                title={
                  <span style={{ fontFamily: 'var(--mono)' }}>
                    {b.name} {b.version}
                  </span>
                }
                tag={
                  latestByKey.get(b.name) === b.version ? <Tag color="blue">最新</Tag> : undefined
                }
              >
                {info ? (
                  <>
                    {info.components.length} 个组件 · {info.stages.length} 个阶段
                    {info.upgradeFrom.length > 0 && (
                      <>
                        {' '}
                        · 允许升级来源 <span style={{ fontFamily: 'var(--mono)' }}>{info.upgradeFrom.join(' 或 ')}</span>
                      </>
                    )}
                    <br />
                  </>
                ) : (
                  <>
                    manifest 不可用（组件 / 拓扑无法解析）
                    <br />
                  </>
                )}
                登记于 {formatTime(b.created_at ?? '')}
              </PickCard>
            )
          })}
        </Space>
      </>
    )
  }

  const wizTopology = () => {
    if (!wInfo) return <Alert type="warning" message="Bundle manifest 不可用，无法读取拓扑模板。" />
    const topos = Object.entries(wInfo.topologies)
    const place = wInfo.topologies[wTopo]?.place ?? {}
    return (
      <>
        <div style={{ fontSize: 12, color: '#6b7280', marginBottom: 16 }}>
          部署规模模板只是起点，下一步可调整每个组件的数量与位置。
        </div>
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 14 }}>
          {topos.map(([name, t]) => (
            <PickCard
              key={name}
              selected={wTopo === name}
              onClick={() => selectTopology(name)}
              title={<span style={{ fontFamily: 'var(--mono)' }}>{name}</span>}
              tag={<Tag>{t.nodes} 台</Tag>}
            >
              {TOPO_DESC[name] ?? `${t.nodes} 台服务器`}
            </PickCard>
          ))}
        </div>
        {clusterComps.length > 0 && (
          <Alert
            style={{ marginTop: 16 }}
            type="warning"
            showIcon
            message="该拓扑含集群组件（cluster），P3 暂不支持集群安装，执行时将被拒绝。"
          />
        )}
        <Card size="small" style={{ marginTop: 16 }} title={<span><Layers size={14} style={{ verticalAlign: '-2px', marginRight: 6 }} />模板放置（{wTopo}）</span>}>
          <Space wrap size={8}>
            {wInfo.components.map((c) => (
              <Tag key={c.name} style={{ fontFamily: 'var(--mono)' }}>
                {c.name} × {place[c.name]?.cluster ? '集群' : Math.max(1, place[c.name]?.count ?? 1)}
              </Tag>
            ))}
          </Space>
        </Card>
      </>
    )
  }

  const wizAllocTable = () => {
    if (!wInfo) return null
    const spread = new Set(
      wInfo.components
        .filter((c) => wInfo.topologies[wTopo]?.place[c.name]?.spread)
        .map((c) => c.name),
    )
    return (
      <>
        <Alert
          style={{ marginBottom: 16 }}
          type="info"
          showIcon
          message={
            <span>
              勾选组件要部署到的节点。标记 <span style={{ fontFamily: 'var(--mono)' }}>spread</span>{' '}
              的组件会尽量分散到不同机器；被外部服务替代的组件无需分配节点。
            </span>
          }
        />
        {nodes.length === 0 && (
          <Alert style={{ marginBottom: 16 }} type="warning" showIcon message="暂无已注册节点，请先在服务器页接入节点。" />
        )}
        <div style={{ overflow: 'auto' }}>
          <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 12 }}>
            <thead>
              <tr>
                <th style={{ ...allocTh, textAlign: 'left' }}>组件</th>
                {nodes.map((n) => (
                  <th key={n.id} style={{ ...allocTh, fontFamily: 'var(--mono)' }}>
                    {n.hostname}
                  </th>
                ))}
                <th style={allocTh}>数量</th>
              </tr>
            </thead>
            <tbody>
              {wInfo.components.map((c) => {
                const ext = Boolean(wExternal[c.name])
                const cluster = wInfo.topologies[wTopo]?.place[c.name]?.cluster
                return (
                  <tr key={c.name}>
                    <td style={{ ...allocTd, textAlign: 'left', fontFamily: 'var(--mono)', fontWeight: 600, whiteSpace: 'nowrap' }}>
                      {c.name}
                      {spread.has(c.name) && (
                        <span style={{ fontSize: 10, color: '#5e6ad2', background: '#eef0fb', padding: '1px 5px', borderRadius: 4, marginLeft: 6 }}>
                          spread
                        </span>
                      )}
                      {ext && <Tag color="purple" style={{ fontSize: 10, marginLeft: 6 }}>外部</Tag>}
                      {cluster && <Tag color="orange" style={{ fontSize: 10, marginLeft: 6 }}>集群 P6</Tag>}
                    </td>
                    {nodes.map((n) => (
                      <td key={n.id} style={{ ...allocTd, textAlign: 'center' }}>
                        <Checkbox
                          checked={(wAlloc[c.name] ?? []).includes(n.id)}
                          disabled={ext || cluster}
                          onChange={() => toggleAlloc(c.name, n.id)}
                        />
                      </td>
                    ))}
                    <td style={{ ...allocTd, textAlign: 'center', fontFamily: 'var(--mono)' }}>
                      {ext ? '—' : (wAlloc[c.name] ?? []).length}
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      </>
    )
  }

  const wizExternalStep = () => {
    if (!wInfo) return null
    return (
      <>
        <div style={{ fontSize: 12, color: '#6b7280', marginBottom: 16 }}>
          仅 <span style={{ fontFamily: 'var(--mono)' }}>replaceable_by_external: true</span>{' '}
          的组件可用外部服务替代（如客户自有 Postgres 集群）。平台不安装 / 不升级 / 不备份外部服务。
        </div>
        <Space direction="vertical" style={{ width: '100%' }} size={8}>
          {wInfo.components.map((c) => {
            const canExt = c.replaceableByExternal
            const on = Boolean(wExternal[c.name])
            const opts = extServices.filter((s) => s.provides === c.name || s.provides === c.pkg)
            return (
              <Card size="small" key={c.name}>
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12 }}>
                  <div>
                    <Space size={8}>
                      <span style={{ fontFamily: 'var(--mono)', fontWeight: 600 }}>{c.name}</span>
                      {canExt ? <Tag color="blue">可外部替代</Tag> : <Tag>不可外部替代</Tag>}
                    </Space>
                    <div style={{ fontSize: 12, color: '#6b7280', marginTop: 6 }}>
                      包 {c.pkg} · 版本 {c.version}
                    </div>
                  </div>
                  <Switch checked={on} disabled={!canExt} onChange={() => toggleExternal(c.name)} />
                </div>
                {canExt && on && (
                  <div style={{ marginTop: 14 }}>
                    <div style={{ fontSize: 12, color: '#6b7280', marginBottom: 6 }}>
                      选择外部服务（provides: {c.name}）
                    </div>
                    <Select
                      style={{ width: '100%' }}
                      placeholder={opts.length === 0 ? '暂无匹配的外部服务，请先登记' : '选择外部服务'}
                      value={wExtTarget[c.name] || undefined}
                      onChange={(v) => setWExtTarget((prev) => ({ ...prev, [c.name]: v }))}
                      options={opts.map((s) => ({
                        value: s.name,
                        label: `${s.name} · ${s.provides} ${s.version}`,
                      }))}
                    />
                    <div style={{ fontSize: 12, color: '#9ca3af', marginTop: 5 }}>
                      库与账号需客户 DBA 提前建好；登记时平台已校验连通性与权限。
                    </div>
                  </div>
                )}
              </Card>
            )
          })}
        </Space>
      </>
    )
  }

  const wizParams = () => {
    if (!wInfo) return null
    return (
      <>
        <div style={{ fontSize: 12, color: '#6b7280', marginBottom: 16 }}>
          实例参数（已合并默认值与站点级密钥）。带 <span style={{ color: '#dc2626' }}>*</span>{' '}
          为必填；密钥参数只写，平台自动生成。
        </div>
        {wManifestLoading && <Spin style={{ marginBottom: 12 }} />}
        <Space direction="vertical" style={{ width: '100%' }} size={12}>
          {deployableComps.map((c) => {
            const specs = specsOf(c.name)
            const normal = specs.filter((s) => !s.secret)
            const secrets = specs.filter((s) => s.secret)
            const missingPkg = !wManifests[c.name]
            return (
              <Card
                size="small"
                key={c.name}
                title={<span style={{ fontFamily: 'var(--mono)', fontSize: 13 }}>{c.name}</span>}
              >
                {missingPkg ? (
                  <Alert type="warning" showIcon message={`包 ${c.pkg} ${c.version} 未在库中找到，无法解析参数；安装时将被拒绝。`} />
                ) : specs.length === 0 ? (
                  <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                    该包未声明参数。
                  </Typography.Text>
                ) : (
                  <>
                    <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 14 }}>
                      {normal.map((s) => (
                        <div key={s.name}>
                          <div style={{ fontSize: 12, color: '#6b7280', marginBottom: 6 }}>
                            <span style={{ fontFamily: 'var(--mono)' }}>{s.name}</span>
                            {s.required && !s.hasDefault && <span style={{ color: '#dc2626', marginLeft: 2 }}>*</span>}
                          </div>
                          {s.type === 'boolean' ? (
                            <Switch
                              checked={(wValues[c.name]?.[s.name] ?? s.defaultText) === 'true'}
                              onChange={(v) =>
                                setWValues((prev) => ({
                                  ...prev,
                                  [c.name]: { ...(prev[c.name] ?? {}), [s.name]: String(v) },
                                }))
                              }
                            />
                          ) : s.type === 'integer' || s.type === 'number' ? (
                            <InputNumber
                              style={{ width: '100%' }}
                              placeholder={s.hasDefault ? `默认 ${s.defaultText}` : ''}
                              value={
                                (wValues[c.name]?.[s.name] ?? '') === ''
                                  ? null
                                  : Number(wValues[c.name]?.[s.name])
                              }
                              onChange={(v) =>
                                setWValues((prev) => ({
                                  ...prev,
                                  [c.name]: { ...(prev[c.name] ?? {}), [s.name]: v === null ? '' : String(v) },
                                }))
                              }
                            />
                          ) : (
                            <Input
                              style={{ fontFamily: 'var(--mono)' }}
                              placeholder={s.hasDefault ? `默认 ${s.defaultText}` : ''}
                              value={wValues[c.name]?.[s.name] ?? ''}
                              onChange={(e) =>
                                setWValues((prev) => ({
                                  ...prev,
                                  [c.name]: { ...(prev[c.name] ?? {}), [s.name]: e.target.value },
                                }))
                              }
                            />
                          )}
                          {s.description && (
                            <div style={{ fontSize: 12, color: '#9ca3af', marginTop: 5 }}>{s.description}</div>
                          )}
                        </div>
                      ))}
                    </div>
                    {secrets.length > 0 && (
                      <div style={{ marginTop: 14 }}>
                        <div style={{ fontSize: 13, fontWeight: 600, marginBottom: 8 }}>
                          <Lock size={14} style={{ verticalAlign: '-2px', marginRight: 6 }} />
                          密钥参数（secret · 只写 · 站点级）
                        </div>
                        {secrets.map((s) =>
                          s.generate ? (
                            <KV
                              key={s.name}
                              k={
                                <span>
                                  <span style={{ fontFamily: 'var(--mono)' }}>{s.name}</span>
                                  {s.scope === 'site' && s.siteKey && (
                                    <div style={{ fontSize: 11, color: '#9ca3af' }}>site: {s.siteKey}</div>
                                  )}
                                </span>
                              }
                              v={<Tag color="blue">自动生成 {s.generate}</Tag>}
                            />
                          ) : (
                            <div key={s.name} style={{ marginBottom: 10 }}>
                              <div style={{ fontSize: 12, color: '#6b7280', marginBottom: 6 }}>
                                <span style={{ fontFamily: 'var(--mono)' }}>{s.name}</span>
                                {s.required && <span style={{ color: '#dc2626', marginLeft: 2 }}>*</span>}
                              </div>
                              <Input.Password
                                placeholder="只写：保存后不可读"
                                value={wValues[c.name]?.[s.name] ?? ''}
                                onChange={(e) =>
                                  setWValues((prev) => ({
                                    ...prev,
                                    [c.name]: { ...(prev[c.name] ?? {}), [s.name]: e.target.value },
                                  }))
                                }
                              />
                            </div>
                          ),
                        )}
                      </div>
                    )}
                  </>
                )}
              </Card>
            )
          })}
        </Space>
      </>
    )
  }

  const wizPreflightStep = () => {
    const routeState: 'ok' | 'warn' | 'fail' =
      wizBlocking.length > 0 ? 'fail' : wizNested.length > 0 ? 'warn' : 'ok'
    const pfIcon = (s: 'ok' | 'warn' | 'fail' | 'info') => {
      const color = s === 'ok' ? '#16a34a' : s === 'warn' ? '#d97706' : s === 'fail' ? '#dc2626' : '#6b7280'
      const bg = s === 'ok' ? '#ecfdf3' : s === 'warn' ? '#fffbeb' : s === 'fail' ? '#fef2f2' : '#f3f4f6'
      const Ico = s === 'ok' ? CheckCircle2 : s === 'warn' ? AlertTriangle : s === 'fail' ? AlertTriangle : Info
      return (
        <span
          style={{
            width: 18,
            height: 18,
            borderRadius: '50%',
            display: 'inline-flex',
            alignItems: 'center',
            justifyContent: 'center',
            flexShrink: 0,
            marginTop: 1,
            background: bg,
            color,
          }}
        >
          <Ico size={12} />
        </span>
      )
    }
    const pfItem = (s: 'ok' | 'warn' | 'fail' | 'info', name: string, desc: ReactNode) => (
      <div style={{ display: 'flex', alignItems: 'flex-start', gap: 10, padding: '9px 0', borderBottom: '1px solid #f3f4f6', fontSize: 13 }}>
        {pfIcon(s)}
        <div>
          <div style={{ fontWeight: 500 }}>{name}</div>
          <div style={{ fontSize: 12, color: '#6b7280', marginTop: 2 }}>{desc}</div>
        </div>
      </div>
    )
    return (
      <>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 16 }}>
          <span style={{ fontSize: 12, color: '#6b7280' }}>
            预检在部署前执行：路由冲突在此检查；端口 / 磁盘 / 架构 / 依赖健康 / 时钟偏差由 agent 在执行时预检。
          </span>
          <Button size="small" icon={<RefreshCw size={13} />} onClick={() => void runPreflight()} loading={wPreflight.loading}>
            重新预检
          </Button>
        </div>
        <Spin spinning={wPreflight.loading}>
          <Card size="small">
            {pfItem(
              routeState,
              '路由冲突',
              wizBlocking.length > 0
                ? `相同路径冲突：${wizBlocking.map((c) => `${c.a} 与 ${c.b}`).join('；')}（阻止安装）`
                : wizNested.length > 0
                  ? `前缀嵌套：${wizNested.map((c) => `${c.a} 与 ${c.b}`).join('；')}（允许安装，需操作人确认）`
                  : '组件包路由与已登记自定义路由无冲突',
            )}
            {pfItem(
              requiredMissing.length === 0 ? 'ok' : 'fail',
              '必填参数',
              requiredMissing.length === 0 ? '全部必填参数已填写' : `缺少：${requiredMissing.join('、')}`,
            )}
            {pfItem(
              Object.keys(wExternal).some((k) => wExternal[k]) ? 'ok' : 'info',
              '外部依赖',
              Object.entries(wExternal).filter(([, v]) => v).length > 0
                ? Object.entries(wExternal)
                    .filter(([, v]) => v)
                    .map(([k]) => `${k} → ${wExtTarget[k] || '未选择'}（登记时已校验连通性与权限）`)
                    .join('；')
                : '无外部替代，全部组件自管',
            )}
            {pfItem('info', '端口 / 磁盘 / 架构', '部署执行时由目标节点 agent 预检（端口占用、磁盘空间、制品架构匹配）')}
            {pfItem('info', '依赖健康 / 时钟偏差', '部署执行时检查依赖可达性与节点间时钟偏差')}
          </Card>
        </Spin>
        {wPreflight.error && (
          <Alert style={{ marginTop: 16 }} type="error" showIcon message={wPreflight.error} />
        )}
        {wizBlocking.length > 0 && (
          <Alert
            style={{ marginTop: 16 }}
            type="error"
            showIcon
            message={`${wizBlocking.length} 项冲突阻止安装`}
            description="相同主机和路径为冲突，阻止部署。请修改组件包路由或前往网关路由页调整自定义路由。"
          />
        )}
        {wizNested.length > 0 && wizBlocking.length === 0 && (
          <Alert
            style={{ marginTop: 16 }}
            type="warning"
            showIcon
            message={`${wizNested.length} 项前缀嵌套需确认`}
            description="路由前缀嵌套允许部署，但预检提示，需操作人在网关路由页确认后方可继续。"
          />
        )}
      </>
    )
  }

  const wizExecute = () => {
    if (!wInfo || !wBundle) return null
    const topo = wInfo.topologies[wTopo]
    const replaced = wInfo.components.filter((c) => wExternal[c.name])
    return (
      <>
        <Card size="small" style={{ marginBottom: 16 }} title={<span><FileText size={14} style={{ verticalAlign: '-2px', marginRight: 6 }} />安装摘要</span>}>
          <KV k="产品 / 版本" v={`${wBundle.name} ${wBundle.version}`} mono />
          <KV k="拓扑" v={`${wTopo} · ${topo?.nodes ?? '-'} 台`} mono />
          <KV
            k="外部替代"
            v={
              replaced.length > 0
                ? replaced.map((c) => `${c.name} → ${wExtTarget[c.name] || '未选择'}`).join(' · ')
                : '全部组件自管'
            }
          />
          <KV k="部署阶段" v={wInfo.stages.map((s) => s.name).join(' → ')} mono />
          <KV k="回滚边界" v={wInfo.boundaryStage ? `after_stage ${wInfo.boundaryStage}` : '未声明'} mono danger={Boolean(wInfo.boundaryStage)} />
          <div style={{ display: 'flex', gap: 12, alignItems: 'center', marginTop: 8 }}>
            <span style={{ width: 88, color: '#6b7280', fontSize: 12 }}>目标环境</span>
            <Select
              size="small"
              style={{ minWidth: 180 }}
              value={wEnv}
              onChange={setWEnv}
              options={(environments.length > 0 ? environments.map((e) => e.name) : ['default']).map((name) => ({
                value: name,
                label: name,
              }))}
            />
          </div>
        </Card>
        {wInstallDone ? (
          <Alert
            type="success"
            showIcon
            message="安装完成"
            description="已生成站点级「已安装产品」记录与一组 Deployment，产品状态将自动刷新（3s 轮询）。"
          />
        ) : wInstalling ? (
          <Card size="small">
            <Space>
              <Spin size="small" />
              <span style={{ fontSize: 13, fontWeight: 600 }}>正在生成计划并下发…</span>
            </Space>
            <div style={{ fontSize: 12, color: '#6b7280', marginTop: 8 }}>
              渲染模板 → 预检 → 前置动作 → 分批执行（同步安装，小包秒级完成）
            </div>
          </Card>
        ) : wInstallError ? (
          <Alert type="error" showIcon message="安装失败" description={wInstallError} />
        ) : (
          <Alert
            type="info"
            showIcon
            message="点击「开始安装」后，平台按阶段顺序部署：每个阶段内部执行生成计划 → 预检 → 前置动作 → 分批执行。越过回滚边界后仅 independent_rollback 组件可单独回滚。"
          />
        )}
      </>
    )
  }

  const wizBody = () => {
    switch (wStep) {
      case 0:
        return wizVersions()
      case 1:
        return wizTopology()
      case 2:
        return wizAllocTable()
      case 3:
        return wizExternalStep()
      case 4:
        return wizParams()
      case 5:
        return wizPreflightStep()
      default:
        return wizExecute()
    }
  }

  // ---- drawer timeline ----

  const timeline = useMemo(
    () => (detail ? buildTimeline(detail, detailInfo, drawerPlan) : []),
    [detail, detailInfo, drawerPlan],
  )

  const boundaryIdx = timeline.findIndex((s) => s.boundaryAfter)
  const activeStageIdx = detail
    ? detail.status === 'running'
      ? timeline.length
      : timeline.findIndex((s) => s.name === detail.current_stage)
    : -1
  const crossed = boundaryIdx >= 0 && activeStageIdx > boundaryIdx
  const independentNames = timeline.flatMap((s) => s.comps.filter((c) => c.independent).map((c) => c.name))

  const timelineFrom =
    drawerPlan?.from_version ||
    detail?.components?.find((c) => c.previous_version)?.previous_version ||
    detail?.bundle_version ||
    ''
  const timelineTo = drawerPlan?.to_version || detail?.bundle_version || ''

  const renderTimeline = () => {
    if (!detail) return null
    if (timeline.length === 0) {
      return (
        <>
          <Alert
            type="info"
            showIcon
            style={{ marginBottom: 16 }}
            message="Bundle manifest 不可用，无法展示阶段时间线；以下为组件实时状态。"
          />
          <Table
            rowKey="component"
            size="small"
            pagination={false}
            dataSource={detail.components ?? []}
            columns={[
              { title: '组件', dataIndex: 'component', render: (v: string) => <span style={{ fontFamily: 'var(--mono)' }}>{v}</span> },
              { title: '当前版本', dataIndex: 'current_version', render: (v: string) => v || '-' },
              {
                title: '状态',
                dataIndex: 'status',
                render: (s: string) => {
                  const m = compStatusMeta[s] ?? { label: s, color: 'default' }
                  return <Tag color={m.color}>{m.label}</Tag>
                },
              },
            ]}
          />
        </>
      )
    }
    return (
      <div style={{ position: 'relative', paddingLeft: 8 }}>
        {timeline.map((stage, si) => {
          const states = stage.comps.map((c) => c.status)
          const st = stageState(states)
          const isFailedStage = detail.status === 'failed' && stage.name === detail.current_stage
          const isBackupStage = detail.status === 'awaiting_backup' && stage.name === detail.current_stage
          const nodeColor =
            st === 'done' ? '#16a34a' : st === 'fail' ? '#dc2626' : st === 'wait' || st === 'rolled' ? '#d97706' : st === 'active' ? '#5e6ad2' : '#e5e7eb'
          const nodeBg =
            st === 'done' ? '#16a34a' : st === 'fail' ? '#dc2626' : st === 'wait' || st === 'rolled' ? '#fffbeb' : st === 'active' ? '#eef0fb' : '#fff'
          const nodeFg = st === 'done' || st === 'fail' ? '#fff' : nodeColor
          return (
            <div key={stage.name}>
              <div style={{ position: 'relative', padding: '0 0 8px 30px' }}>
                {si < timeline.length - 1 && (
                  <span style={{ position: 'absolute', left: 8, top: 24, bottom: -4, width: 2, background: '#eef0f3' }} />
                )}
                <span
                  style={{
                    position: 'absolute',
                    left: 0,
                    top: 2,
                    width: 18,
                    height: 18,
                    borderRadius: '50%',
                    border: `2px solid ${nodeColor}`,
                    background: nodeBg,
                    color: nodeFg,
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    zIndex: 1,
                  }}
                >
                  {st === 'done' ? <Check size={11} /> : st === 'fail' ? <X size={11} /> : st === 'wait' ? <Clock size={11} /> : <span style={{ width: 6, height: 6, borderRadius: '50%', background: 'currentColor' }} />}
                </span>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 8 }}>
                  <span style={{ fontSize: 13, fontWeight: 600, fontFamily: 'var(--mono)' }}>{stage.name}</span>
                  <span style={{ fontSize: 12, color: '#9ca3af' }}>
                    阶段 {si + 1}/{timeline.length}
                  </span>
                  {isFailedStage && <Tag color="error" style={{ marginLeft: 'auto' }}>失败阶段</Tag>}
                </div>

                {isBackupStage && (
                  <Alert
                    type="warning"
                    showIcon
                    icon={<DatabaseBackup size={16} />}
                    style={{ marginBottom: 8 }}
                    message="等待备份确认（D-35）"
                    description={
                      <div>
                        <div style={{ fontSize: 12, marginBottom: 8 }}>
                          组件声明 upgrade.before: backup，且绑定外部服务，平台无法代为备份。请客户方人员确认已完成备份并填写备份标识。
                        </div>
                        {(backups.length > 0 ? backups : [{ component: '', external_service: '', database: '' }]).map((b, bi) => (
                          <Card size="small" key={`${b.component}-${bi}`} style={{ marginBottom: 8, background: '#fff' }}>
                            {b.component && <KV k="组件" v={b.component} mono />}
                            <KV k="外部服务" v={b.external_service || '-'} mono />
                            <KV k="需备份库名" v={b.database || '-'} mono />
                            <div style={{ marginTop: 8, marginBottom: 8 }}>
                              <div style={{ fontSize: 12, color: '#6b7280', marginBottom: 6 }}>
                                备份标识（文件名或备份系统编号）<span style={{ color: '#dc2626' }}>*</span>
                              </div>
                              <Input
                                style={{ fontFamily: 'var(--mono)' }}
                                placeholder="如 pg_backup_20261119_system_server.dump"
                                value={backupIds[b.component] ?? ''}
                                onChange={(e) => setBackupIds((prev) => ({ ...prev, [b.component]: e.target.value }))}
                              />
                            </div>
                            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                              <span style={{ fontSize: 11, color: '#9ca3af' }}>
                                确认人需具备 deployment.confirm_backup 权限 · 记入审计
                              </span>
                              <Button
                                size="small"
                                type="primary"
                                icon={<Check size={13} />}
                                loading={busy}
                                disabled={!b.component}
                                onClick={() => void doConfirmBackup(detail, b.component)}
                              >
                                确认已备份
                              </Button>
                            </div>
                          </Card>
                        ))}
                      </div>
                    }
                  />
                )}

                {stage.comps.map((c) => {
                  const m = compStatusMeta[c.status] ?? { label: c.status || '等待中', color: 'default' }
                  const canRoll =
                    Boolean(c.previousVersion) &&
                    Boolean(c.deploymentId) &&
                    (detail.status === 'running' || detail.status === 'failed') &&
                    (c.independent || !crossed)
                  return (
                    <div
                      key={c.name}
                      style={{ border: '1px solid #eef0f3', borderRadius: 9, padding: '10px 12px', marginBottom: 8, background: '#fff' }}
                    >
                      <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                        <span style={{ fontFamily: 'var(--mono)', fontSize: 12, fontWeight: 600 }}>{c.name}</span>
                        <span style={{ fontFamily: 'var(--mono)', fontSize: 12, color: '#6b7280', display: 'inline-flex', alignItems: 'center', gap: 5 }}>
                          {c.from || '-'} <ArrowRight size={12} /> <span style={{ color: '#18181b', fontWeight: 600 }}>{c.to || '-'}</span>
                        </span>
                        <Tag color={m.color}>{m.label}</Tag>
                        <span style={{ marginLeft: 'auto', display: 'flex', alignItems: 'center', gap: 8 }}>
                          {crossed ? (
                            <Tooltip title={c.independent ? '' : '越过回滚边界，非 independent_rollback 组件不可单独回滚'}>
                              <Button
                                size="small"
                                icon={<RotateCcw size={13} />}
                                disabled={!canRoll || busy}
                                onClick={() => void doRollbackComponent(detail, c.name)}
                              >
                                回滚
                              </Button>
                            </Tooltip>
                          ) : (detail.status === 'failed' || detail.status === 'running') &&
                            c.previousVersion &&
                            c.deploymentId ? (
                            <Button
                              size="small"
                              icon={<RotateCcw size={13} />}
                              disabled={busy}
                              onClick={() => void doRollbackComponent(detail, c.name)}
                            >
                              回滚
                            </Button>
                          ) : (
                            <span style={{ fontSize: 11, color: '#9ca3af' }}>
                              {boundaryIdx < 0 ? '未声明回滚边界 · 失败按包策略回滚' : '边界前 · 失败自动回滚'}
                            </span>
                          )}
                        </span>
                      </div>
                      {crossed && !c.independent && (
                        <div style={{ fontSize: 11, color: '#9ca3af', marginTop: 6, display: 'flex', alignItems: 'center', gap: 5 }}>
                          <Info size={12} /> 越过回滚边界：修复后继续或恢复备份
                        </div>
                      )}
                      {c.independent && (
                        <div style={{ fontSize: 11, color: '#9ca3af', marginTop: 6, display: 'flex', alignItems: 'center', gap: 5 }}>
                          <Shield size={12} /> independent_rollback · 旧版本兼容新后端，可单独回滚
                        </div>
                      )}
                    </div>
                  )
                })}

                {isFailedStage && (
                  <>
                    <Alert
                      type="error"
                      showIcon
                      style={{ marginBottom: 8 }}
                      message="升级失败"
                      description={detail.error || '组件执行失败，详见任务日志。'}
                    />
                    <Button
                      type="primary"
                      size="small"
                      icon={<Play size={13} />}
                      loading={busy}
                      style={{ marginBottom: 8 }}
                      onClick={() => void doResume(detail)}
                    >
                      从失败阶段继续
                    </Button>
                  </>
                )}
              </div>

              {stage.boundaryAfter && (
                <div style={{ position: 'relative', margin: '6px 0 14px', paddingLeft: 30 }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                    <span
                      style={{
                        fontSize: 11,
                        fontWeight: 600,
                        color: '#dc2626',
                        background: '#fef2f2',
                        border: '1px solid #fecaca',
                        padding: '2px 8px',
                        borderRadius: 6,
                        whiteSpace: 'nowrap',
                        display: 'inline-flex',
                        alignItems: 'center',
                        gap: 5,
                      }}
                    >
                      <AlertTriangle size={12} /> 回滚边界 · after_stage {stage.name}
                    </span>
                    <span style={{ flex: 1, height: 0, borderTop: '2px dashed #dc2626' }} />
                  </div>
                  <div style={{ fontSize: 11, color: '#9ca3af', marginTop: 8 }}>
                    越过此线后，仅 independent_rollback 组件（{independentNames.join(' / ') || '无'}）可单独回滚
                    {crossed ? ' · 本次已越过' : ''}
                  </div>
                </div>
              )}
            </div>
          )
        })}
        {detail.status === 'running' && (
          <Alert
            style={{ marginTop: 16 }}
            type="success"
            showIcon
            message={detail.components?.some((c) => c.previous_version) ? '升级完成' : '安装完成'}
            description={`全部 ${timeline.length} 个阶段成功，${detail.components?.length ?? 0} 个组件已切换至 ${detail.bundle_version}。${crossed ? '已越过回滚边界，记录归档。' : ''}`}
          />
        )}
      </div>
    )
  }

  // ---- table columns ----

  const columns: TableProps<ProductView>['columns'] = [
    {
      title: '产品',
      dataIndex: 'name',
      render: (name: string, p) => (
        <div>
          <Typography.Text strong>{name}</Typography.Text>
          <div style={{ fontSize: 12, color: '#9ca3af', fontFamily: 'var(--mono)' }}>
            {p.topology} · {p.components?.length ?? 0} 组件
          </div>
        </div>
      ),
    },
    {
      title: '版本',
      dataIndex: 'bundle_version',
      width: 170,
      render: (v: string, p) => {
        const target = upgradeTargetOf(p)
        return (
          <div>
            <span style={{ fontFamily: 'var(--mono)', fontWeight: 600 }}>{v}</span>
            <div style={{ marginTop: 6 }}>
              {target ? (
                <Tag color="purple" style={{ fontSize: 11 }}>
                  <ArrowUpCircle size={11} style={{ verticalAlign: '-2px', marginRight: 3 }} />
                  可升级 → {target}
                </Tag>
              ) : (
                <Tag color="success" style={{ fontSize: 11 }}>最新</Tag>
              )}
            </div>
          </div>
        )
      },
    },
    {
      title: '拓扑',
      dataIndex: 'topology',
      width: 100,
      render: (t: string) => <Tag style={{ fontFamily: 'var(--mono)' }}>{t}</Tag>,
    },
    {
      title: '状态',
      dataIndex: 'status',
      width: 140,
      render: (s: string) => {
        const m = productStatusMeta[s] ?? { label: s, color: 'default' }
        return <Tag color={m.color}>{m.label}</Tag>
      },
    },
    {
      title: '阶段进度',
      key: 'stages',
      width: 160,
      render: (_: unknown, p) => {
        const info = infoOf(p)
        if (!info || info.stages.length === 0) {
          return (
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
              {p.current_stage || '-'}
            </Typography.Text>
          )
        }
        const live = new Map((p.components ?? []).map((c) => [c.component, c.status]))
        const states = info.stages.map((s) => stageState(s.components.map((c) => live.get(c) ?? 'pending')))
        return <StageBar states={states} names={info.stages.map((s) => s.name)} />
      },
    },
    {
      title: '节点',
      key: 'nodes',
      width: 70,
      render: (_: unknown, p) => {
        const n = nodeCountOf(p)
        return <span style={{ fontFamily: 'var(--mono)', fontSize: 12 }}>{n || '-'}</span>
      },
    },
    {
      title: '最近升级',
      dataIndex: 'updated_at',
      width: 180,
      render: (t: string, p) => (
        <div>
          <span style={{ fontSize: 12, color: '#6b7280' }}>{formatTime(t)}</span>
          <div style={{ fontSize: 11, color: '#9ca3af' }}>
            {p.error ? p.error.slice(0, 40) : p.current_stage ? `阶段 ${p.current_stage}` : '成功'}
          </div>
        </div>
      ),
    },
    {
      title: '操作',
      key: 'actions',
      width: 190,
      render: (_: unknown, p) => {
        const target = upgradeTargetOf(p)
        const canUpgrade = p.status === 'running' || p.status === 'failed'
        return (
          <span onClick={(e) => e.stopPropagation()}>
            <Space size={0}>
              {p.status === 'failed' ? (
                <Button type="link" size="small" icon={<Play size={13} />} onClick={() => void openDetail(p.name)}>
                  继续升级
                </Button>
              ) : (
                <Button
                  type="link"
                  size="small"
                  icon={<ArrowUpCircle size={13} />}
                  disabled={!canUpgrade || !target}
                  onClick={() => openUpgrade(p)}
                >
                  升级
                </Button>
              )}
              <Button type="link" size="small" onClick={() => void openDetail(p.name)}>
                详情
              </Button>
            </Space>
          </span>
        )
      },
    },
  ]

  const detailReplacements = detail ? replacementsOf(detail) : {}
  const detailCanDelete = detail?.status === 'failed' || detail?.status === 'installing'
  const detailCanUpgrade = detail?.status === 'running' || detail?.status === 'failed'

  return (
    <div>
      {/* Page head (design: products.html). */}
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
        <Space direction="vertical" size={2}>
          <Typography.Text type="secondary" style={{ fontSize: 13 }}>
            共 {products.length} 个已安装产品 · 运行中 {stats.running} · 升级失败 {stats.failed} · 可升级{' '}
            {stats.upgradable}
          </Typography.Text>
          <Checkbox checked={changeOverride} onChange={(e) => setChangeOverride(e.target.checked)}>
            窗口外仍要变更（记入审计；手动冻结时仍然拒绝）
          </Checkbox>
        </Space>
        <Space>
          <Button icon={<Upload size={14} />} onClick={openBundleImport}>
            导入离线包
          </Button>
          <Button icon={<Upload size={14} />} onClick={() => navigate('/packages')}>
            导入 Bundle
          </Button>
          <Button type="primary" icon={<Plus size={14} />} onClick={openWizard}>
            安装产品
          </Button>
        </Space>
      </div>

      {/* Filter bar. */}
      <Card size="small" style={{ marginBottom: 16 }} styles={{ body: { padding: 12 } }}>
        <Space wrap>
          <Input
            allowClear
            placeholder="搜索产品名 / 版本"
            style={{ width: 240 }}
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
          <Select
            allowClear
            placeholder="全部拓扑"
            style={{ width: 140 }}
            value={topoFilter}
            onChange={setTopoFilter}
            options={['single', 'small', 'medium'].map((t) => ({ value: t, label: t }))}
          />
          <Select
            allowClear
            placeholder="全部状态"
            style={{ width: 160 }}
            value={statusFilter}
            onChange={setStatusFilter}
            options={[
              { value: 'running', label: '运行中' },
              { value: 'upgrading', label: '升级中' },
              { value: 'awaiting_backup', label: '等待备份确认' },
              { value: 'failed', label: '升级失败' },
              { value: 'installing', label: '安装中' },
            ]}
          />
          <Button onClick={() => refresh()}>刷新</Button>
          {lastRefresh && (
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
              上次刷新 {lastRefresh.toLocaleTimeString('zh-CN', { hour12: false })}
            </Typography.Text>
          )}
          <Typography.Text type="secondary" style={{ fontSize: 12 }}>
            阶段进度按 Bundle 声明的阶段顺序展示
          </Typography.Text>
        </Space>
      </Card>

      <Table
        rowKey="name"
        size="small"
        loading={loading}
        columns={columns}
        dataSource={filtered}
        onRow={(p) => ({ onClick: () => void openDetail(p.name), style: { cursor: 'pointer' } })}
        scroll={{ y: TABLE_SCROLL_Y }}
        pagination={{ pageSize: 20, showSizeChanger: false }}
      />
      <div style={{ marginTop: 12, display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
        <Typography.Text type="secondary" style={{ fontSize: 12 }}>
          显示 {filtered.length} 条，共 {products.length} 条 · 版本以 Bundle 仓库为基准
        </Typography.Text>
        <Button type="link" size="small" style={{ padding: 0 }} onClick={() => navigate('/gateway-routes')}>
          查看网关路由 →
        </Button>
      </div>

      {/* Install wizard (design: 7-step modal). */}
      <Modal
        title={wBundle ? `安装产品 · ${wBundle.name}` : '安装产品'}
        open={wizOpen}
        width={780}
        onCancel={() => setWizOpen(false)}
        styles={{ body: { maxHeight: 'calc(88vh - 170px)', overflowY: 'auto' } }}
        footer={
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <span style={{ fontSize: 12, color: '#9ca3af', marginRight: 'auto' }}>
              第 {wStep + 1} / {WIZ_STEPS.length} 步
            </span>
            <Button onClick={() => setWizOpen(false)}>取消</Button>
            {wStep > 0 && !wInstallDone && (
              <Button onClick={() => setWStep(wStep - 1)} disabled={wInstalling}>
                上一步
              </Button>
            )}
            {wInstallDone ? (
              <Button type="primary" onClick={() => setWizOpen(false)}>
                完成
              </Button>
            ) : (
              <Button
                type="primary"
                icon={wStep === WIZ_STEPS.length - 1 ? <Play size={14} /> : undefined}
                loading={wInstalling}
                disabled={wStep === WIZ_STEPS.length - 1 && wizBlocking.length > 0}
                onClick={wizNext}
              >
                {wStep === WIZ_STEPS.length - 1 ? '开始安装' : '下一步'}
              </Button>
            )}
          </div>
        }
      >
        <Steps
          size="small"
          current={wStep}
          items={WIZ_STEPS.map((t) => ({ title: t }))}
          style={{ marginBottom: 22 }}
        />
        {wizBody()}
      </Modal>

      {/* Upgrade modal (design: current → target + plan preview). */}
      <Modal
        title={upProduct ? `升级产品 · ${upProduct.name}` : '升级产品'}
        open={upProduct !== null}
        width={640}
        onCancel={() => setUpProduct(null)}
        styles={{ body: { maxHeight: 'calc(88vh - 170px)', overflowY: 'auto' } }}
        footer={[
          <Button key="cancel" onClick={() => setUpProduct(null)}>
            取消
          </Button>,
          <Button
            key="ok"
            type="primary"
            loading={busy}
            disabled={uPlanLoading || planBlockingConflicts.length > 0 || !uVersion}
            onClick={doUpgrade}
          >
            确认升级
          </Button>,
        ]}
      >
        {upProduct && (
          <Space direction="vertical" style={{ width: '100%' }} size={12}>
            <div style={{ display: 'flex', justifyContent: 'center', alignItems: 'center', gap: 18 }}>
              <div style={{ textAlign: 'center' }}>
                <div style={{ fontSize: 12, color: '#9ca3af', marginBottom: 8 }}>当前版本</div>
                <Tag style={{ fontSize: 14, padding: '4px 12px', fontFamily: 'var(--mono)' }}>
                  {upProduct.bundle_version}
                </Tag>
              </div>
              <ArrowRight size={20} color="#9ca3af" />
              <div style={{ textAlign: 'center' }}>
                <div style={{ fontSize: 12, color: '#9ca3af', marginBottom: 8 }}>目标版本</div>
                <Tag color="blue" style={{ fontSize: 14, padding: '4px 12px', fontFamily: 'var(--mono)' }}>
                  {uVersion ?? '-'}
                </Tag>
              </div>
            </div>
            <div>
              <Typography.Text type="secondary">目标 Bundle 版本</Typography.Text>
              <Select
                style={{ width: '100%' }}
                placeholder={upgradeCandidates.length === 0 ? '暂无其他已登记版本' : '选择目标版本'}
                value={uVersion}
                onChange={onPickUpgradeVersion}
                options={upgradeCandidates.map((b, i) => ({
                  value: b.version,
                  label: `${b.name} ${b.version}${i === 0 ? '（最新）' : ''}`,
                }))}
              />
              {(() => {
                const b = upgradeCandidates.find((x) => x.version === uVersion)
                const info = b?.manifest ? parseBundleManifest(b.manifest) : null
                return info && info.upgradeFrom.length > 0 ? (
                  <div style={{ fontSize: 12, color: '#9ca3af', marginTop: 5 }}>
                    允许升级来源 <span style={{ fontFamily: 'var(--mono)' }}>{info.upgradeFrom.join(' 或 ')}</span>
                    ，当前 {upProduct.bundle_version}（执行时校验约束）。
                  </div>
                ) : null
              })()}
            </div>
            <Spin spinning={uPlanLoading}>
              {uPlanError && <Alert type="error" showIcon message={uPlanError} />}
              {uPlan && (
                <>
                  <Card size="small" title="变更摘要" style={{ marginBottom: 12 }}>
                    <div style={{ fontSize: 12, lineHeight: 1.9 }}>
                      {(uPlan.stages ?? []).map((s) => (
                        <div key={s.name}>
                          <span style={{ fontFamily: 'var(--mono)', fontWeight: 600 }}>{s.name}</span>
                          {'：'}
                          {(s.components ?? []).map((c, i) => (
                            <span key={c.component}>
                              {i > 0 && ' · '}
                              {c.component} {c.from_version} → {c.to_version}
                              {c.independent_rollback && <Tag color="blue" style={{ fontSize: 10, marginLeft: 4 }}>independent</Tag>}
                            </span>
                          ))}
                          {s.boundary_after && (
                            <span style={{ color: '#dc2626', fontFamily: 'var(--mono)' }}> ｜ 回滚边界 after_stage {s.name}</span>
                          )}
                        </div>
                      ))}
                    </div>
                  </Card>
                  {newRequiredParams.length > 0 && (
                    <Card size="small" title="新必填参数（升级前必须填值）" style={{ marginBottom: 12 }}>
                      <Space direction="vertical" style={{ width: '100%' }} size={8}>
                        {newRequiredParams.map(({ component, param }) => (
                          <div key={`${component}/${param}`}>
                            <div style={{ fontSize: 12, color: '#6b7280', marginBottom: 4 }}>
                              <span style={{ fontFamily: 'var(--mono)' }}>
                                {component}.{param}
                              </span>
                              <span style={{ color: '#dc2626', marginLeft: 2 }}>*</span>
                            </div>
                            <Input
                              style={{ fontFamily: 'var(--mono)' }}
                              value={uValues[`${component}/${param}`] ?? ''}
                              onChange={(e) => setUValues((prev) => ({ ...prev, [`${component}/${param}`]: e.target.value }))}
                            />
                          </div>
                        ))}
                      </Space>
                    </Card>
                  )}
                  {planBackups.length > 0 && (
                    <Alert
                      style={{ marginBottom: 12 }}
                      type="warning"
                      showIcon
                      message="依赖外部服务时需升级前备份"
                      description={planBackups
                        .map((b) => `${b.component} 绑定 ${b.external_service}${b.database ? `（库 ${b.database}）` : ''}`)
                        .join('；') + '。相应阶段将暂停在「等待备份确认」，需客户方人员确认备份后继续。'}
                    />
                  )}
                  {planBlockingConflicts.length > 0 && (
                    <Alert
                      style={{ marginBottom: 12 }}
                      type="error"
                      showIcon
                      message="路由冲突阻止升级"
                      description={planBlockingConflicts.map((c) => `${c.a} 与 ${c.b} 路径相同`).join('；')}
                    />
                  )}
                  {planNestedConflicts.length > 0 && (
                    <Alert
                      style={{ marginBottom: 12 }}
                      type="warning"
                      showIcon
                      message="路由前缀嵌套（需确认）"
                      description={planNestedConflicts.map((c) => `${c.a} 与 ${c.b}`).join('；')}
                    />
                  )}
                </>
              )}
              {!uPlan && !uPlanLoading && !uPlanError && (
                <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                  选择目标版本后自动生成升级计划预览。
                </Typography.Text>
              )}
            </Spin>
          </Space>
        )}
      </Modal>

      {/* Detail drawer: info + rollback policy + upgrade timeline. */}
      <Drawer
        title={
          detail ? (
            <Space>
              <span>{detail.name}</span>
              <Tag color={(productStatusMeta[detail.status] ?? { color: 'default' }).color}>
                {(productStatusMeta[detail.status] ?? { label: detail.status }).label}
              </Tag>
            </Space>
          ) : (
            '产品详情'
          )
        }
        width={720}
        open={detailOpen}
        onClose={() => setDetailOpen(false)}
      >
        {detail && (
          <>
            <div style={{ fontSize: 12, color: '#9ca3af', fontFamily: 'var(--mono)', marginBottom: 16 }}>
              {detail.topology} · {detail.bundle_version} · {detail.name}
            </div>
            <Space style={{ marginBottom: 16 }} wrap>
              <Button
                type="primary"
                size="small"
                icon={<ArrowUpCircle size={13} />}
                disabled={!detailCanUpgrade || !upgradeTargetOf(detail)}
                onClick={() => openUpgrade(detail)}
              >
                升级
              </Button>
              <Button size="small" icon={<FileText size={13} />} disabled={!detailCanUpgrade} onClick={() => openUpgrade(detail)}>
                升级计划
              </Button>
              <Button size="small" icon={<Boxes size={13} />} onClick={() => navigate('/instances')}>
                关联实例
              </Button>
              <Popconfirm
                title={`确认删除产品 ${detail.name}？将级联删除其组件实例。`}
                onConfirm={() => doDelete(detail)}
                disabled={!detailCanDelete}
              >
                <Button size="small" danger disabled={!detailCanDelete}>
                  删除
                </Button>
              </Popconfirm>
              <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                状态每 3 秒自动刷新
              </Typography.Text>
            </Space>
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 14, marginBottom: 16 }}>
              <Card size="small" title={<span><Package size={14} style={{ verticalAlign: '-2px', marginRight: 6 }} />产品信息</span>}>
                <KV k="当前版本" v={detail.bundle_version} mono />
                <KV k="拓扑" v={detail.topology} mono />
                <KV k="节点数" v={nodeCountOf(detail) || '-'} mono />
                <KV k="创建时间" v={formatTime(detail.created_at)} />
                <KV k="更新时间" v={formatTime(detail.updated_at)} />
              </Card>
              <Card size="small" title={<span><Shield size={14} style={{ verticalAlign: '-2px', marginRight: 6 }} />回滚策略</span>}>
                <KV
                  k="回滚边界"
                  v={detailInfo?.boundaryStage ? `after ${detailInfo.boundaryStage}` : '未声明'}
                  mono
                  danger={Boolean(detailInfo?.boundaryStage)}
                />
                <KV
                  k="可独立回滚"
                  v={(detailInfo?.components ?? []).filter((c) => c.independentRollback).map((c) => c.name).join(' · ') || '无'}
                  mono
                />
                <KV k="外部依赖" v={Object.values(detailReplacements).join(' · ') || '无'} mono />
                <KV k="升级前备份" v={Object.keys(detailReplacements).length > 0 ? '必需（外部库）' : '按包声明'} />
              </Card>
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 16 }}>
              <Clock size={14} />
              <span style={{ fontSize: 13, fontWeight: 600 }}>
                升级时间线 · {timelineFrom} → {timelineTo}
              </span>
            </div>
            {renderTimeline()}
            {detail.components && detail.components.length > 0 && (
              <Card size="small" title="组件部署" style={{ marginTop: 16 }}>
                <Descriptions
                  size="small"
                  column={1}
                  items={detail.components.map((c) => ({
                    key: c.component,
                    label: <span style={{ fontFamily: 'var(--mono)' }}>{c.component}</span>,
                    children: (
                      <Space size={8} wrap>
                        <Tag color={(compStatusMeta[c.status] ?? { color: 'default' }).color}>
                          {(compStatusMeta[c.status] ?? { label: c.status }).label}
                        </Tag>
                        <Typography.Text code style={{ fontSize: 11 }}>
                          {c.current_version || '-'}
                        </Typography.Text>
                        {c.deployment_id ? (
                          <Typography.Text type="secondary" style={{ fontSize: 11, fontFamily: 'var(--mono)' }}>
                            {c.deployment_id.slice(0, 8)}…
                          </Typography.Text>
                        ) : (
                          <Typography.Text type="secondary" style={{ fontSize: 11 }}>
                            外部替代
                          </Typography.Text>
                        )}
                      </Space>
                    ),
                  }))}
                />
              </Card>
            )}
          </>
        )}
      </Drawer>

      <Modal
        title="导入离线包"
        open={bundleImportOpen}
        width={560}
        destroyOnClose
        maskClosable={false}
        closable={!bundleImportBusy}
        keyboard={!bundleImportBusy}
        onCancel={() => {
          if (bundleImportBusy) return
          closeBundleImport()
        }}
        footer={bundleImportFooter(
          bundlePhase,
          bundleFile,
          closeBundleImport,
          () => void startBundleImport(),
          () => void startBundleImport(),
        )}
      >
        <BundleImportBody phase={bundlePhase} file={bundleFile} onFile={setBundleFile} />
      </Modal>
    </div>
  )
}

const allocTh: CSSProperties = {
  border: '1px solid #eef0f3',
  padding: '8px 10px',
  textAlign: 'center',
  background: '#fcfcfd',
  fontWeight: 500,
  color: '#6b7280',
}

const allocTd: CSSProperties = {
  border: '1px solid #eef0f3',
  padding: '8px 10px',
}