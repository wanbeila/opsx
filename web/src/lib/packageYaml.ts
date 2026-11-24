import { Document, isMap, isScalar, isSeq, parseDocument } from 'yaml'

// Form state for the modeled subset of a package.yaml manifest. Merge writes
// these fields back onto the parsed document, so unmodeled keys (requires,
// uses, gateway, metrics, jobs, siteKey, cluster, bind, hooks, and the rest)
// and comments on nodes that are not replaced stay in the output.

export type JsonValue = string | number | boolean | null | JsonValue[] | JsonObject

export interface JsonObject {
  [key: string]: JsonValue
}

export interface PackageFormModel {
  apiVersion: string
  kind: string
  name: string
  version: string
  revision: number
  titleZh: string
  platforms: string[]
  scope: string
  rollback: string
  // params.properties. Sibling schema keys such as type and required stay on
  // the document and are not part of this object.
  params: JsonObject
  systemd: JsonObject | null
  compose: JsonObject | null
  readiness: JsonObject | null
  preflight: JsonValue[] | null
  resources: JsonObject | null
}

export interface LockArtifactRow {
  key: string
  sha256: string
  size: number
  arch: string
}

export type StarterPresetId = 'blank' | 'go-systemd' | 'java-systemd' | 'docker-compose'

export interface StarterPackage {
  manifest: string
  lock: string
  templates: Record<string, string>
  scripts: Record<string, string>
}

export type ManifestFormResult =
  | { ok: true; form: PackageFormModel }
  | { ok: false; error: string; line?: number }

const API_VERSION = 'opsx.suaniao.tech/v1alpha1'

function plain(value: unknown): unknown {
  if (isMap(value) || isSeq(value)) return value.toJSON()
  return value
}

function same(left: unknown, right: unknown): boolean {
  if (left === right) return true
  if (left == null || right == null) return false
  if (typeof left !== 'object' || typeof right !== 'object') return false
  if (Array.isArray(left) || Array.isArray(right)) {
    if (!Array.isArray(left) || !Array.isArray(right) || left.length !== right.length) return false
    for (let i = 0; i < left.length; i += 1) {
      if (!same(left[i], right[i])) return false
    }
    return true
  }
  const leftRecord = left as Record<string, unknown>
  const rightRecord = right as Record<string, unknown>
  const leftKeys = Object.keys(leftRecord)
  const rightKeys = Object.keys(rightRecord)
  if (leftKeys.length !== rightKeys.length) return false
  for (const key of leftKeys) {
    if (!Object.prototype.hasOwnProperty.call(rightRecord, key)) return false
    if (!same(leftRecord[key], rightRecord[key])) return false
  }
  return true
}

function asString(value: unknown): string {
  const valuePlain = plain(value)
  if (typeof valuePlain === 'string') return valuePlain
  if (typeof valuePlain === 'number' || typeof valuePlain === 'boolean') return String(valuePlain)
  return ''
}

function asRevision(value: unknown): number {
  const valuePlain = plain(value)
  if (typeof valuePlain === 'number' && Number.isFinite(valuePlain)) return valuePlain
  if (typeof valuePlain === 'string' && valuePlain.trim() !== '') {
    const numeric = Number(valuePlain)
    if (Number.isFinite(numeric)) return numeric
  }
  return 0
}

function asObject(value: unknown): JsonObject | null {
  if (value == null) return null
  const valuePlain = plain(value)
  if (valuePlain == null || typeof valuePlain !== 'object' || Array.isArray(valuePlain)) return null
  return valuePlain as JsonObject
}

function asList(value: unknown): JsonValue[] | null {
  if (value == null) return null
  const valuePlain = plain(value)
  if (!Array.isArray(valuePlain)) return null
  return valuePlain as JsonValue[]
}

function asStringList(value: unknown): string[] {
  const list = asList(value)
  if (list == null) return []
  return list.map((item) => (item == null ? '' : String(item)))
}

function formFromDocument(doc: Document): PackageFormModel {
  return {
    apiVersion: asString(doc.getIn(['apiVersion'])),
    kind: asString(doc.getIn(['kind'])),
    name: asString(doc.getIn(['metadata', 'name'])),
    version: asString(doc.getIn(['metadata', 'version'])),
    revision: asRevision(doc.getIn(['metadata', 'revision'])),
    titleZh: asString(doc.getIn(['metadata', 'title', 'zh'])),
    platforms: asStringList(doc.getIn(['platforms'])),
    scope: asString(doc.getIn(['scope'])),
    rollback: asString(doc.getIn(['upgrade', 'rollback'])),
    params: asObject(doc.getIn(['params', 'properties'])) ?? {},
    systemd: asObject(doc.getIn(['runtimes', 'systemd'])),
    compose: asObject(doc.getIn(['runtimes', 'compose'])),
    readiness: asObject(doc.getIn(['health', 'readiness'])),
    preflight: asList(doc.getIn(['preflight'])),
    resources: asObject(doc.getIn(['resources'])),
  }
}

function syntaxFailure(doc: Document): ManifestFormResult | null {
  const failure = doc.errors[0]
  if (!failure) return null
  const line = failure.linePos?.[0]?.line
  if (typeof line === 'number') return { ok: false, error: failure.message, line }
  return { ok: false, error: failure.message }
}

export function parseManifestToForm(yamlText: string): ManifestFormResult {
  try {
    const doc = parseDocument(yamlText)
    const failure = syntaxFailure(doc)
    if (failure) return failure
    return { ok: true, form: formFromDocument(doc) }
  } catch (err) {
    const error = err instanceof Error ? err.message : String(err)
    return { ok: false, error }
  }
}

function assignString(doc: Document, path: string[], value: string, omitEmpty: boolean): void {
  const current = doc.getIn(path)
  if (omitEmpty && value === '' && (current === undefined || current === null)) return
  if (omitEmpty && value === '') {
    doc.deleteIn(path)
    return
  }
  if (asString(current) !== value) doc.setIn(path, value)
}

function assignRevision(doc: Document, revision: number): void {
  const current = doc.getIn(['metadata', 'revision'])
  if (typeof current === 'number' && current === revision) return
  if (typeof current === 'string' && current.trim() !== '' && Number(current) === revision) return
  doc.setIn(['metadata', 'revision'], revision)
}

// metadata.title is a map. Only zh is modeled, so en and any other language stay.
function assignTitleZh(doc: Document, titleZh: string): void {
  const title = doc.getIn(['metadata', 'title'])
  if (title != null && !isMap(title)) {
    if (titleZh === '') return
    doc.setIn(['metadata', 'title'], { zh: titleZh })
    return
  }
  const current = title == null ? undefined : doc.getIn(['metadata', 'title', 'zh'])
  if (titleZh === '' && (current === undefined || current === null)) return
  if (asString(current) !== titleZh) doc.setIn(['metadata', 'title', 'zh'], titleZh)
}

function assignPlatforms(doc: Document, platforms: string[]): void {
  const current = doc.getIn(['platforms'])
  if (current === undefined && platforms.length === 0) return
  if (current !== undefined && same(asStringList(current), platforms)) return
  doc.setIn(['platforms'], platforms)
}

// Replace params.properties only. type, required, and other schema keywords stay.
function assignParams(doc: Document, properties: JsonObject): void {
  const current = doc.getIn(['params', 'properties'])
  if (current === undefined && Object.keys(properties).length === 0) return
  if (current !== undefined && same(plain(current), properties)) return
  if (!doc.hasIn(['params', 'type'])) doc.setIn(['params', 'type'], 'object')
  doc.setIn(['params', 'properties'], properties)
}

function assignValue(doc: Document, path: string[], value: JsonValue | null): void {
  const current = doc.getIn(path)
  if (value == null) {
    if (current !== undefined && current !== null) doc.deleteIn(path)
    return
  }
  if (current !== undefined && same(plain(current), value)) return
  doc.setIn(path, value)
}

export function mergeFormIntoManifest(baseYamlText: string, form: PackageFormModel): string {
  const doc = parseDocument(baseYamlText)
  assignString(doc, ['apiVersion'], form.apiVersion, false)
  assignString(doc, ['kind'], form.kind, false)
  assignString(doc, ['metadata', 'name'], form.name, false)
  assignString(doc, ['metadata', 'version'], form.version, false)
  assignRevision(doc, form.revision)
  assignTitleZh(doc, form.titleZh)
  assignPlatforms(doc, form.platforms)
  assignString(doc, ['scope'], form.scope, true)
  assignString(doc, ['upgrade', 'rollback'], form.rollback, true)
  assignParams(doc, form.params)
  assignValue(doc, ['runtimes', 'systemd'], form.systemd)
  assignValue(doc, ['runtimes', 'compose'], form.compose)
  assignValue(doc, ['health', 'readiness'], form.readiness)
  assignValue(doc, ['preflight'], form.preflight)
  assignValue(doc, ['resources'], form.resources)
  return doc.toString()
}

function nodeText(value: unknown): string {
  if (isScalar(value)) return value.value == null ? '' : String(value.value)
  const valuePlain = plain(value)
  if (typeof valuePlain === 'string' || typeof valuePlain === 'number' || typeof valuePlain === 'boolean') {
    return String(valuePlain)
  }
  return ''
}

function asSize(value: unknown): number {
  if (typeof value === 'number' && Number.isFinite(value)) return value
  if (typeof value === 'string' && value.trim() !== '') {
    const numeric = Number(value)
    if (Number.isFinite(numeric)) return numeric
  }
  return 0
}

export function parseLockYaml(lockText: string): LockArtifactRow[] {
  const doc = parseDocument(lockText)
  const failure = doc.errors[0]
  if (failure) throw new Error(failure.message)
  const artifacts = doc.getIn(['artifacts'])
  if (!isMap(artifacts)) return []
  const rows: LockArtifactRow[] = []
  for (const item of artifacts.items) {
    const entry = isMap(item.value) ? item.value.toJSON() : null
    const record = entry != null && typeof entry === 'object' ? (entry as Record<string, unknown>) : {}
    rows.push({
      key: nodeText(item.key),
      sha256: record.sha256 == null ? '' : String(record.sha256),
      size: asSize(record.size),
      arch: record.arch == null ? '' : String(record.arch),
    })
  }
  return rows
}

export function serializeLockYaml(rows: LockArtifactRow[]): string {
  const artifacts: Record<string, { sha256: string; size: number; arch: string }> = {}
  for (const row of rows) {
    artifacts[row.key] = { sha256: row.sha256, size: row.size, arch: row.arch }
  }
  return new Document({ artifacts }).toString()
}

export function bumpCloneManifest(manifestYaml: string): string {
  const doc = parseDocument(manifestYaml)
  const current = doc.getIn(['metadata', 'revision'])
  const numeric = typeof current === 'number' ? current : Number(current)
  const next = Number.isFinite(numeric) ? numeric + 1 : 1
  doc.setIn(['metadata', 'revision'], next)
  return doc.toString()
}

function emptyCarrier(): Pick<StarterPackage, 'lock' | 'templates' | 'scripts'> {
  return { lock: serializeLockYaml([]), templates: {}, scripts: {} }
}

function blankPreset(): StarterPackage {
  return {
    ...emptyCarrier(),
    manifest: `apiVersion: ${API_VERSION}
kind: Package
metadata:
  name: my-package
  version: 0.1.0
  revision: 1
platforms:
  - linux/amd64
`,
  }
}

// Spec 03 §7.1: one systemd runtime, one artifact, one unit exec, one template.
function goSystemdPreset(): StarterPackage {
  return {
    ...emptyCarrier(),
    templates: {
      'templates/config.yaml.tmpl': 'listen: "127.0.0.1:8080"\nversion: "{{ .Version }}"\n',
    },
    manifest: `apiVersion: ${API_VERSION}
kind: Package
metadata:
  name: go-service
  version: 0.1.0
  revision: 1
  title:
    zh: Go 服务
platforms:
  - linux/amd64
scope: instance
runtimes:
  systemd:
    artifacts:
      - src: "go-service-{{ .Version }}-{{ .Arch }}"
        dest: bin/go-service
    files:
      - template: templates/config.yaml.tmpl
        dest: config/config.yaml
    unit:
      name: opsx-go-service
      exec: "{{ .Instance.Current }}/bin/go-service"
      restart: on-failure
health:
  readiness:
    tcp:
      addr: "127.0.0.1:8080"
upgrade:
  rollback: switch
`,
  }
}

// Spec 03 §7.1: JDK unit, jar artifact, and one Spring config template.
function javaSystemdPreset(): StarterPackage {
  return {
    ...emptyCarrier(),
    templates: {
      'templates/application.yaml.tmpl':
        'server:\n  port: 8080\ninfo:\n  version: "{{ .Version }}"\n',
    },
    manifest: `apiVersion: ${API_VERSION}
kind: Package
metadata:
  name: java-service
  version: 0.1.0
  revision: 1
  title:
    zh: Java 服务
platforms:
  - linux/amd64
scope: instance
runtimes:
  systemd:
    needs: [jdk21]
    artifacts:
      - src: "java-service-{{ .Version }}.jar"
        dest: app.jar
    files:
      - template: templates/application.yaml.tmpl
        dest: config/application.yaml
    unit:
      name: opsx-java-service
      exec: "{{ .Needs.jdk21.home }}/bin/java -jar app.jar --spring.config.additional-location=file:config/"
      restart: on-failure
health:
  readiness:
    http:
      url: "http://127.0.0.1:8080/actuator/health/readiness"
upgrade:
  rollback: switch
`,
  }
}

// Spec 03 §7.2: one compose runtime, images plus a compose file template.
function dockerComposePreset(): StarterPackage {
  return {
    ...emptyCarrier(),
    templates: {
      'templates/docker-compose.yml.tmpl': `services:
  app:
    image: "example/compose-service:{{ .Version }}"
    ports:
      - "8080:8080"
`,
    },
    manifest: `apiVersion: ${API_VERSION}
kind: Package
metadata:
  name: compose-service
  version: 0.1.0
  revision: 1
  title:
    zh: Compose 服务
platforms:
  - linux/amd64
scope: instance
runtimes:
  compose:
    images:
      - ref: "example/compose-service:{{ .Version }}"
        artifact: "images/compose-service-{{ .Version }}-{{ .Arch }}.tar"
    files:
      - template: templates/docker-compose.yml.tmpl
        dest: docker-compose.yml
health:
  readiness:
    tcp:
      addr: "127.0.0.1:8080"
upgrade:
  rollback: switch
`,
  }
}

export function buildStarterPreset(preset: StarterPresetId): StarterPackage {
  switch (preset) {
    case 'blank':
      return blankPreset()
    case 'go-systemd':
      return goSystemdPreset()
    case 'java-systemd':
      return javaSystemdPreset()
    case 'docker-compose':
      return dockerComposePreset()
    default: {
      const _exhaustive: never = preset
      throw _exhaustive
    }
  }
}
