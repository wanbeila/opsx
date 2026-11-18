// Minimal YAML-subset reader for machine-generated documents (package
// manifests, config-group schemas). The web bundle intentionally ships no
// YAML library; manifests use 2-space indentation and a JSON Schema subset,
// so an indentation-scoped scan is enough (same philosophy as the runtime
// detection in Instances.tsx). Supported: block mappings, block sequences
// of scalars, flow sequences [a, b], plain/quoted scalars and comments.
// Anchors, tags and multi-line block scalars are rejected; callers treat a
// parse failure as best-effort and fall back to manual input.

interface Line {
  indent: number
  text: string
}

function stripComment(line: string): string {
  let inSingle = false
  let inDouble = false
  for (let i = 0; i < line.length; i++) {
    const c = line[i]
    if (inDouble) {
      if (c === '\\') {
        i++
        continue
      }
      if (c === '"') inDouble = false
      continue
    }
    if (inSingle) {
      if (c === "'") {
        if (line[i + 1] === "'") {
          i++
          continue
        }
        inSingle = false
      }
      continue
    }
    if (c === '"') {
      inDouble = true
      continue
    }
    if (c === "'") {
      inSingle = true
      continue
    }
    if (c === '#' && (i === 0 || /\s/.test(line[i - 1]))) return line.slice(0, i)
  }
  return line
}

// splitFlow splits a flow-sequence body on top-level commas, respecting
// quotes and nested brackets.
function splitFlow(body: string): string[] {
  const parts: string[] = []
  let depth = 0
  let inSingle = false
  let inDouble = false
  let start = 0
  for (let i = 0; i < body.length; i++) {
    const c = body[i]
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
    else if (c === ',' && depth === 0) {
      parts.push(body.slice(start, i))
      start = i + 1
    }
  }
  parts.push(body.slice(start))
  return parts.map((p) => p.trim()).filter((p) => p !== '')
}

function parseScalar(raw: string): unknown {
  const s = raw.trim()
  if (s === '' || s === 'null' || s === '~') return null
  if (s === 'true') return true
  if (s === 'false') return false
  if (s.startsWith('[')) {
    if (!s.endsWith(']')) throw new Error(`yamlmini: bad flow sequence: ${s}`)
    return splitFlow(s.slice(1, -1)).map(parseScalar)
  }
  if (s.startsWith('"')) {
    try {
      return JSON.parse(s)
    } catch {
      return s.slice(1, -1)
    }
  }
  if (s.startsWith("'")) return s.slice(1, -1).replace(/''/g, "'")
  if (/^-?\d+$/.test(s)) return Number(s)
  if (/^-?\d+\.\d+$/.test(s)) return Number(s)
  return s
}

const KEY_RE = /^("(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^:]+):(?:\s+(.*))?$/

function unquoteKey(k: string): string {
  const s = k.trim()
  if (s.startsWith('"')) {
    try {
      return String(JSON.parse(s))
    } catch {
      return s.slice(1, -1)
    }
  }
  if (s.startsWith("'")) return s.slice(1, -1).replace(/''/g, "'")
  return s
}

function parseNode(lines: Line[], pos: number, indent: number): [unknown, number] {
  if (pos >= lines.length) return [null, pos]
  const first = lines[pos].text
  if (first === '-' || first.startsWith('- ')) return parseSeq(lines, pos, indent)
  return parseMap(lines, pos, indent)
}

function parseMap(lines: Line[], pos: number, indent: number): [Record<string, unknown>, number] {
  const out: Record<string, unknown> = {}
  let i = pos
  while (i < lines.length && lines[i].indent === indent) {
    if (lines[i].text.startsWith('{'))
      throw new Error(`yamlmini: flow mappings unsupported: ${lines[i].text}`)
    const m = KEY_RE.exec(lines[i].text)
    if (!m) throw new Error(`yamlmini: unsupported mapping line: ${lines[i].text}`)
    const key = unquoteKey(m[1])
    const rest = m[2]
    i++
    if (rest !== undefined && rest.trim() !== '') {
      out[key] = parseScalar(rest)
    } else if (i < lines.length && lines[i].indent > indent) {
      const [child, next] = parseNode(lines, i, lines[i].indent)
      out[key] = child
      i = next
    } else {
      out[key] = null
    }
  }
  return [out, i]
}

function parseSeq(lines: Line[], pos: number, indent: number): [unknown[], number] {
  const out: unknown[] = []
  let i = pos
  while (i < lines.length && lines[i].indent === indent && /^-(\s|$)/.test(lines[i].text)) {
    const item = lines[i].text.slice(1).trim()
    i++
    if (item === '') {
      if (i < lines.length && lines[i].indent > indent) {
        const [child, next] = parseNode(lines, i, lines[i].indent)
        out.push(child)
        i = next
      } else {
        out.push(null)
      }
    } else {
      out.push(parseScalar(item))
    }
  }
  return [out, i]
}

// parseYamlMini parses a whole YAML-subset document. Throws on unsupported
// syntax so callers can fall back gracefully.
export function parseYamlMini(src: string): unknown {
  const lines: Line[] = []
  for (const raw of src.split(/\r?\n/)) {
    const stripped = stripComment(raw)
    if (!stripped.trim()) continue
    if (/^\s*(---|\.\.\.)\s*$/.test(stripped)) continue
    const indent = stripped.length - stripped.trimStart().length
    lines.push({ indent, text: stripped.trim() })
  }
  if (lines.length === 0) return null
  const [value, pos] = parseNode(lines, 0, lines[0].indent)
  if (pos !== lines.length) throw new Error('yamlmini: unexpected trailing content')
  return value
}

// yamlField extracts one top-level field from a larger YAML document
// (e.g. `requires` / `params` / `uses` out of a package.yaml manifest) and
// parses just that block, leaving unmodeled regions (jobs, templates with
// block scalars, ...) untouched. Returns null when the field is absent.
export function yamlField(src: string, key: string): unknown {
  const lines = src.split(/\r?\n/)
  const re = new RegExp(`^${key.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}:\\s*(.*)$`)
  for (let i = 0; i < lines.length; i++) {
    const stripped = stripComment(lines[i])
    if (!stripped.trim() || /^\s/.test(stripped)) continue
    const m = re.exec(stripped)
    if (!m) continue
    const inline = m[1].trim()
    if (inline !== '') return parseScalar(inline)
    const body: Line[] = []
    for (let j = i + 1; j < lines.length; j++) {
      const s = stripComment(lines[j])
      if (!s.trim()) continue
      const indent = s.length - s.trimStart().length
      if (indent === 0) break
      body.push({ indent, text: s.trim() })
    }
    if (body.length === 0) return null
    const min = Math.min(...body.map((l) => l.indent))
    const text = body.map((l) => ' '.repeat(l.indent - min) + l.text).join('\n')
    return parseYamlMini(text)
  }
  return null
}

// asRecord narrows an unknown parse result to a plain object map.
export function asRecord(v: unknown): Record<string, unknown> | null {
  if (v && typeof v === 'object' && !Array.isArray(v)) return v as Record<string, unknown>
  return null
}

// asStringList normalizes a YAML string-or-list field (provides, uses).
export function asStringList(v: unknown): string[] {
  if (typeof v === 'string') return [v]
  if (Array.isArray(v)) return v.filter((x): x is string => typeof x === 'string')
  return []
}
