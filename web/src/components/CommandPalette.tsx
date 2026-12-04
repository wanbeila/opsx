import { useEffect, useMemo, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Empty, Input, Modal, Tag, Typography } from 'antd'
import type { InputRef } from 'antd'
import { Boxes, Compass, Search, Server, Store } from 'lucide-react'
import {
  listCatalog,
  listDeployments,
  listNodes,
  type CatalogItem,
  type DeploymentView,
  type NodeView,
} from '../api/client'

export interface PaletteRouteItem {
  path: string
  title: string
  keywords?: string
}

interface CommandItem {
  id: string
  group: '页面' | '服务器' | '应用商店' | '应用实例'
  title: string
  subtitle?: string
  tag?: string
  tagColor?: string
  to: string
  searchText: string
}

export default function CommandPalette({
  open,
  onClose,
  routes,
}: {
  open: boolean
  onClose: () => void
  routes: PaletteRouteItem[]
}) {
  const navigate = useNavigate()
  const inputRef = useRef<InputRef>(null)
  const [query, setQuery] = useState('')
  const [activeIdx, setActiveIdx] = useState(0)
  const [nodes, setNodes] = useState<NodeView[]>([])
  const [apps, setApps] = useState<CatalogItem[]>([])
  const [deployments, setDeployments] = useState<DeploymentView[]>([])

  useEffect(() => {
    if (!open) return
    setQuery('')
    setActiveIdx(0)
    window.setTimeout(() => inputRef.current?.focus(), 20)

    let cancelled = false
    Promise.allSettled([listNodes(), listCatalog('all'), listDeployments()]).then(
      ([nRes, cRes, dRes]) => {
        if (cancelled) return
        if (nRes.status === 'fulfilled') setNodes(nRes.value.data.nodes ?? [])
        if (cRes.status === 'fulfilled') setApps(cRes.value.data.catalog ?? [])
        if (dRes.status === 'fulfilled') setDeployments(dRes.value.data.deployments ?? [])
      },
    )
    return () => {
      cancelled = true
    }
  }, [open])

  const allItems = useMemo<CommandItem[]>(() => {
    const out: CommandItem[] = []
    for (const r of routes) {
      out.push({
        id: `route:${r.path}`,
        group: '页面',
        title: r.title,
        subtitle: r.path,
        to: r.path,
        searchText: `${r.title} ${r.path} ${r.keywords ?? ''}`.toLowerCase(),
      })
    }
    for (const n of nodes) {
      const addr = n.ssh?.host || n.last_addr || ''
      out.push({
        id: `node:${n.id}`,
        group: '服务器',
        title: n.hostname,
        subtitle: addr ? `${addr}${n.group ? ` · ${n.group}` : ''}` : n.id.slice(0, 12),
        tag: n.access_mode === 'ssh' ? 'SSH' : 'Agent',
        tagColor: n.access_mode === 'ssh' ? 'blue' : 'green',
        to: `/nodes/${encodeURIComponent(n.id)}`,
        searchText: `${n.hostname} ${addr} ${n.group} ${n.id} ${n.access_mode}`.toLowerCase(),
      })
    }
    const seenApps = new Set<string>()
    for (const a of apps) {
      if (seenApps.has(a.name)) continue
      seenApps.add(a.name)
      out.push({
        id: `app:${a.name}`,
        group: '应用商店',
        title: a.title || a.name,
        subtitle: `${a.name} · v${a.version}`,
        tag: '应用',
        to: '/catalog',
        searchText: `${a.title ?? ''} ${a.name} ${a.description ?? ''} ${a.category ?? ''}`.toLowerCase(),
      })
    }
    for (const d of deployments) {
      out.push({
        id: `dep:${d.id}`,
        group: '应用实例',
        title: d.name,
        subtitle: d.package_id,
        tag: d.runtime === 'compose' ? 'Docker' : d.runtime,
        tagColor: 'geekblue',
        to: '/instances',
        searchText: `${d.name} ${d.package_id} ${d.runtime}`.toLowerCase(),
      })
    }
    return out
  }, [routes, nodes, apps, deployments])

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase()
    if (!q) return allItems.slice(0, 14)
    const terms = q.split(/\s+/).filter(Boolean)
    return allItems
      .filter((item) => terms.every((t) => item.searchText.includes(t)))
      .slice(0, 20)
  }, [allItems, query])

  useEffect(() => {
    setActiveIdx(0)
  }, [query])

  const go = (item: CommandItem) => {
    onClose()
    navigate(item.to)
  }

  const groupIcon = (group: CommandItem['group']) => {
    switch (group) {
      case '服务器':
        return <Server size={14} style={{ color: '#2563eb', flexShrink: 0 }} />
      case '应用商店':
        return <Store size={14} style={{ color: '#16a34a', flexShrink: 0 }} />
      case '应用实例':
        return <Boxes size={14} style={{ color: '#d97706', flexShrink: 0 }} />
      default:
        return <Compass size={14} style={{ color: '#64748b', flexShrink: 0 }} />
    }
  }

  return (
    <Modal
      open={open}
      onCancel={onClose}
      footer={null}
      closable={false}
      width={560}
      styles={{ body: { padding: 12 } }}
    >
      <Input
        ref={inputRef}
        size="large"
        prefix={<Search size={16} style={{ color: '#94a3b8', marginRight: 4 }} />}
        placeholder="搜索页面、服务器主机名/IP、应用或实例…"
        value={query}
        onChange={(e) => setQuery(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === 'ArrowDown') {
            e.preventDefault()
            setActiveIdx((i) => (filtered.length === 0 ? 0 : (i + 1) % filtered.length))
          } else if (e.key === 'ArrowUp') {
            e.preventDefault()
            setActiveIdx((i) =>
              filtered.length === 0 ? 0 : (i - 1 + filtered.length) % filtered.length,
            )
          } else if (e.key === 'Enter' && filtered[activeIdx]) {
            e.preventDefault()
            go(filtered[activeIdx])
          }
        }}
        allowClear
      />

      <div style={{ marginTop: 10, maxHeight: 360, overflowY: 'auto' }}>
        {filtered.length === 0 ? (
          <Empty
            image={Empty.PRESENTED_IMAGE_SIMPLE}
            description="没有匹配的页面或资源"
            style={{ margin: '24px 0' }}
          />
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
            {filtered.map((item, idx) => (
              <div
                key={item.id}
                className="opsx-cmd-item"
                data-active={idx === activeIdx ? 'true' : 'false'}
                onMouseEnter={() => setActiveIdx(idx)}
                onClick={() => go(item)}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: 10, minWidth: 0 }}>
                  {groupIcon(item.group)}
                  <div style={{ minWidth: 0 }}>
                    <div
                      style={{
                        fontSize: 13,
                        fontWeight: 500,
                        color: '#18181b',
                        overflow: 'hidden',
                        textOverflow: 'ellipsis',
                        whiteSpace: 'nowrap',
                      }}
                    >
                      {item.title}
                    </div>
                    {item.subtitle && (
                      <div
                        style={{
                          fontSize: 11,
                          color: '#64748b',
                          fontFamily: 'var(--mono)',
                          overflow: 'hidden',
                          textOverflow: 'ellipsis',
                          whiteSpace: 'nowrap',
                        }}
                      >
                        {item.subtitle}
                      </div>
                    )}
                  </div>
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexShrink: 0 }}>
                  {item.tag && (
                    <Tag color={item.tagColor} style={{ margin: 0, fontSize: 11 }}>
                      {item.tag}
                    </Tag>
                  )}
                  <Typography.Text type="secondary" style={{ fontSize: 11 }}>
                    {item.group}
                  </Typography.Text>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      <div
        style={{
          marginTop: 10,
          paddingTop: 8,
          borderTop: '1px solid #eceef2',
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          fontSize: 11,
          color: '#94a3b8',
        }}
      >
        <span>↑ ↓ 选择 · Enter 跳转 · Esc 关闭</span>
        <span>共 {allItems.length} 项可检索</span>
      </div>
    </Modal>
  )
}
