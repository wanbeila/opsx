import { useEffect, useMemo, useState } from 'react'
import { Badge, Drawer, Dropdown, Layout, Menu, Spin, Tabs } from 'antd'
import { Outlet, useLocation, useNavigate } from 'react-router-dom'
import axios from 'axios'
import { canOpenTerminal, currentUser, getSettings, listAlerts, logout } from '../api/client'
import {
  Activity,
  Bell,
  Boxes,
  LayoutDashboard,
  ListChecks,
  LogOut,
  Menu as MenuIcon,
  Network,
  Package,
  PanelLeftClose,
  PanelLeftOpen,
  ScrollText,
  Search,
  Server,
  Settings,
  Shield,
  ShieldCheck,
  SlidersHorizontal,
  Store,
} from 'lucide-react'
import CommandPalette, { type PaletteRouteItem } from './CommandPalette'

const { Sider, Header, Content } = Layout

type MenuLeaf = { key: string; label: string; icon: JSX.Element }
type SectionTab = { key: string; label: string }
type Gate = 'checking' | 'authenticated' | 'enroll' | 'error'

const roleNames: Record<string, string> = {
  admin: '管理员',
  ops: '运维',
  sysadmin: '系统管理员',
  auditor: '审计员',
  reader: '只读',
  vendor: '厂商协助',
}

// Slimmed-down sidebar: 4 clear groups (12 items) + Overview.
// Secondary/low-frequency pages live as top sub-tabs under their parent section
// while keeping every existing route URL working unchanged.
const menuGroups: { key: string; label: string; icon: JSX.Element; children: MenuLeaf[] }[] = [
  {
    key: 'infra',
    label: '基础设施',
    icon: <Server size={16} />,
    children: [
      { key: '/nodes', label: '服务器', icon: <Server size={16} /> },
      { key: '/dashboard', label: '监控与告警', icon: <Activity size={16} /> },
    ],
  },
  {
    key: 'delivery',
    label: '应用交付',
    icon: <Store size={16} />,
    children: [
      { key: '/catalog', label: '应用商店', icon: <Store size={16} /> },
      { key: '/instances', label: '应用实例', icon: <Boxes size={16} /> },
      { key: '/registries', label: '镜像仓库', icon: <Package size={16} /> },
    ],
  },
  {
    key: 'ops',
    label: '运维工具',
    icon: <ListChecks size={16} />,
    children: [
      { key: '/tasks', label: '任务中心', icon: <ListChecks size={16} /> },
      { key: '/logs', label: '实时日志', icon: <ScrollText size={16} /> },
      { key: '/port-forwards', label: '端口转发与隧道', icon: <Network size={16} /> },
    ],
  },
  {
    key: 'system',
    label: '安全与系统',
    icon: <Shield size={16} />,
    children: [
      { key: '/audit', label: '审批与审计', icon: <ShieldCheck size={16} /> },
      { key: '/config-groups', label: '高级配置', icon: <SlidersHorizontal size={16} /> },
      { key: '/settings', label: '系统设置', icon: <Settings size={16} /> },
    ],
  },
]

// Multi-tab sections: each route maps to its parent sidebar key and sibling tabs.
const sectionTabsByParent: Record<string, SectionTab[]> = {
  '/nodes': [
    { key: '/nodes', label: '服务器列表' },
    { key: '/tokens', label: '加入令牌与 API Token' },
    { key: '/baseline', label: '服务器基线' },
  ],
  '/dashboard': [
    { key: '/dashboard', label: '监控看板' },
    { key: '/alerts', label: '告警管理' },
  ],
  '/instances': [
    { key: '/instances', label: '实例列表' },
    { key: '/products', label: '产品组合' },
    { key: '/drift', label: '配置漂移' },
    { key: '/instance-backups', label: '实例备份' },
  ],
  '/tasks': [
    { key: '/tasks', label: '执行任务' },
    { key: '/package-jobs', label: '定时任务' },
  ],
  '/audit': [
    { key: '/audit', label: '审计日志' },
    { key: '/approvals', label: '操作审批' },
  ],
  '/config-groups': [
    { key: '/config-groups', label: '配置组' },
    { key: '/external-services', label: '外部服务' },
    { key: '/gateway-routes', label: '网关路由' },
    { key: '/site-secrets', label: '站点密钥' },
    { key: '/packages', label: '底层安装包与签名' },
    { key: '/adoptions', label: '纳管迁移' },
  ],
  '/settings': [
    { key: '/settings', label: '常规设置' },
    { key: '/users', label: '用户与角色' },
    { key: '/backup', label: '控制面备份' },
    { key: '/license', label: '产品授权' },
  ],
}

// Reverse lookup from any child route path to its parent sidebar key.
const routeToParent: Record<string, string> = {}
for (const [parent, tabs] of Object.entries(sectionTabsByParent)) {
  for (const tab of tabs) {
    routeToParent[tab.key] = parent
  }
}

const menuItems = menuGroups.flatMap((group) => group.children)

const pageTitles: Record<string, string> = {
  '/overview': '概览',
  '/nodes': '服务器',
  '/tokens': '服务器 · 加入令牌与 API Token',
  '/baseline': '服务器 · 服务器基线',
  '/dashboard': '监控与告警 · 监控看板',
  '/alerts': '监控与告警 · 告警管理',
  '/catalog': '应用商店',
  '/instances': '应用实例',
  '/products': '应用实例 · 产品组合',
  '/drift': '应用实例 · 配置漂移',
  '/instance-backups': '应用实例 · 实例备份',
  '/registries': '镜像仓库',
  '/tasks': '任务中心',
  '/package-jobs': '任务中心 · 定时任务',
  '/logs': '实时日志',
  '/port-forwards': '端口转发与隧道',
  '/audit': '审批与审计 · 审计日志',
  '/approvals': '审批与审计 · 操作审批',
  '/config-groups': '高级配置 · 配置组',
  '/external-services': '高级配置 · 外部服务',
  '/gateway-routes': '高级配置 · 网关路由',
  '/site-secrets': '高级配置 · 站点密钥',
  '/packages': '高级配置 · 底层安装包与签名',
  '/adoptions': '高级配置 · 纳管迁移',
  '/settings': '系统设置',
  '/users': '系统设置 · 用户与角色',
  '/backup': '系统设置 · 控制面备份',
  '/license': '系统设置 · 产品授权',
  '/security': '个人安全',
}

function resolveSelectedKey(pathname: string): string {
  if (pathname === '/overview' || pathname === '/security') return pathname
  if (routeToParent[pathname]) return routeToParent[pathname]
  const matched = menuItems.find((item) => pathname === item.key || pathname.startsWith(`${item.key}/`))
  if (matched) return matched.key
  for (const [route, parent] of Object.entries(routeToParent)) {
    if (pathname.startsWith(`${route}/`)) return parent
  }
  return '/overview'
}

function resolvePageTitle(pathname: string, selectedKey: string): string {
  if (pageTitles[pathname]) return pageTitles[pathname]
  if (pathname.startsWith('/nodes/')) return '服务器 · 节点详情'
  return pageTitles[selectedKey] ?? 'opsx'
}

export default function AppLayout() {
  const navigate = useNavigate()
  const { pathname } = useLocation()
  const [gate, setGate] = useState<Gate>('checking')
  const [username, setUsername] = useState('')
  const [role, setRole] = useState('')
  const [firing, setFiring] = useState(0)
  const [allowedAccessModes, setAllowedAccessModes] = useState<string[]>(['ssh', 'agent'])
  const [uiMode, setUiMode] = useState<'standard' | 'full'>('standard')
  const [cmdOpen, setCmdOpen] = useState(false)
  const [openKeys, setOpenKeys] = useState<string[]>(['infra', 'delivery', 'ops'])
  const [mobileNavOpen, setMobileNavOpen] = useState(false)
  const [isMobile, setIsMobile] = useState<boolean>(() =>
    typeof window !== 'undefined' ? window.matchMedia('(max-width: 767px)').matches : false,
  )
  const [collapsed, setCollapsed] = useState<boolean>(() => {
    try {
      return window.localStorage.getItem('opsx.sidebar.collapsed') === '1'
    } catch {
      return false
    }
  })

  useEffect(() => {
    if (typeof window === 'undefined') return
    const mq = window.matchMedia('(max-width: 767px)')
    const onChange = (ev: MediaQueryListEvent) => {
      setIsMobile(ev.matches)
      if (!ev.matches) setMobileNavOpen(false)
    }
    setIsMobile(mq.matches)
    mq.addEventListener('change', onChange)
    return () => mq.removeEventListener('change', onChange)
  }, [])

  const toggleCollapsed = () => {
    setCollapsed((prev) => {
      const next = !prev
      try {
        window.localStorage.setItem('opsx.sidebar.collapsed', next ? '1' : '0')
      } catch {
        // ignore storage errors
      }
      return next
    })
  }

  useEffect(() => {
    let cancelled = false
    currentUser()
      .then((res) => {
        if (cancelled) return
        setUsername(res.data.username ?? '')
        setRole(res.data.role ?? '')
        setGate(res.data.session === 'enroll' ? 'enroll' : 'authenticated')
      })
      .catch((err: unknown) => {
        if (cancelled) return
        if (axios.isAxiosError(err) && err.response?.status === 401) {
          const from = `${window.location.pathname}${window.location.search}`
          navigate(`/login?from=${encodeURIComponent(from)}`, { replace: true })
          return
        }
        setGate('error')
      })
    return () => {
      cancelled = true
    }
  }, [navigate])

  useEffect(() => {
    if (gate === 'enroll' && pathname !== '/security') {
      navigate('/security', { replace: true })
    }
  }, [gate, pathname, navigate])

  const agentEnabled = allowedAccessModes.includes('agent')

  useEffect(() => {
    if (gate !== 'authenticated') return
    let cancelled = false
    const applyModes = (raw: string | undefined) => {
      if (!raw) return
      const modes = raw
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean)
      if (modes.length > 0) setAllowedAccessModes(modes)
    }
    const applyUiMode = (raw: string | undefined) => {
      if (raw === 'full' || raw === 'standard') setUiMode(raw)
    }
    getSettings()
      .then((res) => {
        if (cancelled) return
        applyModes(res.data.settings?.allowed_access_modes ?? res.data.defaults?.allowed_access_modes)
        applyUiMode(res.data.settings?.ui_mode ?? res.data.defaults?.ui_mode)
      })
      .catch(() => {
        // Keep default access modes when settings cannot be loaded.
      })
    const onSettingsUpdated = (ev: Event) => {
      const detail = (ev as CustomEvent<Record<string, string>>).detail
      applyModes(detail?.allowed_access_modes)
      applyUiMode(detail?.ui_mode)
    }
    window.addEventListener('opsx:settings-updated', onSettingsUpdated)
    return () => {
      cancelled = true
      window.removeEventListener('opsx:settings-updated', onSettingsUpdated)
    }
  }, [gate])

  useEffect(() => {
    if (gate !== 'authenticated' || !agentEnabled) {
      setFiring(0)
      return
    }
    let stop = false
    const tick = () => {
      listAlerts()
        .then((res) => {
          if (stop) return
          setFiring((res.data.alerts ?? []).filter((alert) => alert.state === 'firing').length)
        })
        .catch(() => {
          // The bell stays quiet when alerts cannot be loaded.
        })
    }
    tick()
    const timer = window.setInterval(tick, 30_000)
    return () => {
      stop = true
      window.clearInterval(timer)
    }
  }, [gate, agentEnabled])

  const selectedKey = resolveSelectedKey(pathname)

  // Only show section sub-tabs on exact section routes (hide on deep detail pages like /nodes/:id).
  const activeSectionTabs = useMemo(() => {
    if (gate !== 'authenticated' || !routeToParent[pathname]) return undefined
    const tabs = sectionTabsByParent[selectedKey]
    if (!tabs) return undefined
    if (uiMode === 'full') return tabs
    if (selectedKey === '/instances') {
      const hidden = new Set(['/products', '/drift', '/instance-backups'])
      const trimmed = tabs.filter((t) => !hidden.has(t.key))
      return trimmed.length > 1 ? trimmed : undefined
    }
    return tabs
  }, [gate, pathname, selectedKey, uiMode])

  const visibleGroups = useMemo(
    () =>
      menuGroups
        .map((group) => ({
          ...group,
          children: group.children
            .filter((item) => {
              if (gate === 'enroll') return false
              if (!agentEnabled && (item.key === '/dashboard' || item.key === '/logs')) return false
              if (item.key === '/port-forwards') return canOpenTerminal(role)
              if (uiMode === 'standard' && item.key === '/config-groups') return false
              return true
            })
            .map((item) =>
              item.key === '/dashboard' && firing > 0
                ? {
                    ...item,
                    label: (
                      <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                        <span>{item.label}</span>
                        <Badge count={firing} size="small" />
                      </span>
                    ),
                  }
                : item,
            ),
        }))
        .filter((group) => group.children.length > 0),
    [gate, role, firing, agentEnabled, uiMode],
  )

  useEffect(() => {
    const parent = visibleGroups.find((group) => group.children.some((item) => item.key === selectedKey))
    if (!parent) return
    setOpenKeys((prev) => (prev.includes(parent.key) ? prev : [...prev, parent.key]))
  }, [selectedKey, visibleGroups])

  useEffect(() => {
    if (gate !== 'authenticated') return
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault()
        setCmdOpen((prev) => !prev)
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [gate])

  const paletteRoutes = useMemo<PaletteRouteItem[]>(() => {
    if (gate !== 'authenticated') return []
    const items: PaletteRouteItem[] = [{ path: '/overview', title: '概览', keywords: 'dashboard home 首页' }]
    for (const group of visibleGroups) {
      for (const leaf of group.children) {
        const subTabs = sectionTabsByParent[leaf.key]
        if (subTabs) {
          for (const t of subTabs) {
            if (
              uiMode === 'standard' &&
              leaf.key === '/instances' &&
              (t.key === '/products' || t.key === '/drift' || t.key === '/instance-backups')
            ) {
              continue
            }
            items.push({
              path: t.key,
              title: pageTitles[t.key] ?? t.label,
              keywords: `${group.label} ${t.label}`,
            })
          }
        } else {
          items.push({
            path: leaf.key,
            title: pageTitles[leaf.key] ?? leaf.key,
            keywords: group.label,
          })
        }
      }
    }
    return items
  }, [gate, visibleGroups, uiMode])

  const signOut = async () => {
    try {
      await logout()
    } catch {
      // The cookie is cleared when the server accepts the call.
    }
    navigate('/login', { replace: true })
  }

  if (gate === 'checking') {
    return (
      <div
        style={{
          height: '100vh',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          background: '#f7f8fa',
        }}
      >
        <Spin />
      </div>
    )
  }

  if (gate === 'error') {
    return (
      <div
        style={{
          height: '100vh',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          background: '#f7f8fa',
          color: '#6b7280',
        }}
      >
        <div style={{ textAlign: 'center' }}>
          <div style={{ marginBottom: 12 }}>无法确认登录状态，请检查网络后重试。</div>
          <button
            type="button"
            onClick={() => window.location.reload()}
            style={{
              border: '1px solid #e5e7eb',
              background: '#fff',
              borderRadius: 8,
              padding: '6px 12px',
              cursor: 'pointer',
            }}
          >
            重试
          </button>
        </div>
      </div>
    )
  }

  const menu =
    gate === 'enroll'
      ? [{ key: '/security', icon: <Shield size={16} />, label: '个人安全' }]
      : [{ key: '/overview', icon: <LayoutDashboard size={16} />, label: '概览' }, ...visibleGroups]

  const renderSidebarBody = (isDrawer: boolean) => {
    const showExpanded = isDrawer || !collapsed
    return (
      <div style={{ height: '100%', display: 'flex', flexDirection: 'column' }}>
        <div
          style={{
            height: 56,
            flexShrink: 0,
            padding: showExpanded ? '0 18px' : '0',
            display: 'flex',
            alignItems: 'center',
            justifyContent: showExpanded ? 'flex-start' : 'center',
            gap: 10,
            borderBottom: '1px solid var(--border-soft)',
            cursor: 'pointer',
          }}
          onClick={() => {
            navigate('/overview')
            if (isDrawer) setMobileNavOpen(false)
          }}
        >
          <div
            style={{
              width: 28,
              height: 28,
              borderRadius: 7,
              background: '#18181b',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              color: '#fff',
              fontWeight: 700,
              fontSize: 15,
              fontFamily: 'var(--mono)',
              flexShrink: 0,
            }}
          >
            o
          </div>
          {showExpanded && (
            <span style={{ fontSize: 17, fontWeight: 700, letterSpacing: '-0.03em', color: '#18181b' }}>
              opsx
            </span>
          )}
        </div>
        <div style={{ flex: 1, minHeight: 0, overflowY: 'auto', padding: '10px 0 12px' }}>
          <Menu
            mode="inline"
            selectedKeys={[selectedKey]}
            openKeys={showExpanded ? openKeys : undefined}
            onOpenChange={(keys) => setOpenKeys(keys)}
            items={menu}
            onClick={({ key }) => {
              if (key.startsWith('/')) {
                navigate(key)
                if (isDrawer) setMobileNavOpen(false)
              }
            }}
            style={{ background: 'transparent', borderInlineEnd: 'none', padding: '0 8px' }}
          />
        </div>
        {showExpanded && gate === 'authenticated' && (
          <div
            style={{
              padding: '10px 14px',
              borderTop: '1px solid var(--border-soft)',
              flexShrink: 0,
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              fontSize: 12,
              color: 'var(--text-3)',
            }}
          >
            <span>{uiMode === 'full' ? '完整高级模式' : '精简交付模式'}</span>
            <button
              type="button"
              onClick={() => {
                navigate('/settings')
                if (isDrawer) setMobileNavOpen(false)
              }}
              style={{
                border: 'none',
                background: 'transparent',
                color: 'var(--accent)',
                fontSize: 12,
                fontWeight: 500,
                cursor: 'pointer',
                padding: '2px 4px',
                borderRadius: 4,
              }}
            >
              切换
            </button>
          </div>
        )}
      </div>
    )
  }

  return (
    <Layout style={{ height: '100dvh', overflow: 'hidden' }}>
      {!isMobile && (
        <Sider
          width={228}
          collapsedWidth={64}
          collapsible
          collapsed={collapsed}
          trigger={null}
          style={{
            background: '#ffffff',
            borderRight: '1px solid var(--border-soft)',
            overflow: 'hidden',
            height: '100dvh',
          }}
        >
          {renderSidebarBody(false)}
        </Sider>
      )}
      {isMobile && (
        <Drawer
          placement="left"
          open={mobileNavOpen}
          onClose={() => setMobileNavOpen(false)}
          width={248}
          closable={false}
          styles={{ body: { padding: 0 } }}
        >
          {renderSidebarBody(true)}
        </Drawer>
      )}
      <Layout style={{ height: '100dvh', display: 'flex', flexDirection: 'column', minWidth: 0 }}>
        <Header
          className="opsx-header"
          style={{
            height: 56,
            flexShrink: 0,
            background: '#ffffff',
            borderBottom: activeSectionTabs ? 'none' : '1px solid var(--border-soft)',
            boxShadow: activeSectionTabs ? 'none' : '0 1px 2px rgba(15, 23, 42, 0.03)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: 12,
            zIndex: 10,
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, minWidth: 0 }}>
            <button
              type="button"
              className="opsx-icon-btn"
              onClick={() => (isMobile ? setMobileNavOpen(true) : toggleCollapsed())}
              title={isMobile ? '打开导航菜单' : collapsed ? '展开侧边栏' : '收起侧边栏'}
              aria-label={isMobile ? '打开导航菜单' : collapsed ? '展开侧边栏' : '收起侧边栏'}
            >
              {isMobile ? (
                <MenuIcon size={16} />
              ) : collapsed ? (
                <PanelLeftOpen size={16} />
              ) : (
                <PanelLeftClose size={16} />
              )}
            </button>
            <span
              style={{
                fontSize: 15,
                fontWeight: 600,
                letterSpacing: '-0.015em',
                color: '#18181b',
                overflow: 'hidden',
                textOverflow: 'ellipsis',
                whiteSpace: 'nowrap',
              }}
            >
              {resolvePageTitle(pathname, selectedKey)}
            </span>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexShrink: 0 }}>
            {gate === 'authenticated' && (
              <button
                type="button"
                className="opsx-cmd-trigger"
                onClick={() => setCmdOpen(true)}
                title="快速跳转页面、服务器或应用 (Ctrl+K)"
                aria-label="快速跳转"
              >
                <Search size={14} />
                <span className="opsx-cmd-label">快速跳转…</span>
                <span className="opsx-kbd">Ctrl K</span>
              </button>
            )}
            {agentEnabled && (
              <button
                type="button"
                className="opsx-icon-btn"
                title={firing > 0 ? `${firing} 条活跃告警` : '告警管理'}
                aria-label="告警管理"
                onClick={() => navigate('/alerts')}
              >
                <Bell size={16} />
                {firing > 0 && (
                  <span
                    style={{
                      position: 'absolute',
                      top: 6,
                      right: 7,
                      width: 6,
                      height: 6,
                      borderRadius: '50%',
                      background: '#dc2626',
                    }}
                  />
                )}
              </button>
            )}
            <Dropdown
              menu={{
                items: [
                  {
                    key: 'who',
                    label: `${username || '当前用户'} · ${roleNames[role] ?? (role || '未知角色')}`,
                    disabled: true,
                  },
                  { key: 'security', label: '个人安全', icon: <Shield size={14} /> },
                  { key: 'logout', label: '退出登录', icon: <LogOut size={14} /> },
                ],
                onClick: ({ key }) => {
                  if (key === 'security') navigate('/security')
                  if (key === 'logout') void signOut()
                },
              }}
            >
              <button
                type="button"
                className="opsx-avatar-btn"
                title={username || '当前用户'}
                aria-label="用户菜单"
              >
                {(username || 'A').slice(0, 1).toUpperCase()}
              </button>
            </Dropdown>
          </div>
        </Header>
        {activeSectionTabs && (
          <div
            className="opsx-subtabs"
            style={{
              background: '#ffffff',
              borderBottom: '1px solid var(--border-soft)',
              boxShadow: '0 1px 2px rgba(15, 23, 42, 0.03)',
              flexShrink: 0,
            }}
          >
            <Tabs
              activeKey={pathname}
              onChange={(key) => navigate(key)}
              tabBarStyle={{ marginBottom: 0 }}
              items={activeSectionTabs.map((t) => ({
                key: t.key,
                label:
                  t.key === '/alerts' && firing > 0 ? (
                    <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                      <span>{t.label}</span>
                      <Badge count={firing} size="small" />
                    </span>
                  ) : (
                    t.label
                  ),
              }))}
            />
          </div>
        )}
        <Content className="opsx-content" style={{ flex: 1, minHeight: 0, overflowY: 'auto' }}>
          <div style={{ maxWidth: 1480, margin: '0 auto', width: '100%' }}>
            <Outlet />
          </div>
        </Content>
      </Layout>
      <CommandPalette open={cmdOpen} onClose={() => setCmdOpen(false)} routes={paletteRoutes} />
    </Layout>
  )
}
