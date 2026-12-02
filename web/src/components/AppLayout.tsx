import { useEffect, useMemo, useState } from 'react'
import { Dropdown, Layout, Menu, Spin } from 'antd'
import { Outlet, useLocation, useNavigate } from 'react-router-dom'
import axios from 'axios'
import { canOpenTerminal, currentUser, listAlerts, logout } from '../api/client'
import {
  Server,
  KeyRound,
  Layers,
  LayoutDashboard,
  Clock,
  ListChecks,
  ScrollText,
  Terminal,
  Network,
  Package,
  Boxes,
  GitCompare,
  Route,
  SlidersHorizontal,
  Plug,
  ArrowRightLeft,
  Lock,
  ShieldCheck,
  Shield,
  ClipboardCheck,
  Users,
  DatabaseBackup,
  Settings,
  Bell,
  BookOpen,
  FileKey,
  LogOut,
} from 'lucide-react'

const { Sider, Header, Content } = Layout

type MenuLeaf = { key: string; label: string; icon: JSX.Element }
type Gate = 'checking' | 'authenticated' | 'enroll' | 'error'

const roleNames: Record<string, string> = {
  admin: '管理员',
  ops: '运维',
  sysadmin: '系统管理员',
  auditor: '审计员',
  reader: '只读',
  vendor: '厂商协助',
}

// Sidebar groups fold in the inline menu. Leaf keys stay the route paths.
// Day-to-day groups start open; setup and administration stay collapsed.
const menuGroups: { key: string; label: string; icon: JSX.Element; children: MenuLeaf[] }[] = [
  {
    key: 'host',
    label: '主机',
    icon: <Server size={16} />,
    children: [
      { key: '/nodes', label: '服务器', icon: <Server size={16} /> },
      { key: '/tokens', label: '加入令牌', icon: <KeyRound size={16} /> },
      { key: '/dashboard', label: '监控看板', icon: <LayoutDashboard size={16} /> },
      { key: '/alerts', label: '告警', icon: <Bell size={16} /> },
      { key: '/baseline', label: '服务器基线', icon: <Layers size={16} /> },
    ],
  },
  {
    key: 'release',
    label: '部署',
    icon: <Package size={16} />,
    children: [
      { key: '/catalog', label: '软件目录', icon: <BookOpen size={16} /> },
      { key: '/packages', label: '安装包', icon: <Package size={16} /> },
      { key: '/instances', label: '实例', icon: <Boxes size={16} /> },
      { key: '/products', label: '产品版本', icon: <Package size={16} /> },
      { key: '/drift', label: '配置漂移', icon: <GitCompare size={16} /> },
    ],
  },
  {
    key: 'run',
    label: '运维',
    icon: <ListChecks size={16} />,
    children: [
      { key: '/tasks', label: '任务', icon: <ListChecks size={16} /> },
      { key: '/package-jobs', label: '定时任务', icon: <Clock size={16} /> },
      { key: '/logs', label: '实时日志', icon: <ScrollText size={16} /> },
      { key: '/terminal', label: 'Web 终端', icon: <Terminal size={16} /> },
      { key: '/port-forwards', label: '端口转发与隧道', icon: <Network size={16} /> },
    ],
  },
  {
    key: 'connect',
    label: '接入与配置',
    icon: <Plug size={16} />,
    children: [
      { key: '/gateway-routes', label: '网关路由', icon: <Route size={16} /> },
      { key: '/config-groups', label: '配置组', icon: <SlidersHorizontal size={16} /> },
      { key: '/external-services', label: '外部服务', icon: <Plug size={16} /> },
      { key: '/registries', label: '镜像仓库', icon: <Package size={16} /> },
      { key: '/adoptions', label: '纳管迁移', icon: <ArrowRightLeft size={16} /> },
      { key: '/site-secrets', label: '站点密钥', icon: <Lock size={16} /> },
    ],
  },
  {
    key: 'guard',
    label: '安全与系统',
    icon: <Shield size={16} />,
    children: [
      { key: '/approvals', label: '审批', icon: <ClipboardCheck size={16} /> },
      { key: '/audit', label: '审计', icon: <ShieldCheck size={16} /> },
      { key: '/users', label: '用户', icon: <Users size={16} /> },
      { key: '/security', label: '个人安全', icon: <Shield size={16} /> },
      { key: '/backup', label: '备份', icon: <DatabaseBackup size={16} /> },
      { key: '/instance-backups', label: '实例备份', icon: <DatabaseBackup size={16} /> },
      { key: '/license', label: '产品授权', icon: <FileKey size={16} /> },
      { key: '/settings', label: '设置', icon: <Settings size={16} /> },
    ],
  },
]

const menuItems = menuGroups.flatMap((group) => group.children)

const pageTitles: Record<string, string> = {
  '/overview': '概览',
  '/nodes': '服务器管理',
  '/tokens': '加入令牌',
  '/baseline': '服务器基线',
  '/dashboard': '主机看板',
  '/alerts': '告警',
  '/tasks': '任务管理',
  '/package-jobs': '定时任务',
  '/logs': '实时日志',
  '/terminal': 'Web 终端',
  '/port-forwards': '端口转发与隧道',
  '/packages': '安装包管理',
  '/catalog': '软件目录',
  '/instances': '实例管理',
  '/drift': '配置漂移',
  '/products': '产品版本',
  '/gateway-routes': '网关路由',
  '/config-groups': '配置组',
  '/external-services': '外部服务',
  '/registries': '镜像仓库',
  '/adoptions': '纳管迁移',
  '/site-secrets': '站点密钥',
  '/audit': '审计日志',
  '/users': '用户与角色',
  '/security': '个人安全',
  '/approvals': '审批',
  '/backup': '备份恢复',
  '/instance-backups': '实例备份',
  '/license': '产品授权',
  '/settings': '系统设置',
}

export default function AppLayout() {
  const navigate = useNavigate()
  const { pathname } = useLocation()
  const [gate, setGate] = useState<Gate>('checking')
  const [username, setUsername] = useState('')
  const [role, setRole] = useState('')
  const [firing, setFiring] = useState(0)
  const [openKeys, setOpenKeys] = useState<string[]>(['host', 'release', 'run'])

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

  useEffect(() => {
    if (gate !== 'authenticated') return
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
  }, [gate])

  const selectedKey =
    pathname === '/overview'
      ? '/overview'
      : (menuItems.find((item) => pathname === item.key || pathname.startsWith(`${item.key}/`))?.key ??
        '/overview')

  const visibleGroups = useMemo(
    () =>
      menuGroups
        .map((group) => ({
          ...group,
          children: group.children.filter((item) => {
            if (gate === 'enroll') return item.key === '/security'
            if (item.key === '/terminal' || item.key === '/port-forwards') return canOpenTerminal(role)
            return true
          }),
        }))
        .filter((group) => group.children.length > 0),
    [gate, role],
  )

  useEffect(() => {
    const parent = visibleGroups.find((group) => group.children.some((item) => item.key === selectedKey))
    if (!parent) return
    setOpenKeys((prev) => (prev.includes(parent.key) ? prev : [...prev, parent.key]))
  }, [selectedKey, visibleGroups])

  const signOut = async () => {
    try {
      await logout()
    } catch {
      // The cookie is cleared when the server accepts the call. A failed
      // call still leaves the login page, which will ask again.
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

  const menu = [
    ...(gate === 'enroll' ? [] : [{ key: '/overview', icon: <LayoutDashboard size={16} />, label: '概览' }]),
    ...visibleGroups,
  ]

  return (
    <Layout style={{ height: '100vh', overflow: 'hidden' }}>
      <Sider
        width={232}
        style={{
          background: '#ffffff',
          borderRight: '1px solid #eef0f3',
          overflowY: 'auto',
          height: '100vh',
        }}
      >
        <div
          style={{
            padding: '20px 20px 16px',
            display: 'flex',
            alignItems: 'center',
            gap: 10,
          }}
        >
          <div
            style={{
              width: 30,
              height: 30,
              borderRadius: 8,
              background: 'linear-gradient(135deg, #5e6ad2, #8b5cf6)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              color: '#fff',
              fontWeight: 700,
              fontSize: 15,
              boxShadow: '0 2px 6px rgba(94,106,210,0.35)',
            }}
          >
            o
          </div>
          <span style={{ fontSize: 17, fontWeight: 650, letterSpacing: '-0.02em', color: '#18181b' }}>
            opsx
          </span>
          <span style={{ marginLeft: 'auto', fontSize: 11, color: '#9ca3af' }}>v0.2</span>
        </div>
        <Menu
          mode="inline"
          selectedKeys={[selectedKey]}
          openKeys={openKeys}
          onOpenChange={(keys) => setOpenKeys(keys)}
          items={menu}
          onClick={({ key }) => {
            if (key.startsWith('/')) navigate(key)
          }}
          style={{ background: 'transparent', borderInlineEnd: 'none', padding: '0 8px 16px' }}
        />
      </Sider>
      <Layout style={{ height: '100vh', display: 'flex', flexDirection: 'column' }}>
        <Header
          style={{
            height: 60,
            flexShrink: 0,
            background: '#ffffff',
            borderBottom: '1px solid #eef0f3',
            padding: '0 24px',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
          }}
        >
          <span style={{ fontSize: 16, fontWeight: 600, letterSpacing: '-0.01em', color: '#18181b' }}>
            {pageTitles[selectedKey] ?? 'opsx'}
          </span>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <button
              type="button"
              style={{
                width: 36,
                height: 36,
                borderRadius: 8,
                border: '1px solid #eef0f3',
                background: '#fff',
                color: '#6b7280',
                cursor: 'pointer',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                position: 'relative',
              }}
              title={firing > 0 ? `${firing} 条告警` : '告警'}
              onClick={() => navigate('/alerts')}
            >
              <Bell size={16} />
              {firing > 0 && (
                <span
                  style={{
                    position: 'absolute',
                    top: 8,
                    right: 9,
                    width: 6,
                    height: 6,
                    borderRadius: '50%',
                    background: '#dc2626',
                  }}
                />
              )}
            </button>
            <button
              type="button"
              style={{
                width: 36,
                height: 36,
                borderRadius: 8,
                border: '1px solid #eef0f3',
                background: '#fff',
                color: '#6b7280',
                cursor: 'pointer',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
              }}
              title="上手引导"
              onClick={() => navigate('/overview')}
            >
              <BookOpen size={16} />
            </button>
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
              <div
                style={{
                  width: 36,
                  height: 36,
                  borderRadius: '50%',
                  background: 'linear-gradient(135deg, #5e6ad2, #8b5cf6)',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  fontSize: 14,
                  fontWeight: 600,
                  color: '#fff',
                  cursor: 'pointer',
                }}
                title={username || '当前用户'}
              >
                {(username || 'A').slice(0, 1).toUpperCase()}
              </div>
            </Dropdown>
          </div>
        </Header>
        <Content style={{ padding: 24, flex: 1, minHeight: 0, overflowY: 'auto' }}>
          <Outlet />
        </Content>
      </Layout>
    </Layout>
  )
}
