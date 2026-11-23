import { useEffect, useState } from 'react'
import { Layout, Menu } from 'antd'
import { Outlet, useLocation, useNavigate } from 'react-router-dom'
import { canOpenTerminal, currentUser } from '../api/client'
import {
  Server,
  KeyRound,
  Layers,
  LayoutDashboard,
  Clock,
  ListChecks,
  ScrollText,
  Terminal,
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
} from 'lucide-react'

const { Sider, Header, Content } = Layout

// Sidebar entries follow docs/superpowers/design/index.html, with lucide
// line icons for a refined, professional look (no emoji).
const menuItems = [
  { key: '/nodes', label: '服务器', icon: <Server size={16} /> },
  { key: '/tokens', label: '令牌', icon: <KeyRound size={16} /> },
  { key: '/baseline', label: '基线', icon: <Layers size={16} /> },
  { key: '/dashboard', label: '看板', icon: <LayoutDashboard size={16} /> },
  { key: '/alerts', label: '告警', icon: <Bell size={16} /> },
  { key: '/tasks', label: '任务', icon: <ListChecks size={16} /> },
  { key: '/package-jobs', label: '定时任务', icon: <Clock size={16} /> },
  { key: '/logs', label: '日志', icon: <ScrollText size={16} /> },
  { key: '/terminal', label: '终端', icon: <Terminal size={16} /> },
  { key: '/packages', label: '安装包', icon: <Package size={16} /> },
  { key: '/catalog', label: '目录', icon: <BookOpen size={16} /> },
  { key: '/instances', label: '实例', icon: <Boxes size={16} /> },
  { key: '/drift', label: '配置漂移', icon: <GitCompare size={16} /> },
  { key: '/products', label: '产品版本', icon: <Package size={16} /> },
  { key: '/gateway-routes', label: '网关路由', icon: <Route size={16} /> },
  { key: '/config-groups', label: '配置组', icon: <SlidersHorizontal size={16} /> },
  { key: '/external-services', label: '外部服务', icon: <Plug size={16} /> },
  { key: '/adoptions', label: '纳管迁移', icon: <ArrowRightLeft size={16} /> },
  { key: '/site-secrets', label: '站点密钥', icon: <Lock size={16} /> },
  { key: '/audit', label: '审计', icon: <ShieldCheck size={16} /> },
  { key: '/users', label: '用户', icon: <Users size={16} /> },
  { key: '/security', label: '个人安全', icon: <Shield size={16} /> },
  { key: '/approvals', label: '审批', icon: <ClipboardCheck size={16} /> },
  { key: '/backup', label: '备份', icon: <DatabaseBackup size={16} /> },
  { key: '/instance-backups', label: '实例备份', icon: <DatabaseBackup size={16} /> },
  { key: '/license', label: '产品授权', icon: <FileKey size={16} /> },
  { key: '/settings', label: '设置', icon: <Settings size={16} /> },
]

const pageTitles: Record<string, string> = {
  '/nodes': '服务器管理',
  '/tokens': '令牌管理',
  '/baseline': '服务器基线',
  '/dashboard': '主机看板',
  '/alerts': '告警',
  '/tasks': '任务管理',
  '/package-jobs': '定时任务',
  '/logs': '实时日志',
  '/terminal': 'Web 终端',
  '/packages': '安装包管理',
  '/catalog': '目录',
  '/instances': '实例管理',
  '/drift': '配置漂移',
  '/products': '产品版本',
  '/gateway-routes': '网关路由',
  '/config-groups': '配置组',
  '/external-services': '外部服务',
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
  const [session, setSession] = useState('')
  const [role, setRole] = useState('')

  useEffect(() => {
    currentUser()
      .then((res) => {
        setSession(res.data.session ?? 'full')
        setRole(res.data.role ?? '')
      })
      .catch(() => setSession(''))
  }, [pathname])

  useEffect(() => {
    if (session === 'enroll' && pathname !== '/security') {
      navigate('/security', { replace: true })
    }
  }, [session, pathname, navigate])

  const selectedKey =
    menuItems.find((item) => pathname === item.key || pathname.startsWith(`${item.key}/`))?.key ??
    '/nodes'

  return (
    <Layout style={{ height: '100vh', overflow: 'hidden' }}>
      <Sider
        width={220}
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
          items={menuItems.filter((item) => {
            if (session === 'enroll') return item.key === '/security'
            if (item.key === '/terminal') return canOpenTerminal(role)
            return true
          })}
          onClick={({ key }) => navigate(key)}
          style={{ background: 'transparent', borderInlineEnd: 'none', padding: '0 12px' }}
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
            {pageTitles[selectedKey]}
          </span>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <button
              style={{
                width: 36, height: 36, borderRadius: 8, border: '1px solid #eef0f3',
                background: '#fff', color: '#6b7280', cursor: 'pointer',
                display: 'flex', alignItems: 'center', justifyContent: 'center', position: 'relative',
              }}
              title="告警"
            >
              <Bell size={16} />
              <span style={{ position: 'absolute', top: 8, right: 9, width: 6, height: 6, borderRadius: '50%', background: '#dc2626' }} />
            </button>
            <button
              style={{
                width: 36, height: 36, borderRadius: 8, border: '1px solid #eef0f3',
                background: '#fff', color: '#6b7280', cursor: 'pointer',
                display: 'flex', alignItems: 'center', justifyContent: 'center',
              }}
              title="文档"
            >
              <BookOpen size={16} />
            </button>
            <div
              style={{
                width: 36, height: 36, borderRadius: '50%',
                background: 'linear-gradient(135deg, #5e6ad2, #8b5cf6)',
                display: 'flex', alignItems: 'center', justifyContent: 'center',
                fontSize: 14, fontWeight: 600, color: '#fff', cursor: 'pointer',
              }}
              title="admin"
            >
              A
            </div>
          </div>
        </Header>
        <Content style={{ padding: 24, flex: 1, minHeight: 0, overflowY: 'auto' }}>
          <Outlet />
        </Content>
      </Layout>
    </Layout>
  )
}
