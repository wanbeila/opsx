import { Layout, Menu } from 'antd'
import { Outlet, useLocation, useNavigate } from 'react-router-dom'

const { Sider, Header, Content } = Layout

// Sidebar entries follow docs/superpowers/design/index.html.
const menuItems = [
  { key: '/nodes', label: '服务器' },
  { key: '/tokens', label: '令牌' },
  { key: '/baseline', label: '基线' },
  { key: '/dashboard', label: '看板' },
  { key: '/tasks', label: '任务' },
  { key: '/logs', label: '日志' },
  { key: '/packages', label: '安装包' },
  { key: '/audit', label: '审计' },
  { key: '/backup', label: '备份' },
  { key: '/settings', label: '设置' },
]

const pageTitles: Record<string, string> = {
  '/nodes': '服务器管理',
  '/tokens': '令牌管理',
  '/baseline': '服务器基线',
  '/dashboard': '主机看板',
  '/tasks': '任务管理',
  '/logs': '实时日志',
  '/packages': '安装包管理',
  '/audit': '审计日志',
  '/backup': '备份恢复',
  '/settings': '系统设置',
}

export default function AppLayout() {
  const navigate = useNavigate()
  const { pathname } = useLocation()
  const selectedKey =
    menuItems.find((item) => pathname === item.key || pathname.startsWith(`${item.key}/`))?.key ??
    '/nodes'

  return (
    <Layout style={{ height: '100vh', overflow: 'hidden' }}>
      <Sider
        width={200}
        style={{ background: '#1e293b', borderRight: '1px solid #334155', overflowY: 'auto', height: '100vh' }}
      >
        <div
          style={{
            padding: '0 20px 20px',
            paddingTop: 20,
            borderBottom: '1px solid #334155',
            marginBottom: 16,
          }}
        >
          <h2 style={{ margin: 0, fontSize: 20, fontWeight: 600, color: '#f1f5f9' }}>opsx</h2>
        </div>
        <Menu
          mode="inline"
          selectedKeys={[selectedKey]}
          items={menuItems}
          onClick={({ key }) => navigate(key)}
          style={{ background: 'transparent', borderInlineEnd: 'none' }}
        />
      </Sider>
      <Layout style={{ height: '100vh', display: 'flex', flexDirection: 'column' }}>
        <Header
          style={{
            height: 60,
            flexShrink: 0,
            background: '#1e293b',
            borderBottom: '1px solid #334155',
            padding: '0 24px',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
          }}
        >
          <span style={{ fontSize: 16, fontWeight: 500, color: '#f1f5f9' }}>
            {pageTitles[selectedKey]}
          </span>
          <div
            style={{
              width: 36,
              height: 36,
              borderRadius: '50%',
              background: '#3b82f6',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              fontSize: 14,
              fontWeight: 500,
              color: '#fff',
            }}
          >
            A
          </div>
        </Header>
        <Content style={{ padding: 24, flex: 1, minHeight: 0, overflowY: 'auto' }}>
          <Outlet />
        </Content>
      </Layout>
    </Layout>
  )
}
