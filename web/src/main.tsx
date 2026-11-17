import React from 'react'
import ReactDOM from 'react-dom/client'
import { BrowserRouter } from 'react-router-dom'
import { ConfigProvider, theme, type ThemeConfig } from 'antd'
import zhCN from 'antd/locale/zh_CN'
import App from './App'
import './index.css'

// Dark theme tokens follow docs/superpowers/prototypes/login.html:
// page background #0f172a, card background #1e293b, primary blue #3b82f6.
const darkTheme: ThemeConfig = {
  algorithm: theme.darkAlgorithm,
  token: {
    colorPrimary: '#3b82f6',
    colorPrimaryHover: '#2563eb',
    colorPrimaryActive: '#1d4ed8',
    colorBgBase: '#0f172a',
    colorBgLayout: '#0f172a',
    colorBgContainer: '#1e293b',
    colorBgElevated: '#1e293b',
    colorBorder: '#334155',
    colorBorderSecondary: '#334155',
    colorText: '#f1f5f9',
    colorTextSecondary: '#94a3b8',
    colorTextPlaceholder: '#64748b',
    // Status palette from docs/superpowers/prototypes/servers.html.
    colorSuccess: '#10b981',
    colorError: '#ef4444',
    colorWarning: '#f59e0b',
    colorInfo: '#3b82f6',
    borderRadius: 6,
  },
  components: {
    // Inputs sit on the darker page color inside the lighter card.
    Input: {
      colorBgContainer: '#0f172a',
    },
    Form: {
      labelColor: '#94a3b8',
    },
    // Sidebar menu follows the prototype: muted items, solid blue active.
    Menu: {
      itemColor: '#94a3b8',
      itemHoverColor: '#f1f5f9',
      itemHoverBg: '#334155',
      itemSelectedColor: '#ffffff',
      itemSelectedBg: '#3b82f6',
    },
  },
}

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <ConfigProvider locale={zhCN} theme={darkTheme}>
      <BrowserRouter>
        <App />
      </BrowserRouter>
    </ConfigProvider>
  </React.StrictMode>,
)