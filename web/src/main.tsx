import React from 'react'
import ReactDOM from 'react-dom/client'
import { BrowserRouter } from 'react-router-dom'
import { App as AntdApp, ConfigProvider, theme, type ThemeConfig } from 'antd'
import zhCN from 'antd/locale/zh_CN'
import '@fontsource-variable/inter'
import '@fontsource-variable/jetbrains-mono'
import App from './App'
import './index.css'

// Light theme inspired by Linear / Vercel Geist / Stripe: clean white
// surfaces on a faint cool-gray canvas, restrained indigo accent, subtle
// borders and soft elevation. See docs/superpowers/design for the target.
const lightTheme: ThemeConfig = {
  algorithm: theme.defaultAlgorithm,
  token: {
    colorPrimary: '#2563eb',
    colorPrimaryHover: '#1d4ed8',
    colorPrimaryActive: '#1e40af',
    colorInfo: '#2563eb',
    colorLink: '#2563eb',
    colorBgLayout: '#f5f6f8',
    colorBgContainer: '#ffffff',
    colorBgElevated: '#ffffff',
    colorBorder: '#e2e5ea',
    colorBorderSecondary: '#eceef2',
    colorText: '#18181b',
    colorTextSecondary: '#64748b',
    colorTextTertiary: '#94a3b8',
    colorTextPlaceholder: '#94a3b8',
    colorSuccess: '#16a34a',
    colorError: '#dc2626',
    colorWarning: '#d97706',
    borderRadius: 6,
    fontFamily:
      "'Inter Variable', -apple-system, BlinkMacSystemFont, 'Segoe UI', 'PingFang SC', 'Microsoft YaHei', sans-serif",
    fontSize: 14,
    controlHeight: 32,
  },
  components: {
    Layout: {
      siderBg: '#ffffff',
      headerBg: '#ffffff',
      bodyBg: '#f5f6f8',
    },
    Menu: {
      itemBg: 'transparent',
      itemColor: '#52525b',
      itemHoverColor: '#18181b',
      itemHoverBg: '#f4f4f5',
      itemSelectedColor: '#1d4ed8',
      itemSelectedBg: '#eff6ff',
      itemBorderRadius: 6,
      iconSize: 16,
    },
    Table: {
      headerBg: '#f8fafc',
      headerColor: '#475569',
      rowHoverBg: '#f8fafc',
      borderColor: '#eceef2',
      headerSplitColor: '#eceef2',
    },
    Card: {
      colorBorderSecondary: '#e5e7eb',
    },
    Input: {
      colorBgContainer: '#ffffff',
      activeBorderColor: '#2563eb',
      hoverBorderColor: '#94a3b8',
    },
    Button: {
      primaryShadow: 'none',
      defaultShadow: 'none',
    },
  },
}

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <ConfigProvider locale={zhCN} theme={lightTheme}>
      <AntdApp>
        <BrowserRouter>
          <App />
        </BrowserRouter>
      </AntdApp>
    </ConfigProvider>
  </React.StrictMode>,
)
