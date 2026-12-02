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
    colorPrimary: '#5e6ad2',
    colorPrimaryHover: '#4f5ac0',
    colorPrimaryActive: '#434eb0',
    colorInfo: '#5e6ad2',
    colorLink: '#5e6ad2',
    colorBgLayout: '#f7f8fa',
    colorBgContainer: '#ffffff',
    colorBgElevated: '#ffffff',
    colorBorder: '#e5e7eb',
    colorBorderSecondary: '#eef0f3',
    colorText: '#18181b',
    colorTextSecondary: '#6b7280',
    colorTextTertiary: '#9ca3af',
    colorTextPlaceholder: '#9ca3af',
    colorSuccess: '#16a34a',
    colorError: '#dc2626',
    colorWarning: '#d97706',
    borderRadius: 8,
    fontFamily:
      "'Inter Variable', -apple-system, BlinkMacSystemFont, 'Segoe UI', 'PingFang SC', 'Microsoft YaHei', sans-serif",
    fontSize: 14,
    controlHeight: 34,
  },
  components: {
    Layout: {
      siderBg: '#ffffff',
      headerBg: '#ffffff',
      bodyBg: '#f7f8fa',
    },
    Menu: {
      itemBg: 'transparent',
      itemColor: '#6b7280',
      itemHoverColor: '#18181b',
      itemHoverBg: '#f3f4f6',
      itemSelectedColor: '#5e6ad2',
      itemSelectedBg: '#eef0fb',
      itemBorderRadius: 8,
      iconSize: 16,
    },
    Table: {
      headerBg: '#fafbfc',
      headerColor: '#6b7280',
      rowHoverBg: '#f7f8fa',
      borderColor: '#eef0f3',
      headerSplitColor: '#eef0f3',
    },
    Card: {
      colorBorderSecondary: '#eef0f3',
    },
    Input: {
      colorBgContainer: '#ffffff',
      activeBorderColor: '#5e6ad2',
      hoverBorderColor: '#c7cbd1',
    },
    Button: {
      primaryShadow: '0 1px 2px rgba(94, 106, 210, 0.25)',
      defaultShadow: '0 1px 2px rgba(0, 0, 0, 0.04)',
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
