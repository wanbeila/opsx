import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Button, Card, Form, Input, message } from 'antd'
import axios from 'axios'
import { initSystem } from '../api/client'

interface InitForm {
  token: string
  password: string
  confirm: string
}

// Password policy mirrors internal/api/init.go: at least 12 characters
// with upper- and lower-case letters, a digit and a special character.
const PASSWORD_HINT = '至少 12 位，包含大小写字母、数字和特殊字符'

function passwordPolicyError(pw: string): string | null {
  if ([...pw].length < 12) return `密码${PASSWORD_HINT}`
  if (!/[a-z]/.test(pw) || !/[A-Z]/.test(pw) || !/\d/.test(pw) || !/[^a-zA-Z0-9]/.test(pw)) {
    return `密码${PASSWORD_HINT}`
  }
  return null
}

// Strength meter follows docs/superpowers/prototypes/init.html: a thin
// bar under the password input, red/amber/green by length and variety.
function passwordStrength(pw: string): 'weak' | 'medium' | 'strong' {
  let classes = 0
  if (/[a-z]/.test(pw)) classes++
  if (/[A-Z]/.test(pw)) classes++
  if (/\d/.test(pw)) classes++
  if (/[^a-zA-Z0-9]/.test(pw)) classes++
  if (pw.length >= 12 && classes === 4) return 'strong'
  if (pw.length >= 8 && classes >= 2) return 'medium'
  return 'weak'
}

const strengthStyle: Record<'weak' | 'medium' | 'strong', { width: string; background: string }> = {
  weak: { width: '33%', background: '#dc2626' },
  medium: { width: '66%', background: '#d97706' },
  strong: { width: '100%', background: '#16a34a' },
}

// Maps backend error responses ({"error": msg}) to user-facing text.
function initErrorMessage(err: unknown): string {
  if (axios.isAxiosError(err)) {
    const status = err.response?.status
    const serverMsg = (err.response?.data as { error?: string } | undefined)?.error
    if (status === 403) {
      if (serverMsg === 'already initialized') return '系统已完成初始化，请直接登录'
      return '初始化令牌无效，请从控制台复制最新令牌'
    }
    if (serverMsg) return serverMsg
    if (!err.response) return '无法连接服务器，请稍后重试'
  }
  return '初始化失败，请稍后重试'
}

export default function Init() {
  const navigate = useNavigate()
  const [form] = Form.useForm<InitForm>()
  const [submitting, setSubmitting] = useState(false)
  const [done, setDone] = useState(false)
  const [password, setPassword] = useState('')
  const [messageApi, contextHolder] = message.useMessage()

  const onFinish = async (values: InitForm) => {
    setSubmitting(true)
    try {
      await initSystem(values.token.trim(), values.password)
      setDone(true)
    } catch (err) {
      messageApi.error(initErrorMessage(err))
    } finally {
      setSubmitting(false)
    }
  }

  const strength = passwordStrength(password)

  return (
    <div className="opsx-auth-backdrop">
      {contextHolder}
      <Card
        style={{
          width: '100%',
          maxWidth: 460,
          borderRadius: 12,
          border: '1px solid var(--border)',
          background: '#ffffff',
          boxShadow: '0 8px 30px rgba(15, 23, 42, 0.08)',
        }}
        styles={{ body: { padding: '36px 36px 40px' } }}
      >
        <div style={{ textAlign: 'center', marginBottom: 28 }}>
          <div
            style={{
              width: 40,
              height: 40,
              borderRadius: 10,
              background: '#18181b',
              color: '#ffffff',
              fontFamily: 'var(--mono)',
              fontWeight: 700,
              fontSize: 20,
              display: 'inline-flex',
              alignItems: 'center',
              justifyContent: 'center',
              marginBottom: 12,
            }}
          >
            o
          </div>
          <h1 style={{ margin: 0, fontSize: 24, fontWeight: 650, color: '#18181b' }}>opsx 初始化向导</h1>
          <p style={{ margin: '6px 0 0', fontSize: 13, color: '#64748b' }}>首次启动，请设置管理员账号密码</p>
        </div>

        {done ? (
          <div style={{ textAlign: 'center' }}>
            <div
              style={{
                width: 64,
                height: 64,
                borderRadius: '50%',
                background: 'rgba(22, 163, 74, 0.1)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                margin: '0 auto 24px',
                fontSize: 32,
                color: '#16a34a',
              }}
            >
              ✓
            </div>
            <h2 style={{ fontSize: 20, marginBottom: 8 }}>初始化完成</h2>
            <p style={{ color: '#6b7280', fontSize: 14, marginBottom: 24 }}>
              管理员账号 admin 已创建，请使用刚设置的密码登录
            </p>
            <Button type="primary" block size="large" onClick={() => navigate('/login', { replace: true })}>
              前往登录
            </Button>
          </div>
        ) : (
          <Form<InitForm> form={form} layout="vertical" onFinish={onFinish} requiredMark={false} size="large">
            <Form.Item
              label="初始化令牌"
              name="token"
              extra="请从控制台复制初始化令牌"
              rules={[{ required: true, message: '请输入初始化令牌' }]}
            >
              <Input placeholder="请输入初始化令牌" autoComplete="off" autoFocus />
            </Form.Item>
            <Form.Item
              label="管理员密码"
              name="password"
              extra={PASSWORD_HINT}
              rules={[
                { required: true, message: '请输入密码' },
                {
                  validator: (_, value: string) =>
                    value && passwordPolicyError(value)
                      ? Promise.reject(new Error(passwordPolicyError(value)!))
                      : Promise.resolve(),
                },
              ]}
            >
              <Input.Password
                placeholder="请输入密码"
                autoComplete="new-password"
                onChange={(e) => setPassword(e.target.value)}
              />
            </Form.Item>
            {password && (
              <div style={{ height: 4, background: '#e5e7eb', borderRadius: 2, overflow: 'hidden', marginTop: -16, marginBottom: 16 }}>
                <div
                  style={{
                    height: '100%',
                    transition: 'width 0.3s, background 0.3s',
                    ...strengthStyle[strength],
                  }}
                />
              </div>
            )}
            <Form.Item
              label="确认密码"
              name="confirm"
              dependencies={['password']}
              rules={[
                { required: true, message: '请再次输入密码' },
                ({ getFieldValue }) => ({
                  validator(_, value) {
                    if (!value || getFieldValue('password') === value) return Promise.resolve()
                    return Promise.reject(new Error('两次输入的密码不一致'))
                  },
                }),
              ]}
            >
              <Input.Password placeholder="请再次输入密码" autoComplete="new-password" />
            </Form.Item>
            <Form.Item style={{ marginBottom: 0, marginTop: 8 }}>
              <Button type="primary" htmlType="submit" block loading={submitting}>
                完成初始化
              </Button>
            </Form.Item>
          </Form>
        )}
      </Card>
    </div>
  )
}