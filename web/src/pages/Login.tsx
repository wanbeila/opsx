import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Button, Card, Form, Input, message } from 'antd'
import axios from 'axios'
import { login, loginTotp } from '../api/client'

interface LoginForm {
  username: string
  password: string
}

// Maps backend error responses ({"error": msg}) to user-facing text.
function loginErrorMessage(err: unknown): string {
  if (axios.isAxiosError(err)) {
    const status = err.response?.status
    if (status === 401) return '用户名或密码错误'
    if (status === 429) return '登录尝试次数过多，请稍后再试'
    const serverMsg = (err.response?.data as { error?: string } | undefined)?.error
    if (serverMsg) return serverMsg
    if (!err.response) return '无法连接服务器，请稍后重试'
  }
  return '登录失败，请稍后重试'
}

export default function Login() {
  const navigate = useNavigate()
  const [submitting, setSubmitting] = useState(false)
  const [challenge, setChallenge] = useState('')
  const [messageApi, contextHolder] = message.useMessage()

  const onFinish = async (values: LoginForm) => {
    setSubmitting(true)
    try {
      const res = await login(values.username, values.password)
      if (res.data.totp_required && res.data.challenge) {
        setChallenge(res.data.challenge)
        return
      }
      if (res.data.enrollment_required) {
        navigate('/security', { replace: true })
        return
      }
      navigate('/nodes', { replace: true })
    } catch (err) {
      messageApi.error(loginErrorMessage(err))
    } finally {
      setSubmitting(false)
    }
  }

  const onTotp = async (values: { code: string }) => {
    setSubmitting(true)
    try {
      await loginTotp(challenge, values.code.trim())
      navigate('/nodes', { replace: true })
    } catch (err) {
      if (axios.isAxiosError(err) && err.response?.status === 401) {
        setChallenge('')
        messageApi.error('验证码错误，请重新输入密码')
      } else if (axios.isAxiosError(err) && err.response?.status === 429) {
        setChallenge('')
        messageApi.error('登录尝试次数过多，请稍后再试')
      } else {
        messageApi.error(loginErrorMessage(err))
      }
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div
      style={{
        minHeight: '100vh',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        padding: 16,
        background: 'linear-gradient(180deg, #f1f3f8 0%, #f7f8fa 360px)',
      }}
    >
      {contextHolder}
      <Card
        style={{
          width: '100%',
          maxWidth: 400,
          borderRadius: 12,
          border: '1px solid #eef0f3',
          background: '#ffffff',
          boxShadow: '0 4px 24px rgba(16, 24, 40, 0.08)',
        }}
        styles={{ body: { padding: 40 } }}
      >
        <div style={{ textAlign: 'center', marginBottom: 32 }}>
          <h1 style={{ margin: 0, fontSize: 28, fontWeight: 600, color: '#18181b' }}>opsx</h1>
          <p style={{ margin: '8px 0 0', fontSize: 14, color: '#6b7280' }}>服务器管理系统</p>
        </div>
        {challenge === '' ? (
          <Form<LoginForm> layout="vertical" onFinish={onFinish} requiredMark={false} size="large">
            <Form.Item label="用户名" name="username" rules={[{ required: true, message: '请输入用户名' }]}>
              <Input placeholder="请输入用户名" autoComplete="username" autoFocus />
            </Form.Item>
            <Form.Item label="密码" name="password" rules={[{ required: true, message: '请输入密码' }]}>
              <Input.Password placeholder="请输入密码" autoComplete="current-password" />
            </Form.Item>
            <Form.Item style={{ marginBottom: 0, marginTop: 8 }}>
              <Button type="primary" htmlType="submit" block loading={submitting}>
                登 录
              </Button>
            </Form.Item>
          </Form>
        ) : (
          <Form<{ code: string }> layout="vertical" onFinish={onTotp} requiredMark={false} size="large">
            <Form.Item
              label="动态码"
              name="code"
              rules={[{ required: true, message: '请输入 6 位动态码' }]}
            >
              <Input placeholder="6 位动态码" inputMode="numeric" autoComplete="one-time-code" autoFocus maxLength={6} />
            </Form.Item>
            <Form.Item style={{ marginBottom: 0, marginTop: 8 }}>
              <Button type="primary" htmlType="submit" block loading={submitting}>
                验 证
              </Button>
            </Form.Item>
          </Form>
        )}
      </Card>
    </div>
  )
}