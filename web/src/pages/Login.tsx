import { useEffect, useState } from 'react'
import { useNavigate, useSearchParams } from 'react-router-dom'
import { Alert, Button, Card, Form, Input, message } from 'antd'
import axios from 'axios'
import { externalLoginMethods, login, loginLDAP, loginRedirectTarget, loginTotp } from '../api/client'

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
  const [params] = useSearchParams()
  const [submitting, setSubmitting] = useState(false)
  const [challenge, setChallenge] = useState('')
  const [ldapMode, setLdapMode] = useState(false)
  const [providers, setProviders] = useState({ oidc: false, ldap: false })
  const [notice, setNotice] = useState('')
  const [messageApi, contextHolder] = message.useMessage()

  useEffect(() => {
    const fromQuery = params.get('challenge') ?? ''
    if (fromQuery) setChallenge(fromQuery)
    const error = params.get('error') ?? ''
    if (error) setNotice(error)
  }, [params])

  useEffect(() => {
    let cancelled = false
    externalLoginMethods()
      .then((res) => {
        if (!cancelled) setProviders({ oidc: Boolean(res.data.oidc), ldap: Boolean(res.data.ldap) })
      })
      .catch(() => {
        // An empty issuer leaves the password form as it is today.
      })
    return () => {
      cancelled = true
    }
  }, [])

  const onFinish = async (values: LoginForm) => {
    setSubmitting(true)
    try {
      const res = ldapMode
        ? await loginLDAP(values.username, values.password)
        : await login(values.username, values.password)
      if (res.data.totp_required && res.data.challenge) {
        setChallenge(res.data.challenge)
        return
      }
      if (res.data.enrollment_required) {
        navigate('/security', { replace: true })
        return
      }
      navigate(loginRedirectTarget(params.get('from')), { replace: true })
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
      navigate(loginRedirectTarget(params.get('from')), { replace: true })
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
    <div className="opsx-auth-backdrop">
      {contextHolder}
      <Card
        style={{
          width: '100%',
          maxWidth: 400,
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
          <h1 style={{ margin: 0, fontSize: 24, fontWeight: 650, color: '#18181b' }}>opsx</h1>
          <p style={{ margin: '6px 0 0', fontSize: 13, color: '#64748b' }}>服务器管理与应用交付控制台</p>
        </div>
        {notice ? <Alert type="error" showIcon message={notice} style={{ marginBottom: 16 }} /> : null}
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
                {ldapMode ? 'LDAP 登录' : '登录'}
              </Button>
            </Form.Item>
            {providers.oidc ? (
              <Button
                block
                style={{ marginTop: 12 }}
                onClick={() => {
                  window.location.assign('/api/v1/auth/oidc/start')
                }}
              >
                使用 OIDC 登录
              </Button>
            ) : null}
            {providers.ldap ? (
              <Button block style={{ marginTop: 12 }} onClick={() => setLdapMode((on) => !on)}>
                {ldapMode ? '改用本地密码登录' : '使用 LDAP 登录'}
              </Button>
            ) : null}
          </Form>
        ) : (
          <Form<{ code: string }> layout="vertical" onFinish={onTotp} requiredMark={false} size="large">
            <Form.Item
              label="动态码"
              name="code"
              rules={[{ required: true, message: '请输入 6 位动态码' }]}
            >
              <Input
                placeholder="6 位动态码"
                inputMode="numeric"
                autoComplete="one-time-code"
                autoFocus
                maxLength={6}
                style={{ fontFamily: 'var(--mono)', letterSpacing: '0.18em' }}
              />
            </Form.Item>
            <Form.Item style={{ marginBottom: 0, marginTop: 8 }}>
              <Button type="primary" htmlType="submit" block loading={submitting}>
                验证并登录
              </Button>
            </Form.Item>
            <Button
              type="link"
              block
              style={{ marginTop: 8 }}
              onClick={() => setChallenge('')}
            >
              返回重新输入账号密码
            </Button>
          </Form>
        )}
      </Card>
    </div>
  )
}