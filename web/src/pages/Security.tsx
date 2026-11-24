import { useEffect, useState } from 'react'
import { Button, Card, Input, Result, Space, Switch, Typography, message } from 'antd'
import axios from 'axios'
import { toDataURL } from 'qrcode'
import {
  notifyError,
  currentUser,
  setTotpPolicy,
  totpBegin,
  totpConfirm,
  totpDisable,
  totpPolicy,
  totpStatus,
  type CurrentUser,
} from '../api/client'

const MANAGEMENT = new Set(['admin', 'ops', 'release', 'sysadmin', 'secadmin'])

function groupSecret(secret: string): string {
  return secret.match(/.{1,4}/g)?.join(' ') ?? secret
}

export default function Security() {
  const [ready, setReady] = useState(false)
  const [meFailed, setMeFailed] = useState(false)
  const [me, setMe] = useState<CurrentUser | null>(null)
  const [enabled, setEnabled] = useState(false)
  const [required, setRequired] = useState(false)
  const [secret, setSecret] = useState('')
  const [uri, setUri] = useState('')
  const [qr, setQr] = useState('')
  const [qrFailed, setQrFailed] = useState(false)
  const [manual, setManual] = useState(false)
  const [code, setCode] = useState('')
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    if (uri === '') {
      setQr('')
      setQrFailed(false)
      return
    }
    let cancelled = false
    setQr('')
    setQrFailed(false)
    toDataURL(uri, { margin: 1, width: 196, errorCorrectionLevel: 'M' })
      .then((url) => {
        if (!cancelled) setQr(url)
      })
      .catch(() => {
        if (!cancelled) setQrFailed(true)
      })
    return () => {
      cancelled = true
    }
  }, [uri])

  useEffect(() => {
    currentUser()
      .then(async (res) => {
        setMe(res.data)
        const [status, policy] = await Promise.all([totpStatus(), totpPolicy()])
        setEnabled(status.data.enabled)
        setRequired(policy.data.required)
      })
      .catch(() => setMeFailed(true))
      .finally(() => setReady(true))
  }, [])

  if (!ready) return null
  if (meFailed || me == null) {
    return <Result status="error" title="读取当前用户失败" />
  }

  const canSetPolicy = me.role === 'admin' || me.role === 'secadmin'
  const forced = required && MANAGEMENT.has(me.role)

  const generate = async () => {
    setBusy(true)
    try {
      const res = await totpBegin()
      setSecret(res.data.secret)
      setUri(res.data.otpauth_uri)
      setManual(false)
      setCode('')
    } catch (err) {
      notifyError(message, err, '生成密钥失败')
    } finally {
      setBusy(false)
    }
  }

  const confirm = async () => {
    setBusy(true)
    try {
      await totpConfirm(code.trim())
      message.success('已绑定')
      if (me.session === 'enroll') {
        window.location.assign('/security')
        return
      }
      setEnabled(true)
      setSecret('')
      setUri('')
      setManual(false)
      setCode('')
    } catch (err) {
      notifyError(message, err, '绑定失败')
    } finally {
      setBusy(false)
    }
  }

  const disable = async () => {
    setBusy(true)
    try {
      await totpDisable(code.trim())
      message.success('已解绑')
      setEnabled(false)
      setCode('')
    } catch (err) {
      notifyError(message, err, '解绑失败')
    } finally {
      setBusy(false)
    }
  }

  const changePolicy = async (next: boolean) => {
    try {
      const res = await setTotpPolicy(next)
      setRequired(res.data.required)
    } catch (err) {
      if (axios.isAxiosError(err) && err.response?.status === 409) {
        message.error('还有管理类用户未绑定，策略未打开')
        setRequired(false)
        return
      }
      notifyError(message, err, '更新策略失败')
    }
  }

  return (
    <Space direction="vertical" size={16} style={{ width: '100%', maxWidth: 640 }}>
      {canSetPolicy ? (
        <Card>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 16 }}>
            <div>
              <Typography.Text strong>管理类角色必须绑定</Typography.Text>
              <div style={{ color: '#6b7280', marginTop: 4 }}>
                打开后，未绑定的管理类角色只能进入个人安全页。
              </div>
            </div>
            <Switch checked={required} onChange={changePolicy} />
          </div>
        </Card>
      ) : null}
      <Card title="两步验证">
        {enabled ? (
          <Space direction="vertical" size={12} style={{ width: '100%' }}>
            <Typography.Text>TOTP · SHA1 / 6 位 / 30 秒</Typography.Text>
            {forced ? null : (
              <>
                <Input
                  value={code}
                  inputMode="numeric"
                  maxLength={6}
                  placeholder="当前 6 位动态码"
                  onChange={(event) => setCode(event.target.value)}
                />
                <Button danger loading={busy} onClick={disable}>
                  解绑
                </Button>
              </>
            )}
          </Space>
        ) : secret === '' ? (
          <Button type="primary" loading={busy} onClick={generate}>
            生成密钥
          </Button>
        ) : (
          <Space direction="vertical" size={12} style={{ width: '100%' }}>
            <Typography.Text type="secondary">用验证器扫描二维码，再输入当前动态码完成绑定。</Typography.Text>
            {qr !== '' ? (
              <img
                src={qr}
                width={196}
                height={196}
                alt="两步验证绑定二维码"
                style={{ display: 'block', background: '#fff', padding: 8, border: '1px solid #eef0f3' }}
              />
            ) : (
              <div
                style={{
                  width: 196,
                  height: 196,
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  background: '#fff',
                  border: '1px solid #eef0f3',
                  color: '#6b7280',
                }}
              >
                {qrFailed ? '二维码无法显示' : '正在生成二维码'}
              </div>
            )}
            {qrFailed ? null : (
              <Button type="link" style={{ padding: 0, height: 'auto' }} onClick={() => setManual((open) => !open)}>
                {manual ? '收起密钥' : '无法扫码'}
              </Button>
            )}
            {qrFailed || manual ? (
              <div>
                <Typography.Text type="secondary">密钥</Typography.Text>
                <Typography.Paragraph copyable={{ text: secret }} style={{ marginBottom: 0 }}>
                  {groupSecret(secret)}
                </Typography.Paragraph>
              </div>
            ) : null}
            <Input
              value={code}
              inputMode="numeric"
              maxLength={6}
              placeholder="6 位动态码"
              onChange={(event) => setCode(event.target.value)}
            />
            <Button type="primary" loading={busy} onClick={confirm}>
              绑定
            </Button>
          </Space>
        )}
      </Card>
    </Space>
  )
}
