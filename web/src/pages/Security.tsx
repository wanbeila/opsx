import { useEffect, useState } from 'react'
import { Button, Card, Input, Result, Space, Switch, Typography, message } from 'antd'
import axios from 'axios'
import {
  apiErrorMessage,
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
  const [code, setCode] = useState('')
  const [busy, setBusy] = useState(false)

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
      setCode('')
    } catch (err) {
      message.error(apiErrorMessage(err, '生成密钥失败'))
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
      setCode('')
    } catch (err) {
      message.error(apiErrorMessage(err, '绑定失败'))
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
      message.error(apiErrorMessage(err, '解绑失败'))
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
      message.error(apiErrorMessage(err, '更新策略失败'))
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
            <div>
              <Typography.Text type="secondary">密钥</Typography.Text>
              <Typography.Paragraph copyable={{ text: secret }} style={{ marginBottom: 0 }}>
                {groupSecret(secret)}
              </Typography.Paragraph>
            </div>
            <div>
              <Typography.Text type="secondary">otpauth URI</Typography.Text>
              <Typography.Paragraph copyable style={{ marginBottom: 0, wordBreak: 'break-all' }}>
                {uri}
              </Typography.Paragraph>
            </div>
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
