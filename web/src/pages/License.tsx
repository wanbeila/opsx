import { useCallback, useEffect, useState } from 'react'
import { Alert, Card, Descriptions, Typography } from 'antd'
import { apiErrorMessage, getLicense, type LicenseReminder, type LicenseView } from '../api/client'

const TYPE_NAMES: Record<string, string> = {
  standard: '正式授权',
  delivery_temp: '交付临时授权',
}

function typeName(kind: string): string {
  return TYPE_NAMES[kind] ?? kind
}

function when(value: string): string {
  const parsed = new Date(value)
  if (Number.isNaN(parsed.getTime())) return value
  return parsed.toLocaleString()
}

export default function License() {
  const [current, setCurrent] = useState<LicenseView | null>(null)
  const [reminders, setReminders] = useState<LicenseReminder[]>([])
  const [error, setError] = useState('')

  const load = useCallback(async () => {
    try {
      const res = await getLicense()
      setCurrent(res.data.current)
      setReminders(res.data.reminders ?? [])
      setError('')
    } catch (err) {
      setError(apiErrorMessage(err, '加载授权失败'))
    }
  }, [])

  useEffect(() => {
    void load()
  }, [load])

  return (
    <div style={{ display: 'grid', gap: 16 }}>
      {error ? <Alert type="error" message={error} /> : null}
      <Card title="当前授权">
        {current ? (
          <Descriptions column={1} size="small">
            <Descriptions.Item label="授权编号">{current.license_id}</Descriptions.Item>
            <Descriptions.Item label="类型">{typeName(current.type)}</Descriptions.Item>
            <Descriptions.Item label="客户">{current.customer || '-'}</Descriptions.Item>
            <Descriptions.Item label="到期日">{when(current.not_after)}</Descriptions.Item>
            <Descriptions.Item label="宽限天数">{current.grace_days}</Descriptions.Item>
          </Descriptions>
        ) : (
          <Typography.Text type="secondary">尚未导入授权</Typography.Text>
        )}
      </Card>
      <Card title="提醒">
        {reminders.length === 0 ? (
          <Typography.Text type="secondary">暂无到期提醒</Typography.Text>
        ) : (
          reminders.map((item) => (
            <Alert
              key={`${item.license_id}-${item.window}`}
              type={item.window === 'expired' || item.window === '1' ? 'error' : 'warning'}
              message={item.summary}
              style={{ marginBottom: 8 }}
              showIcon
            />
          ))
        )}
        <Typography.Paragraph type="secondary" style={{ marginBottom: 0 }}>
          到期后平台继续接受部署。授权限制由业务系统自己执行。
        </Typography.Paragraph>
      </Card>
    </div>
  )
}
