import { useCallback, useEffect, useState } from 'react'
import { Alert, Button, Card, Descriptions, Form, Input, Modal, Space, Typography, message } from 'antd'
import {
  apiErrorMessage,
  getLicense,
  importLicense,
  licenseActivationRequestURL,
  notifyError,
  type LicenseReminder,
  type LicenseView,
} from '../api/client'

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
  return parsed.toLocaleString('zh-CN', { hour12: false })
}

interface ImportLicenseForm {
  license_json: string
  signature: string
  vendor_pub?: string
}

export default function License() {
  const [messageApi, contextHolder] = message.useMessage()
  const [form] = Form.useForm<ImportLicenseForm>()
  const [current, setCurrent] = useState<LicenseView | null>(null)
  const [reminders, setReminders] = useState<LicenseReminder[]>([])
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)
  const [importOpen, setImportOpen] = useState(false)
  const [importing, setImporting] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const res = await getLicense()
      setCurrent(res.data.current)
      setReminders(res.data.reminders ?? [])
      setError('')
    } catch (err) {
      setError(apiErrorMessage(err, '加载授权失败'))
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    void load()
  }, [load])

  const handleImport = async () => {
    let values: ImportLicenseForm
    try {
      values = await form.validateFields()
    } catch {
      return
    }
    setImporting(true)
    try {
      const res = await importLicense({
        license_json: values.license_json,
        signature: values.signature.trim(),
        vendor_pub: values.vendor_pub?.trim() || undefined,
      })
      setCurrent(res.data.current)
      setReminders(res.data.reminders ?? [])
      setError('')
      setImportOpen(false)
      form.resetFields()
      messageApi.success('授权导入成功')
    } catch (err) {
      notifyError(messageApi, err, '导入授权失败')
    } finally {
      setImporting(false)
    }
  }

  return (
    <div style={{ display: 'grid', gap: 16 }}>
      {contextHolder}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 12 }}>
        <Typography.Text type="secondary" style={{ fontSize: 13 }}>
          查看当前产品授权状态、导出离线激活请求或导入授权文件
        </Typography.Text>
        <Space>
          <Button onClick={() => void load()} loading={loading}>
            刷新
          </Button>
          <Button href={licenseActivationRequestURL()} download="opsx-activation-request.json">
            导出激活请求
          </Button>
          <Button type="primary" onClick={() => setImportOpen(true)}>
            导入授权
          </Button>
        </Space>
      </div>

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

      <Modal
        title="导入签名授权文件"
        open={importOpen}
        onCancel={() => setImportOpen(false)}
        onOk={() => void handleImport()}
        confirmLoading={importing}
        okText="验证并导入"
        cancelText="取消"
        width={640}
      >
        <Alert
          type="info"
          showIcon
          style={{ marginBottom: 16 }}
          message="请保留授权 JSON 原文（勿格式化重排），以保证 Ed25519 分离签名校验通过。"
        />
        <Form form={form} layout="vertical">
          <Form.Item
            name="license_json"
            label="授权 JSON 原文"
            rules={[{ required: true, message: '请粘贴授权 JSON 内容' }]}
          >
            <Input.TextArea
              rows={6}
              style={{ fontFamily: "'JetBrains Mono', monospace", fontSize: 12 }}
              placeholder='{"license_id":"LIC-2026-001","type":"standard","customer":"...","not_before":"...","not_after":"...","grace_days":15}'
            />
          </Form.Item>
          <Form.Item
            name="signature"
            label="分离签名（Base64）"
            rules={[{ required: true, whitespace: true, message: '请输入 Base64 编码的 Ed25519 签名' }]}
          >
            <Input.TextArea
              rows={2}
              style={{ fontFamily: "'JetBrains Mono', monospace", fontSize: 12 }}
              placeholder="Base64 签名字符串"
            />
          </Form.Item>
          <Form.Item
            name="vendor_pub"
            label="厂商公钥（Base64 或 PEM，首次导入必填；已配置时可留空复用）"
          >
            <Input.TextArea
              rows={3}
              style={{ fontFamily: "'JetBrains Mono', monospace", fontSize: 12 }}
              placeholder="32 字节 Base64 公钥或 -----BEGIN PUBLIC KEY-----"
            />
          </Form.Item>
        </Form>
      </Modal>
    </div>
  )
}
