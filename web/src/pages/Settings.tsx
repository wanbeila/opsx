import { useCallback, useEffect, useState } from 'react'
import {
  Alert,
  Button,
  Card,
  Col,
  Divider,
  Form,
  Input,
  InputNumber,
  Row,
  Space,
  Spin,
  message,
} from 'antd'
import { apiErrorMessage, getSettings, putSettings, type SettingsMap } from '../api/client'

// The backend stores every setting as a string (internal/api/settings.go).
// Duration options stay strings in the form (Go-style durations such as
// "15d" / "24h" / "30m"); numeric limits are edited as numbers and
// stringified again on save.
interface SettingsForm {
  tsdb_retention: string
  ooo_window: string
  series_limit_per_target: number
  series_limit_per_node: number
  heartbeat_interval: string
  heartbeat_misses: number
  cert_ttl: string
  audit_retention: string
  session_idle_timeout: string
}

// Accepts whole-unit durations ("15d", "24h", "30m", "15s") and compound
// Go durations ("1h30m"); the backend additionally accepts floats.
const DURATION_PATTERN = /^\d+(\.\d+)?(d|h|m|s)(\d+(\.\d+)?(h|m|s))*$/

const durationRules = [
  { required: true, whitespace: true, message: '该选项不能为空' },
  { pattern: DURATION_PATTERN, message: '请输入时长，如 15d、24h、30m、15s' },
]

function toNumber(v: string | undefined, fallback: number): number {
  if (!v) return fallback
  const n = Number(v)
  return Number.isFinite(n) ? n : fallback
}

function toFormValues(settings: SettingsMap, defaults: SettingsMap): SettingsForm {
  const pick = (key: string) => settings[key] ?? defaults[key] ?? ''
  return {
    tsdb_retention: pick('tsdb_retention'),
    ooo_window: pick('ooo_window'),
    series_limit_per_target: toNumber(pick('series_limit_per_target'), 10000),
    series_limit_per_node: toNumber(pick('series_limit_per_node'), 50000),
    heartbeat_interval: pick('heartbeat_interval'),
    heartbeat_misses: toNumber(pick('heartbeat_misses'), 3),
    cert_ttl: pick('cert_ttl'),
    audit_retention: pick('audit_retention'),
    session_idle_timeout: pick('session_idle_timeout'),
  }
}

const UNIT_SECONDS: Record<string, number> = { d: 86400, h: 3600, m: 60, s: 1 }

// durationSeconds parses a duration string into seconds; returns null when
// the value is empty or not a plain sequence of <number><unit> parts.
function durationSeconds(v: string | undefined): number | null {
  if (!v) return null
  const parts = [...v.matchAll(/(\d+(?:\.\d+)?)(d|h|m|s)/g)]
  if (parts.length === 0 || parts.map((p) => p[0]).join('') !== v) return null
  return parts.reduce((sum, p) => sum + Number(p[1]) * UNIT_SECONDS[p[2]], 0)
}

function offlineLabel(seconds: number): string {
  return seconds >= 60 ? `约 ${Math.round(seconds / 60)} 分钟` : `约 ${seconds} 秒`
}

export default function Settings() {
  const [messageApi, contextHolder] = message.useMessage()
  const [form] = Form.useForm<SettingsForm>()
  const [defaults, setDefaults] = useState<SettingsMap>({})
  const [loading, setLoading] = useState(true)
  const [saving, setSaving] = useState(false)

  const heartbeatInterval = Form.useWatch('heartbeat_interval', form)
  const heartbeatMisses = Form.useWatch('heartbeat_misses', form)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const res = await getSettings()
      const nextDefaults = res.data.defaults ?? {}
      setDefaults(nextDefaults)
      form.setFieldsValue(toFormValues(res.data.settings ?? {}, nextDefaults))
    } catch (err) {
      messageApi.error(apiErrorMessage(err, '加载系统设置失败'))
    } finally {
      setLoading(false)
    }
  }, [form, messageApi])

  useEffect(() => {
    void load()
  }, [load])

  const handleSave = async () => {
    let values: SettingsForm
    try {
      values = await form.validateFields()
    } catch {
      return // validation errors are rendered inline by the Form
    }
    setSaving(true)
    try {
      const res = await putSettings({
        tsdb_retention: values.tsdb_retention.trim(),
        ooo_window: values.ooo_window.trim(),
        series_limit_per_target: String(values.series_limit_per_target),
        series_limit_per_node: String(values.series_limit_per_node),
        heartbeat_interval: values.heartbeat_interval.trim(),
        heartbeat_misses: String(values.heartbeat_misses),
        cert_ttl: values.cert_ttl.trim(),
        audit_retention: values.audit_retention.trim(),
        session_idle_timeout: values.session_idle_timeout.trim(),
      })
      const nextDefaults = res.data.defaults ?? {}
      setDefaults(nextDefaults)
      form.setFieldsValue(toFormValues(res.data.settings ?? {}, nextDefaults))
      messageApi.success('设置已保存')
    } catch (err) {
      messageApi.error(apiErrorMessage(err, '保存设置失败'))
    } finally {
      setSaving(false)
    }
  }

  const handleResetDefaults = () => {
    form.setFieldsValue(toFormValues(defaults, defaults))
    messageApi.info('已恢复默认值，点击「保存」后生效')
  }

  // 离线判定 = 心跳间隔 × 连续丢失次数
  const intervalSec = durationSeconds(heartbeatInterval)
  const offlineHint =
    intervalSec !== null && typeof heartbeatMisses === 'number' && heartbeatMisses > 0
      ? `连续丢失 ${heartbeatMisses} 次心跳判定离线 · 按当前间隔${offlineLabel(intervalSec * heartbeatMisses)}`
      : '离线判定 = 心跳间隔 × 连续丢失次数'

  return (
    <div>
      {contextHolder}
      <div
        style={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          marginBottom: 20,
        }}
      >
        <h1 style={{ margin: 0, fontSize: 20, fontWeight: 600 }}>系统设置</h1>
        <span
          style={{
            fontSize: 12,
            color: '#6b7280',
            border: '1px solid #e5e7eb',
            borderRadius: 4,
            padding: '2px 8px',
          }}
        >
          仅 admin 可修改
        </span>
      </div>

      <Alert
        type="info"
        showIcon
        message="部分服务端选项（时序数据库、心跳、证书）修改后需重启控制面才能生效，其余选项保存后即时生效。"
        style={{ marginBottom: 16 }}
      />

      <Spin spinning={loading}>
        <Form form={form} layout="vertical" requiredMark={false}>
          <Row gutter={[16, 16]}>
            <Col xs={24} lg={12}>
              <Card title="📈 时序数据库">
                <Form.Item
                  label="指标保留时长"
                  name="tsdb_retention"
                  rules={durationRules}
                  extra="超过保留期的时序数据将被自动清理，如 15d 或 360h"
                >
                  <Input placeholder="15d" />
                </Form.Item>
                <Form.Item
                  label="乱序写入窗口"
                  name="ooo_window"
                  rules={durationRules}
                  extra="允许迟到指标写入的时间窗口，窗口外的数据点将被丢弃"
                  style={{ marginBottom: 0 }}
                >
                  <Input placeholder="24h" />
                </Form.Item>
              </Card>
            </Col>

            <Col xs={24} lg={12}>
              <Card title="🧮 序列数限制">
                <Form.Item
                  label="每目标最大序列数"
                  name="series_limit_per_target"
                  rules={[{ required: true, message: '请输入每目标最大序列数' }]}
                  extra="单个采集目标允许的最大时间序列数，防止指标爆炸"
                >
                  <InputNumber min={100} step={100} precision={0} style={{ width: '100%' }} />
                </Form.Item>
                <Form.Item
                  label="每节点最大序列数"
                  name="series_limit_per_node"
                  rules={[{ required: true, message: '请输入每节点最大序列数' }]}
                  extra="超出后新序列将被拒绝，并触发「序列数超限」告警"
                  style={{ marginBottom: 0 }}
                >
                  <InputNumber min={1000} step={1000} precision={0} style={{ width: '100%' }} />
                </Form.Item>
              </Card>
            </Col>

            <Col xs={24} lg={12}>
              <Card title="💓 心跳与离线判定">
                <Form.Item
                  label="心跳间隔"
                  name="heartbeat_interval"
                  rules={durationRules}
                  extra="agent 上报心跳的间隔，修改后需重启控制面生效"
                >
                  <Input placeholder="15s" />
                </Form.Item>
                <Form.Item
                  label="离线判定（连续丢失次数）"
                  name="heartbeat_misses"
                  rules={[{ required: true, message: '请输入连续丢失次数' }]}
                  extra={offlineHint}
                  style={{ marginBottom: 0 }}
                >
                  <InputNumber min={1} step={1} precision={0} style={{ width: '100%' }} />
                </Form.Item>
              </Card>
            </Col>

            <Col xs={24} lg={12}>
              <Card title="📜 证书管理">
                <Form.Item
                  label="节点证书有效期"
                  name="cert_ttl"
                  rules={durationRules}
                  extra="新加入节点签发的 mTLS 证书有效期，修改后需重启控制面生效"
                  style={{ marginBottom: 0 }}
                >
                  <Input placeholder="30d" />
                </Form.Item>
              </Card>
            </Col>

            <Col xs={24} lg={12}>
              <Card title="🛡 审计与安全">
                <Form.Item
                  label="审计日志保留"
                  name="audit_retention"
                  rules={durationRules}
                  extra="审计记录到期后归档清理，哈希链保持连续；保留时长不低于 180 天"
                >
                  <Input placeholder="180d" />
                </Form.Item>
                <Form.Item
                  label="会话空闲超时"
                  name="session_idle_timeout"
                  rules={durationRules}
                  extra="管理会话空闲超过该时长后自动退出登录，如 30m"
                  style={{ marginBottom: 0 }}
                >
                  <Input placeholder="30m" />
                </Form.Item>
              </Card>
            </Col>
          </Row>
        </Form>
      </Spin>

      <Divider style={{ margin: '24px 0 16px' }} />

      <div
        style={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          gap: 16,
          flexWrap: 'wrap',
        }}
      >
        <span style={{ fontSize: 12, color: '#6b7280' }}>
          「恢复默认」仅重置表单，需点击「保存」后生效。
        </span>
        <Space>
          <Button
            onClick={handleResetDefaults}
            disabled={loading || saving || Object.keys(defaults).length === 0}
          >
            恢复默认
          </Button>
          <Button type="primary" loading={saving} disabled={loading} onClick={() => void handleSave()}>
            保存
          </Button>
        </Space>
      </div>
    </div>
  )
}
