import { useCallback, useEffect, useState } from 'react'
import {
  Alert,
  Button,
  Card,
  Checkbox,
  Col,
  Form,
  Input,
  InputNumber,
  Row,
  Segmented,
  Select,
  Space,
  Spin,
  Switch,
  message,
} from 'antd'
import {
  notifyError,
  createEnvironment,
  getEnvironments,
  getSettings,
  putEnvironment,
  putSettings,
  type EnvironmentView,
  type SettingsMap,
} from '../api/client'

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
  audit_anchor_file: string
  audit_syslog: string
  session_idle_timeout: string
  change_window_enabled: boolean
  change_window_days: number[]
  change_window_start: string
  change_window_end: string
  change_freeze: boolean
  change_freeze_reason: string
  drift_interval: number
  oidc_issuer: string
  oidc_client_id: string
  oidc_client_secret: string
  oidc_redirect_url: string
  ldap_url: string
  ldap_bind_dn: string
  password_min_length: number
  password_require_upper: boolean
  password_require_lower: boolean
  password_require_digit: boolean
  password_require_special: boolean
  allow_unsigned_packages: boolean
  allowed_access_modes: string[]
  allowed_delivery_modes: string[]
  default_delivery_mode: string
  ui_mode: 'standard' | 'full'
}

const ACCESS_MODE_OPTIONS = [
  { label: 'SSH 无 Agent', value: 'ssh' },
  { label: '常驻 Agent', value: 'agent' },
]

const DELIVERY_MODE_OPTIONS = [
  { label: '直接部署', value: 'direct' },
  { label: '仅推送部署包', value: 'push_bundle' },
  { label: '导出离线交付包', value: 'export_bundle' },
]

function parseCSVList(raw: string | undefined, fallback: string[]): string[] {
  if (!raw) return fallback
  const items = raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
  return items.length > 0 ? items : fallback
}

const WEEKDAYS = [
  { label: '日', value: 0 },
  { label: '一', value: 1 },
  { label: '二', value: 2 },
  { label: '三', value: 3 },
  { label: '四', value: 4 },
  { label: '五', value: 5 },
  { label: '六', value: 6 },
]

const CLOCK_PATTERN = /^([01]\d|2[0-3]):[0-5]\d$/

interface WindowJSON {
  enabled?: boolean
  days?: number[]
  start?: string
  end?: string
}

interface FreezeJSON {
  frozen?: boolean
  reason?: string
}

interface PasswordPolicyJSON {
  min_length?: number
  upper?: boolean
  lower?: boolean
  digit?: boolean
  special?: boolean
}

function parseJSON<T>(raw: string | undefined, fallback: T): T {
  if (!raw) return fallback
  try {
    return JSON.parse(raw) as T
  } catch {
    return fallback
  }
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
  const allowedAccessModes = parseCSVList(pick('allowed_access_modes'), ['ssh', 'agent'])
  const allowedDeliveryModes = parseCSVList(pick('allowed_delivery_modes'), [
    'direct',
    'push_bundle',
    'export_bundle',
  ])
  const defaultDeliveryRaw = pick('default_delivery_mode') || allowedDeliveryModes[0] || 'direct'
  const defaultDeliveryMode = allowedDeliveryModes.includes(defaultDeliveryRaw)
    ? defaultDeliveryRaw
    : (allowedDeliveryModes[0] ?? 'direct')
  return {
    tsdb_retention: pick('tsdb_retention'),
    ooo_window: pick('ooo_window'),
    series_limit_per_target: toNumber(pick('series_limit_per_target'), 10000),
    series_limit_per_node: toNumber(pick('series_limit_per_node'), 50000),
    heartbeat_interval: pick('heartbeat_interval'),
    heartbeat_misses: toNumber(pick('heartbeat_misses'), 3),
    cert_ttl: pick('cert_ttl'),
    audit_retention: pick('audit_retention'),
    audit_anchor_file: pick('audit_anchor_file'),
    audit_syslog: pick('audit_syslog'),
    session_idle_timeout: pick('session_idle_timeout'),
    ...changeFields(pick('change_window'), pick('change_freeze'), pick('drift_interval')),
    oidc_issuer: pick('oidc_issuer'),
    oidc_client_id: pick('oidc_client_id'),
    oidc_client_secret: '',
    oidc_redirect_url: pick('oidc_redirect_url'),
    ldap_url: pick('ldap_url'),
    ldap_bind_dn: pick('ldap_bind_dn'),
    ...passwordFields(pick('password_policy')),
    allow_unsigned_packages: pick('allow_unsigned_packages') === 'true',
    allowed_access_modes: allowedAccessModes,
    allowed_delivery_modes: allowedDeliveryModes,
    default_delivery_mode: defaultDeliveryMode,
    ui_mode: pick('ui_mode') === 'full' ? 'full' : 'standard',
  }
}

function passwordFields(raw: string) {
  const policy = parseJSON<PasswordPolicyJSON>(raw, {
    min_length: 12,
    upper: true,
    lower: true,
    digit: true,
    special: true,
  })
  const length = policy.min_length ?? 12
  return {
    password_min_length: length >= 8 && length <= 128 ? length : 12,
    password_require_upper: policy.upper !== false,
    password_require_lower: policy.lower !== false,
    password_require_digit: policy.digit !== false,
    password_require_special: policy.special !== false,
  }
}

interface EnvironmentDraft {
  name: string
  promote_from: string
  own_window: boolean
  window_enabled: boolean
  window_days: number[]
  window_start: string
  window_end: string
  own_freeze: boolean
  frozen: boolean
  freeze_reason: string
}

function draftFrom(env: EnvironmentView): EnvironmentDraft {
  const window = parseJSON<WindowJSON>(env.window_json, {
    enabled: false,
    days: [0, 1, 2, 3, 4, 5, 6],
    start: '22:00',
    end: '06:00',
  })
  const freeze = parseJSON<FreezeJSON>(env.freeze_json, { frozen: false, reason: '' })
  return {
    name: env.name,
    promote_from: env.promote_from ?? '',
    own_window: Boolean(env.window_json),
    window_enabled: Boolean(window.enabled),
    window_days: Array.isArray(window.days) ? window.days : [0, 1, 2, 3, 4, 5, 6],
    window_start: window.start || '22:00',
    window_end: window.end || '06:00',
    own_freeze: Boolean(env.freeze_json),
    frozen: Boolean(freeze.frozen),
    freeze_reason: freeze.reason ?? '',
  }
}

function draftPayload(env: EnvironmentDraft) {
  return {
    promote_from: env.promote_from.trim(),
    window_json: env.own_window
      ? JSON.stringify({
          enabled: env.window_enabled,
          days: env.window_days ?? [],
          start: env.window_start.trim(),
          end: env.window_end.trim(),
        })
      : '',
    freeze_json: env.own_freeze
      ? JSON.stringify({ frozen: env.frozen, reason: env.freeze_reason.trim() })
      : '',
  }
}

function changeFields(windowRaw: string, freezeRaw: string, intervalRaw: string) {
  const window = parseJSON<WindowJSON>(windowRaw, {
    enabled: false,
    days: [0, 1, 2, 3, 4, 5, 6],
    start: '22:00',
    end: '06:00',
  })
  const freeze = parseJSON<FreezeJSON>(freezeRaw, { frozen: false, reason: '' })
  const interval = toNumber(intervalRaw, 300)
  return {
    change_window_enabled: Boolean(window.enabled),
    change_window_days: Array.isArray(window.days) ? window.days : [0, 1, 2, 3, 4, 5, 6],
    change_window_start: window.start || '22:00',
    change_window_end: window.end || '06:00',
    change_freeze: Boolean(freeze.frozen),
    change_freeze_reason: freeze.reason ?? '',
    drift_interval: interval >= 30 ? interval : 300,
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
  const [section, setSection] = useState<'runtime' | 'delivery' | 'security' | 'sso' | 'change'>('runtime')
  const [defaults, setDefaults] = useState<SettingsMap>({})
  const [loading, setLoading] = useState(true)
  const [saving, setSaving] = useState(false)
  const [environments, setEnvironments] = useState<EnvironmentDraft[]>([])
  const [newEnvName, setNewEnvName] = useState('')
  const [secretSet, setSecretSet] = useState(false)

  const heartbeatInterval = Form.useWatch('heartbeat_interval', form)
  const heartbeatMisses = Form.useWatch('heartbeat_misses', form)
  const allowedDeliveryModes = Form.useWatch('allowed_delivery_modes', form)
  const defaultDeliveryMode = Form.useWatch('default_delivery_mode', form)

  useEffect(() => {
    if (!Array.isArray(allowedDeliveryModes) || allowedDeliveryModes.length === 0) return
    if (!defaultDeliveryMode || !allowedDeliveryModes.includes(defaultDeliveryMode)) {
      form.setFieldValue('default_delivery_mode', allowedDeliveryModes[0])
    }
  }, [allowedDeliveryModes, defaultDeliveryMode, form])

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const res = await getSettings()
      const nextDefaults = res.data.defaults ?? {}
      const nextSettings = res.data.settings ?? {}
      setDefaults(nextDefaults)
      setSecretSet(nextSettings.oidc_client_secret_set === 'true')
      form.setFieldsValue(toFormValues(nextSettings, nextDefaults))
      const envRes = await getEnvironments()
      setEnvironments((envRes.data.environments ?? []).map(draftFrom))
    } catch (err) {
      notifyError(messageApi, err, '加载系统设置失败')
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
    for (const env of environments) {
      if (!env.own_window) continue
      if (!CLOCK_PATTERN.test(env.window_start.trim()) || !CLOCK_PATTERN.test(env.window_end.trim())) {
        messageApi.error(`${env.name} 的窗口时间需为 HH:MM`)
        return
      }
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
        audit_anchor_file: values.audit_anchor_file.trim(),
        audit_syslog: values.audit_syslog.trim(),
        session_idle_timeout: values.session_idle_timeout.trim(),
        oidc_issuer: values.oidc_issuer.trim(),
        oidc_client_id: values.oidc_client_id.trim(),
        oidc_client_secret: values.oidc_client_secret.trim(),
        oidc_redirect_url: values.oidc_redirect_url.trim(),
        ldap_url: values.ldap_url.trim(),
        ldap_bind_dn: values.ldap_bind_dn.trim(),
        change_window: JSON.stringify({
          enabled: values.change_window_enabled,
          days: values.change_window_days ?? [],
          start: values.change_window_start.trim(),
          end: values.change_window_end.trim(),
        }),
        change_freeze: JSON.stringify({
          frozen: values.change_freeze,
          reason: values.change_freeze_reason.trim(),
        }),
        drift_interval: String(values.drift_interval),
        password_policy: JSON.stringify({
          min_length: values.password_min_length,
          upper: values.password_require_upper,
          lower: values.password_require_lower,
          digit: values.password_require_digit,
          special: values.password_require_special,
        }),
        allow_unsigned_packages: values.allow_unsigned_packages ? 'true' : 'false',
        allowed_access_modes: (values.allowed_access_modes ?? []).join(','),
        allowed_delivery_modes: (values.allowed_delivery_modes ?? []).join(','),
        default_delivery_mode: values.default_delivery_mode,
        ui_mode: values.ui_mode === 'full' ? 'full' : 'standard',
      })
      const nextDefaults = res.data.defaults ?? {}
      const nextSettings = res.data.settings ?? {}
      setDefaults(nextDefaults)
      setSecretSet(nextSettings.oidc_client_secret_set === 'true')
      form.setFieldsValue(toFormValues(nextSettings, nextDefaults))
      window.dispatchEvent(new CustomEvent('opsx:settings-updated', { detail: nextSettings }))
      for (const env of environments) {
        await putEnvironment(env.name, draftPayload(env))
      }
      const envRes = await getEnvironments()
      setEnvironments((envRes.data.environments ?? []).map(draftFrom))
      messageApi.success('设置已保存')
    } catch (err) {
      notifyError(messageApi, err, '保存设置失败')
    } finally {
      setSaving(false)
    }
  }

  const patchEnvironment = (name: string, patch: Partial<EnvironmentDraft>) => {
    setEnvironments((prev) => prev.map((env) => (env.name === name ? { ...env, ...patch } : env)))
  }

  const handleAddEnvironment = async () => {
    const name = newEnvName.trim()
    if (!name) {
      messageApi.error('请输入环境名')
      return
    }
    setSaving(true)
    try {
      await createEnvironment({ name, promote_from: '', window_json: '', freeze_json: '' })
      setNewEnvName('')
      const envRes = await getEnvironments()
      setEnvironments((envRes.data.environments ?? []).map(draftFrom))
      messageApi.success('环境已添加')
    } catch (err) {
      notifyError(messageApi, err, '添加环境失败')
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
          marginBottom: 16,
          gap: 12,
          flexWrap: 'wrap',
        }}
      >
        <Segmented
          value={section}
          onChange={(v) => setSection(v as 'runtime' | 'delivery' | 'security' | 'sso' | 'change')}
          options={[
            { value: 'runtime', label: '运行与监控' },
            { value: 'delivery', label: '交付与接入策略' },
            { value: 'security', label: '安全与审计' },
            { value: 'sso', label: '外部登录 (OIDC / LDAP)' },
            { value: 'change', label: '变更窗口与环境' },
          ]}
        />
        <Space wrap>
          <span
            style={{
              fontSize: 12,
              color: '#6b7280',
              border: '1px solid #e5e7eb',
              borderRadius: 6,
              padding: '3px 8px',
            }}
          >
            仅 admin 可修改
          </span>
          <Button
            onClick={handleResetDefaults}
            disabled={loading || saving || Object.keys(defaults).length === 0}
          >
            恢复默认
          </Button>
          <Button type="primary" loading={saving} disabled={loading} onClick={() => void handleSave()}>
            保存设置
          </Button>
        </Space>
      </div>

      <Alert
        type="info"
        showIcon
        message="部分服务端选项（时序数据库、心跳、证书、漂移周期）修改后需重启控制面才能生效，其余选项保存后即时生效。"
        style={{ marginBottom: 16 }}
      />

      <Spin spinning={loading}>
        <Form form={form} layout="vertical" requiredMark={false}>
          <Row gutter={[16, 16]} style={{ display: section === 'runtime' ? undefined : 'none' }}>
            <Col xs={24} lg={12}>
              <Card title="时序数据库" size="small">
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
              <Card title="序列数限制" size="small">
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
              <Card title="心跳与离线判定" size="small">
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
              <Card title="证书管理" size="small">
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
          </Row>

          <Row gutter={[16, 16]} style={{ display: section === 'delivery' ? undefined : 'none' }}>
            <Col xs={24} lg={12}>
              <Card title="交付与接入策略" size="small">
                <Form.Item
                  label="允许的主机接入方式"
                  name="allowed_access_modes"
                  rules={[
                    {
                      validator: (_, value: string[] | undefined) =>
                        Array.isArray(value) && value.length > 0
                          ? Promise.resolve()
                          : Promise.reject(new Error('请至少启用一种接入方式')),
                    },
                  ]}
                  extra="关闭「常驻 Agent」后将隐藏仅依赖 Agent 的监控与实时日志入口，并禁止通过控制台安装 Agent。"
                >
                  <Checkbox.Group options={ACCESS_MODE_OPTIONS} />
                </Form.Item>
                <Form.Item
                  label="允许的应用交付方式"
                  name="allowed_delivery_modes"
                  rules={[
                    {
                      validator: (_, value: string[] | undefined) =>
                        Array.isArray(value) && value.length > 0
                          ? Promise.resolve()
                          : Promise.reject(new Error('请至少启用一种交付方式')),
                    },
                  ]}
                  extra="控制交付链路中可选的执行策略：直接部署、仅推送部署包到目标目录，或导出离线交付包。"
                >
                  <Checkbox.Group options={DELIVERY_MODE_OPTIONS} />
                </Form.Item>
                <Form.Item
                  label="默认交付方式"
                  name="default_delivery_mode"
                  rules={[{ required: true, message: '请选择默认交付方式' }]}
                  extra="仅可从当前已启用的交付方式中选择，保存后即时生效。"
                  style={{ marginBottom: 0 }}
                >
                  <Select
                    options={DELIVERY_MODE_OPTIONS.filter((opt) =>
                      (allowedDeliveryModes ?? []).includes(opt.value),
                    )}
                    placeholder="选择默认交付方式"
                  />
                </Form.Item>
              </Card>
            </Col>
            <Col xs={24} lg={12}>
              <Card title="控制台界面模式" size="small">
                <Form.Item
                  label="菜单与模块展示范围"
                  name="ui_mode"
                  rules={[{ required: true }]}
                  extra="精简交付模式聚焦主机管理、多模式应用交付、实例运维与审计设置，隐藏低频高级编排菜单（产品组合、配置漂移、实例备份、高级配置组）；完整模式展示全部模块，保存后即时生效。"
                  style={{ marginBottom: 0 }}
                >
                  <Select
                    options={[
                      { value: 'standard', label: '精简交付模式（推荐）' },
                      { value: 'full', label: '完整高级模式（显示全部模块）' },
                    ]}
                  />
                </Form.Item>
              </Card>
            </Col>
          </Row>

          <Row gutter={[16, 16]} style={{ display: section === 'security' ? undefined : 'none' }}>
            <Col xs={24} lg={12}>
              <Card title="审计与安全" size="small">
                <Form.Item
                  label="审计日志保留"
                  name="audit_retention"
                  rules={durationRules}
                  extra="审计记录到期后归档清理，哈希链保持连续；保留时长不低于 180 天"
                >
                  <Input placeholder="180d" />
                </Form.Item>
                <Form.Item
                  label="链头文件"
                  name="audit_anchor_file"
                  extra="留空表示不写外部链头。填写时父目录必须已经存在。"
                >
                  <Input placeholder="/var/lib/opsx/audit-head" />
                </Form.Item>
                <Form.Item
                  label="syslog 地址"
                  name="audit_syslog"
                  extra="留空表示不转发。只接受 udp://主机:端口 或 tcp://主机:端口。"
                >
                  <Input placeholder="udp://127.0.0.1:514" />
                </Form.Item>
                <Form.Item
                  label="会话空闲超时"
                  name="session_idle_timeout"
                  rules={durationRules}
                  extra="管理会话空闲超过该时长后自动退出登录，如 30m"
                >
                  <Input placeholder="30m" />
                </Form.Item>
                <Form.Item
                  label="允许未签名安装包"
                  name="allow_unsigned_packages"
                  valuePropName="checked"
                  extra="包含 scripts/ 的未签名安装包会被无条件拒绝。开启后，其余未签名安装包可以导入。"
                  style={{ marginBottom: 0 }}
                >
                  <Switch />
                </Form.Item>
              </Card>
            </Col>

            <Col xs={24} lg={12}>
              <Card title="密码复杂度" size="small">
                <Form.Item
                  label="最少长度"
                  name="password_min_length"
                  rules={[{ required: true, type: 'number', min: 8, max: 128, message: '长度需在 8 到 128 之间' }]}
                  extra="保存后，新建用户和厂商账号按这里的规则校验。已经设好的密码不会被重新检查。"
                >
                  <InputNumber min={8} max={128} step={1} precision={0} style={{ width: '100%' }} />
                </Form.Item>
                <Row gutter={12}>
                  <Col span={12}>
                    <Form.Item label="必须包含大写字母" name="password_require_upper" valuePropName="checked">
                      <Switch />
                    </Form.Item>
                  </Col>
                  <Col span={12}>
                    <Form.Item label="必须包含小写字母" name="password_require_lower" valuePropName="checked">
                      <Switch />
                    </Form.Item>
                  </Col>
                  <Col span={12}>
                    <Form.Item label="必须包含数字" name="password_require_digit" valuePropName="checked" style={{ marginBottom: 0 }}>
                      <Switch />
                    </Form.Item>
                  </Col>
                  <Col span={12}>
                    <Form.Item label="必须包含特殊字符" name="password_require_special" valuePropName="checked" style={{ marginBottom: 0 }}>
                      <Switch />
                    </Form.Item>
                  </Col>
                </Row>
              </Card>
            </Col>
          </Row>

          <Row gutter={[16, 16]} style={{ display: section === 'sso' ? undefined : 'none' }}>
            <Col xs={24} lg={12}>
              <Card title="OIDC 单点登录" size="small">
                <Form.Item
                  label="OIDC 发行者"
                  name="oidc_issuer"
                  extra="留空则不启用 OIDC，本地密码登录保持不变。"
                >
                  <Input placeholder="https://idp.example.com" />
                </Form.Item>
                <Form.Item label="OIDC 客户端 ID" name="oidc_client_id">
                  <Input />
                </Form.Item>
                <Form.Item
                  label="OIDC 客户端密钥"
                  name="oidc_client_secret"
                  extra={secretSet ? '已保存。留空则不修改，接口不返回明文。' : '保存后接口不再返回明文。'}
                >
                  <Input.Password autoComplete="new-password" placeholder={secretSet ? '已保存' : ''} />
                </Form.Item>
                <Form.Item label="OIDC 回调地址" name="oidc_redirect_url" style={{ marginBottom: 0 }}>
                  <Input placeholder="https://opsx.example/api/v1/auth/oidc/callback" />
                </Form.Item>
              </Card>
            </Col>

            <Col xs={24} lg={12}>
              <Card title="LDAP 目录认证" size="small">
                <Form.Item
                  label="LDAP 地址"
                  name="ldap_url"
                  extra="留空则不启用 LDAP。ldap:// 会在绑定前升级到 TLS。"
                >
                  <Input placeholder="ldaps://ldap.example.com" />
                </Form.Item>
                <Form.Item
                  label="LDAP 绑定 DN"
                  name="ldap_bind_dn"
                  extra="可选。%s 替换为用户名。留空则用用户名作为 DN。"
                  style={{ marginBottom: 0 }}
                >
                  <Input placeholder="uid=%s,ou=people,dc=example,dc=com" />
                </Form.Item>
              </Card>
            </Col>
          </Row>

          <Row gutter={[16, 16]} style={{ display: section === 'change' ? undefined : 'none' }}>
            <Col xs={24} lg={12}>
              <Card title="变更窗口与冻结" size="small">
                <Form.Item
                  label="启用变更窗口"
                  name="change_window_enabled"
                  valuePropName="checked"
                  extra="关闭时全天允许变更。开启后，窗口外的部署、升级和产品变更会被拒绝，除非操作时勾选 override。"
                >
                  <Switch />
                </Form.Item>
                <Form.Item label="允许变更的星期" name="change_window_days" extra="不选表示每一天">
                  <Checkbox.Group options={WEEKDAYS} />
                </Form.Item>
                <Row gutter={12}>
                  <Col span={12}>
                    <Form.Item
                      label="窗口开始"
                      name="change_window_start"
                      rules={[{ required: true, pattern: CLOCK_PATTERN, message: '请输入 HH:MM，如 22:00' }]}
                    >
                      <Input placeholder="22:00" />
                    </Form.Item>
                  </Col>
                  <Col span={12}>
                    <Form.Item
                      label="窗口结束（不含该分钟）"
                      name="change_window_end"
                      rules={[{ required: true, pattern: CLOCK_PATTERN, message: '请输入 HH:MM，如 06:00' }]}
                    >
                      <Input placeholder="06:00" />
                    </Form.Item>
                  </Col>
                </Row>
                <Form.Item
                  label="手动冻结"
                  name="change_freeze"
                  valuePropName="checked"
                  extra="冻结后一切变更被拒绝，override 也不能放行。"
                >
                  <Switch />
                </Form.Item>
                <Form.Item label="冻结原因" name="change_freeze_reason">
                  <Input placeholder="例如：版本发布冻结" />
                </Form.Item>
                <Form.Item
                  label="漂移检测周期（秒）"
                  name="drift_interval"
                  rules={[{ required: true, type: 'number', min: 30, message: '不少于 30 秒' }]}
                  extra="控制面重启后生效。检测只告警，不自动覆盖（D-29）。"
                  style={{ marginBottom: 0 }}
                >
                  <InputNumber min={30} step={30} precision={0} style={{ width: '100%' }} />
                </Form.Item>
              </Card>
            </Col>

            <Col xs={24} lg={12}>
              <Card title="环境与晋级" size="small">
                <Space.Compact style={{ width: '100%', maxWidth: 420, marginBottom: 8 }}>
                  <Input
                    value={newEnvName}
                    placeholder="新环境名，例如 test / staging / prod"
                    onChange={(e) => setNewEnvName(e.target.value)}
                    onPressEnter={() => void handleAddEnvironment()}
                  />
                  <Button onClick={() => void handleAddEnvironment()} disabled={loading || saving}>
                    添加
                  </Button>
                </Space.Compact>
                {environments.map((env) => (
                  <div key={env.name} style={{ borderTop: '1px solid #f0f0f0', marginTop: 14, paddingTop: 14 }}>
                    <div style={{ fontWeight: 600, marginBottom: 10 }}>{env.name}</div>
                    <Form.Item
                      label="晋级来源"
                      extra="留空表示不强制。填写后，安装或升级到该环境前，同一产品版本需先在来源环境成功部署。"
                    >
                      <Input
                        value={env.promote_from}
                        placeholder="例如 test"
                        onChange={(e) => patchEnvironment(env.name, { promote_from: e.target.value })}
                      />
                    </Form.Item>
                    <Form.Item label="使用环境自己的变更窗口">
                      <Switch
                        checked={env.own_window}
                        onChange={(checked) => patchEnvironment(env.name, { own_window: checked })}
                      />
                    </Form.Item>
                    {env.own_window && (
                      <>
                        <Form.Item label="启用该窗口">
                          <Switch
                            checked={env.window_enabled}
                            onChange={(checked) => patchEnvironment(env.name, { window_enabled: checked })}
                          />
                        </Form.Item>
                        <Form.Item label="允许变更的星期">
                          <Checkbox.Group
                            options={WEEKDAYS}
                            value={env.window_days}
                            onChange={(days) => patchEnvironment(env.name, { window_days: days as number[] })}
                          />
                        </Form.Item>
                        <Row gutter={12}>
                          <Col span={12}>
                            <Form.Item label="窗口开始">
                              <Input
                                value={env.window_start}
                                placeholder="22:00"
                                onChange={(e) => patchEnvironment(env.name, { window_start: e.target.value })}
                              />
                            </Form.Item>
                          </Col>
                          <Col span={12}>
                            <Form.Item label="窗口结束">
                              <Input
                                value={env.window_end}
                                placeholder="06:00"
                                onChange={(e) => patchEnvironment(env.name, { window_end: e.target.value })}
                              />
                            </Form.Item>
                          </Col>
                        </Row>
                      </>
                    )}
                    <Form.Item label="使用环境自己的冻结">
                      <Switch
                        checked={env.own_freeze}
                        onChange={(checked) => patchEnvironment(env.name, { own_freeze: checked })}
                      />
                    </Form.Item>
                    {env.own_freeze && (
                      <>
                        <Form.Item label="冻结该环境">
                          <Switch
                            checked={env.frozen}
                            onChange={(checked) => patchEnvironment(env.name, { frozen: checked })}
                          />
                        </Form.Item>
                        <Form.Item label="冻结原因" style={{ marginBottom: 0 }}>
                          <Input
                            value={env.freeze_reason}
                            placeholder="例如：版本发布冻结"
                            onChange={(e) => patchEnvironment(env.name, { freeze_reason: e.target.value })}
                          />
                        </Form.Item>
                      </>
                    )}
                  </div>
                ))}
              </Card>
            </Col>
          </Row>
        </Form>
      </Spin>
    </div>
  )
}
