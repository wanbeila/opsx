import { useCallback, useEffect, useState } from 'react'
import { Button, Card, Input, Popconfirm, Select, Space, Table, Tag, message } from 'antd'
import type { TableProps } from 'antd'
import {
  notifyError,
  createAlertChannel,
  createSilence,
  deleteAlertChannel,
  deleteSilence,
  listAlertChannels,
  listAlerts,
  listSilences,
  updateAlertChannel,
  type AlertChannelView,
  type AlertView,
  type SilenceView,
} from '../api/client'
import AutoRefreshControl from '../components/AutoRefreshControl'

const RULE_NAMES: Record<string, string> = {
  agent_offline: 'agent 离线',
  disk_usage: '磁盘使用率',
  service_unhealthy: '服务不健康',
  service_restarts: '服务反复重启',
  backup_failed: '备份失败',
  cert_expiry: '证书即将过期',
  license_expiry: '产品授权即将过期',
  clock_skew: '时间偏差',
  policy_denial: 'agent 拒绝了越权请求',
  series_dropped: '指标序列超限',
}

const KINDS = [
  { value: 'webhook', label: 'webhook' },
  { value: 'email', label: 'email' },
  { value: 'dingtalk', label: '钉钉' },
  { value: 'wecom', label: '企微' },
  { value: 'feishu', label: '飞书' },
]

function labelText(labels: Record<string, string> | undefined): string {
  const entries = Object.entries(labels ?? {})
  if (entries.length === 0) return '-'
  return entries.map(([k, v]) => `${k}=${v}`).join(', ')
}

function parseMatchers(raw: string): Record<string, string> {
  const out: Record<string, string> = {}
  for (const part of raw.split(',')) {
    const eq = part.indexOf('=')
    if (eq <= 0) continue
    const key = part.slice(0, eq).trim()
    const value = part.slice(eq + 1).trim()
    if (key) out[key] = value
  }
  return out
}

function channelAddress(ch: AlertChannelView): string {
  if (ch.config?.url) return ch.config.url
  if (ch.config?.host) return ch.config.host
  return '-'
}

interface ChannelDraft {
  id?: string
  kind: string
  name: string
  url: string
  host: string
  from: string
  to: string
  password: string
}

const EMPTY_DRAFT: ChannelDraft = { kind: 'webhook', name: '', url: '', host: '', from: '', to: '', password: '' }

export default function Alerts() {
  const [messageApi, contextHolder] = message.useMessage()
  const [alerts, setAlerts] = useState<AlertView[]>([])
  const [silences, setSilences] = useState<SilenceView[]>([])
  const [channels, setChannels] = useState<AlertChannelView[]>([])
  const [loading, setLoading] = useState(false)
  const [updatedAt, setUpdatedAt] = useState<Date | null>(null)
  const [matchers, setMatchers] = useState('')
  const [endsAt, setEndsAt] = useState('')
  const [comment, setComment] = useState('')
  const [draft, setDraft] = useState<ChannelDraft>(EMPTY_DRAFT)
  const [editing, setEditing] = useState(false)

  const load = useCallback(
    async (quiet = false) => {
      if (!quiet) setLoading(true)
      try {
        const [a, s, c] = await Promise.all([listAlerts(), listSilences(), listAlertChannels()])
        setAlerts(a.data.alerts ?? [])
        setSilences(s.data.silences ?? [])
        setChannels(c.data.channels ?? [])
        setUpdatedAt(new Date())
      } catch (err) {
        if (!quiet) notifyError(messageApi, err, '加载告警失败')
      } finally {
        if (!quiet) setLoading(false)
      }
    },
    [messageApi],
  )

  useEffect(() => {
    void load(false)
  }, [load])

  const addSilence = async () => {
    const ends = new Date(endsAt)
    if (!endsAt || Number.isNaN(ends.getTime())) return
    try {
      await createSilence({
        matchers: parseMatchers(matchers),
        comment,
        ends_at: ends.toISOString(),
      })
      setMatchers('')
      setEndsAt('')
      setComment('')
      messageApi.success('静默已创建')
      void load()
    } catch (err) {
      notifyError(messageApi, err, '创建静默失败')
    }
  }

  const saveChannel = async () => {
    const config: Record<string, string> = {}
    if (draft.kind === 'email') {
      if (draft.host) config.host = draft.host
      if (draft.from) config.from = draft.from
      if (draft.to) config.to = draft.to
    } else if (draft.url) {
      config.url = draft.url
    }
    config.password = draft.password
    const body = { kind: draft.kind, name: draft.name, config }
    try {
      if (draft.id) {
        await updateAlertChannel(draft.id, body)
        messageApi.success('渠道已更新')
      } else {
        await createAlertChannel(body)
        messageApi.success('渠道已创建')
      }
      setDraft(EMPTY_DRAFT)
      setEditing(false)
      void load()
    } catch (err) {
      notifyError(messageApi, err, '保存渠道失败')
    }
  }

  const openEdit = (ch: AlertChannelView) => {
    setEditing(true)
    setDraft({
      id: ch.id,
      kind: ch.kind,
      name: ch.name,
      url: '',
      host: ch.kind === 'email' ? ch.config.host ?? '' : '',
      from: ch.config.from ?? '',
      to: ch.config.to ?? '',
      password: '',
    })
  }

  const alertColumns: TableProps<AlertView>['columns'] = [
    {
      title: '名称',
      dataIndex: 'rule_id',
      render: (id: string) => RULE_NAMES[id] ?? id,
    },
    {
      title: '状态',
      dataIndex: 'state',
      width: 120,
      render: (state: string) => (
        <Tag color={state === 'firing' ? 'error' : state === 'suppressed' ? 'warning' : 'default'}>{state}</Tag>
      ),
    },
    { title: '标签', key: 'labels', render: (_, row) => labelText(row.labels) },
    {
      title: '开始时间',
      dataIndex: 'starts_at',
      width: 200,
      render: (v: string) => (v ? new Date(v).toLocaleString('zh-CN', { hour12: false }) : '-'),
    },
  ]

  const silenceColumns: TableProps<SilenceView>['columns'] = [
    { title: '匹配条件', key: 'matchers', render: (_, row) => labelText(row.matchers) },
    {
      title: '到期时间',
      dataIndex: 'ends_at',
      width: 200,
      render: (v: string) => new Date(v).toLocaleString('zh-CN', { hour12: false }),
    },
    { title: '备注', dataIndex: 'comment' },
    {
      title: '操作',
      key: 'actions',
      width: 80,
      render: (_, row) => (
        <Popconfirm title="删除这条静默？" onConfirm={() => void deleteSilence(row.id).then(() => load())}>
          <Button type="link" size="small" danger>
            删除
          </Button>
        </Popconfirm>
      ),
    },
  ]

  const channelColumns: TableProps<AlertChannelView>['columns'] = [
    { title: '类型', dataIndex: 'kind', width: 120 },
    { title: '名称', dataIndex: 'name' },
    { title: '地址', key: 'addr', render: (_, row) => channelAddress(row) },
    {
      title: '操作',
      key: 'actions',
      width: 140,
      render: (_, row) => (
        <Space size={0}>
          <Button type="link" size="small" onClick={() => openEdit(row)}>
            编辑
          </Button>
          <Popconfirm title="删除这个渠道？" onConfirm={() => void deleteAlertChannel(row.id).then(() => load())}>
            <Button type="link" size="small" danger>
              删除
            </Button>
          </Popconfirm>
        </Space>
      ),
    },
  ]

  return (
    <div>
      {contextHolder}
      <div
        style={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'flex-start',
          gap: 16,
          flexWrap: 'wrap',
          marginBottom: 16,
        }}
      >
        <div>
          <h1 style={{ margin: 0, fontSize: 20, fontWeight: 600 }}>告警</h1>
          <div style={{ marginTop: 6, color: '#6b7280', fontSize: 13 }}>
            维护模式在服务器页和实例页开关。开启后命中的告警仍会记下，但在到期前不发送通知。
          </div>
        </div>
        <AutoRefreshControl
          onRefresh={load}
          loading={loading}
          updatedAt={updatedAt}
          storageKey="opsx.refresh.alerts"
          defaultIntervalMs={15_000}
        />
      </div>

      <h2 style={{ fontSize: 15, margin: '0 0 12px' }}>正在告警</h2>
      <Table<AlertView>
        rowKey="id"
        loading={loading}
        columns={alertColumns}
        dataSource={alerts}
        pagination={false}
        style={{ marginBottom: 24 }}
      />

      <h2 style={{ fontSize: 15, margin: '0 0 12px' }}>静默</h2>
      <Card styles={{ body: { padding: 0 } }} style={{ marginBottom: 24 }}>
        <Table<SilenceView> rowKey="id" columns={silenceColumns} dataSource={silences} pagination={false} />
        <div style={{ padding: 16, borderTop: '1px solid #eef0f3', background: '#fafbfc' }}>
          <Space wrap>
            <Input
              placeholder="匹配条件，如 job=postgres"
              value={matchers}
              onChange={(e) => setMatchers(e.target.value)}
              style={{ width: 220 }}
            />
            <Input
              type="datetime-local"
              value={endsAt}
              onChange={(e) => setEndsAt(e.target.value)}
              style={{ width: 220 }}
              aria-label="到期时间"
            />
            <Input placeholder="备注" value={comment} onChange={(e) => setComment(e.target.value)} style={{ width: 160 }} />
            <Button type="primary" disabled={!endsAt} onClick={() => void addSilence()}>
              新建静默
            </Button>
          </Space>
        </div>
      </Card>

      <h2 style={{ fontSize: 15, margin: '0 0 12px' }}>通知渠道</h2>
      <Table<AlertChannelView>
        rowKey="id"
        columns={channelColumns}
        dataSource={channels}
        pagination={false}
        style={{ marginBottom: 16 }}
      />
      <Card title={editing ? '编辑渠道' : '新建渠道'}>
        <Space wrap align="start">
          <Select
            value={draft.kind}
            options={KINDS}
            style={{ width: 120 }}
            onChange={(kind) => setDraft({ ...draft, kind })}
          />
          <Input
            placeholder="名称"
            value={draft.name}
            onChange={(e) => setDraft({ ...draft, name: e.target.value })}
            style={{ width: 160 }}
          />
          {draft.kind === 'email' ? (
            <>
              <Input placeholder="SMTP 主机" value={draft.host} onChange={(e) => setDraft({ ...draft, host: e.target.value })} />
              <Input placeholder="发件人" value={draft.from} onChange={(e) => setDraft({ ...draft, from: e.target.value })} />
              <Input placeholder="收件人" value={draft.to} onChange={(e) => setDraft({ ...draft, to: e.target.value })} />
            </>
          ) : (
            <Input
              placeholder={editing ? '留空则保持原地址' : 'https://hooks.example/abc'}
              value={draft.url}
              onChange={(e) => setDraft({ ...draft, url: e.target.value })}
              style={{ width: 280 }}
            />
          )}
          <Input.Password
            placeholder={editing ? '留空则保持原口令' : '口令（可选）'}
            value={draft.password}
            onChange={(e) => setDraft({ ...draft, password: e.target.value })}
            autoComplete="new-password"
          />
          <Button type="primary" disabled={!draft.name} onClick={() => void saveChannel()}>
            保存
          </Button>
          {editing && (
            <Button
              onClick={() => {
                setDraft(EMPTY_DRAFT)
                setEditing(false)
              }}
            >
              取消
            </Button>
          )}
        </Space>
      </Card>
    </div>
  )
}
