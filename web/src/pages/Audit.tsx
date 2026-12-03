import { useCallback, useEffect, useMemo, useState } from 'react'
import {
  Alert,
  Button,
  DatePicker,
  Input,
  Select,
  Space,
  Table,
  Tag,
  Typography,
  message,
  type TableProps,
} from 'antd'
import dayjs, { type Dayjs } from 'dayjs'
import {
  notifyError,
  listAuditLogs,
  verifyAuditChain,
  type AuditLogView,
} from '../api/client'
import { TABLE_SCROLL_Y_TALL } from '../layout'

// Action names mirror internal/api/middleware.go auditActions plus the
// handlers that write their own entries (auth, init, policy denial).
const actionOptions = [
  { value: 'user.login', label: 'user.login · 登录' },
  { value: 'user.logout', label: 'user.logout · 登出' },
  { value: 'node.ssh_create', label: 'node.ssh_create · 添加 SSH 主机' },
  { value: 'node.ssh_update', label: 'node.ssh_update · 更新 SSH 配置' },
  { value: 'node.ssh_test', label: 'node.ssh_test · 测试 SSH 连通性' },
  { value: 'node.agent_install', label: 'node.agent_install · 安装监控 Agent' },
  { value: 'node.agent_uninstall', label: 'node.agent_uninstall · 远程卸载 Agent' },
  { value: 'node.delete', label: 'node.delete · 删除节点' },
  { value: 'token.create', label: 'token.create · 创建令牌' },
  { value: 'token.delete', label: 'token.delete · 删除令牌' },
  { value: 'task.create', label: 'task.create · 创建任务' },
  { value: 'task.cancel', label: 'task.cancel · 取消任务' },
  { value: 'package.import', label: 'package.import · 导入安装包' },
  { value: 'package.delete', label: 'package.delete · 删除安装包' },
  { value: 'package.sign', label: 'package.sign · 签名安装包' },
  { value: 'package.build', label: 'package.build · 制作安装包' },
  { value: 'package.deploy', label: 'package.deploy · 部署安装包' },
  { value: 'artifact.upload', label: 'artifact.upload · 上传制品' },
  { value: 'artifact.delete', label: 'artifact.delete · 删除制品' },
  { value: 'bundle.import', label: 'bundle.import · 导入离线包' },
  { value: 'signingkey.create', label: 'signingkey.create · 创建签名密钥' },
  { value: 'signingkey.delete', label: 'signingkey.delete · 删除签名密钥' },
  { value: 'baseline.apply', label: 'baseline.apply · 应用基线' },
  { value: 'trustedkey.add', label: 'trustedkey.add · 添加信任密钥' },
  { value: 'trustedkey.remove', label: 'trustedkey.remove · 移除信任密钥' },
  { value: 'instancebackup.schedule_save', label: 'instancebackup.schedule_save · 保存实例备份计划' },
  { value: 'instancebackup.schedule_delete', label: 'instancebackup.schedule_delete · 删除实例备份计划' },
  { value: 'instancebackup.run', label: 'instancebackup.run · 执行实例备份' },
  { value: 'instancebackup.verify', label: 'instancebackup.verify · 校验实例备份' },
  { value: 'instancebackup.restore', label: 'instancebackup.restore · 恢复实例备份' },
  { value: 'license.import', label: 'license.import · 导入产品授权' },
  { value: 'relaygroup.upsert', label: 'relaygroup.upsert · 保存中继组' },
  { value: 'relaygroup.delete', label: 'relaygroup.delete · 删除中继组' },
  { value: 'apitoken.create', label: 'apitoken.create · 创建 API Token' },
  { value: 'apitoken.delete', label: 'apitoken.delete · 吊销 API Token' },
  { value: 'agent.upgrade', label: 'agent.upgrade · 分批升级 Agent' },
  { value: 'command.exec', label: 'command.exec · 执行临时命令' },
  { value: 'file.distribute', label: 'file.distribute · 分发文件' },
  { value: 'portforward.create', label: 'portforward.create · 开启端口转发' },
  { value: 'portforward.delete', label: 'portforward.delete · 停止端口转发' },
  { value: 'portforward.ws', label: 'portforward.ws · CLI 端口穿透' },
  { value: 'sshtunnel.create', label: 'sshtunnel.create · 建立 SSH 反向隧道' },
  { value: 'sshtunnel.bootstrap', label: 'sshtunnel.bootstrap · SSH 纳管部署 Agent' },
  { value: 'sshtunnel.delete', label: 'sshtunnel.delete · 关闭 SSH 反向隧道' },
  { value: 'registry.create', label: 'registry.create · 添加外部镜像仓库' },
  { value: 'registry.update', label: 'registry.update · 更新外部镜像仓库' },
  { value: 'registry.delete', label: 'registry.delete · 删除外部镜像仓库' },
  { value: 'catalog.app_create', label: 'catalog.app_create · 新建商店应用' },
  { value: 'catalog.app_update', label: 'catalog.app_update · 编辑商店应用配置' },
  { value: 'store.submit', label: 'store.submit · 提交商店应用待审' },
  { value: 'store.approve', label: 'store.approve · 批准应用上架' },
  { value: 'store.reject', label: 'store.reject · 驳回应用提交' },
  { value: 'store.offline_export', label: 'store.offline_export · 导出离线应用商店包' },
  { value: 'store.offline_import', label: 'store.offline_import · 导入离线应用商店包' },
  { value: 'deliver.export_bundle', label: 'deliver.export_bundle · 导出离线交付包' },
  { value: 'deliver.push_bundle', label: 'deliver.push_bundle · 推送应用部署包' },
  { value: 'separation.enable', label: 'separation.enable · 开启三权分立' },
  { value: 'system.init', label: 'system.init · 系统初始化' },
  { value: 'policy.denial', label: 'policy.denial · 策略拒绝' },
]

const actionColors: Record<string, string> = {
  'user.login': 'default',
  'user.logout': 'default',
  'node.ssh_create': 'blue',
  'node.ssh_update': 'blue',
  'node.ssh_test': 'cyan',
  'node.agent_install': 'green',
  'node.agent_uninstall': 'orange',
  'node.delete': 'red',
  'token.create': 'purple',
  'token.delete': 'purple',
  'task.create': 'geekblue',
  'task.cancel': 'geekblue',
  'package.import': 'cyan',
  'package.delete': 'red',
  'package.sign': 'cyan',
  'package.build': 'cyan',
  'package.deploy': 'blue',
  'deliver.export_bundle': 'cyan',
  'deliver.push_bundle': 'geekblue',
  'artifact.upload': 'geekblue',
  'artifact.delete': 'red',
  'bundle.import': 'cyan',
  'signingkey.create': 'magenta',
  'signingkey.delete': 'magenta',
  'baseline.apply': 'green',
  'trustedkey.add': 'magenta',
  'trustedkey.remove': 'magenta',
  'system.init': 'gold',
  'policy.denial': 'orange',
}

const resultColors: Record<string, string> = {
  success: 'green',
  failure: 'red',
  denied: 'gold',
}

function formatTime(iso: string): string {
  if (!iso) return '-'
  return new Date(iso).toLocaleString('zh-CN', { hour12: false })
}

function csvCell(v: string): string {
  return '"' + v.replace(/\r?\n/g, ' ').replace(/"/g, '""') + '"'
}

export default function Audit() {
  const [logs, setLogs] = useState<AuditLogView[]>([])
  const [loading, setLoading] = useState(false)
  const [actorFilter, setActorFilter] = useState('')
  const [actionFilter, setActionFilter] = useState<string>()
  const [resultFilter, setResultFilter] = useState<string>()
  const [range, setRange] = useState<[Dayjs | null, Dayjs | null] | null>(null)

  const [chain, setChain] = useState<{ valid: boolean; error?: string } | null>(null)
  const [verifying, setVerifying] = useState(false)
  const [verifiedAt, setVerifiedAt] = useState<Date | null>(null)

  // Server-side window: both bounds must be set, otherwise the backend
  // defaults to the last 24 hours (internal/api/audit.go).
  const refresh = useCallback(async () => {
    setLoading(true)
    try {
      const params: { start?: string; end?: string; limit?: number } = { limit: 200 }
      if (range && range[0] && range[1]) {
        params.start = range[0].toISOString()
        params.end = range[1].toISOString()
      }
      const res = await listAuditLogs(params)
      setLogs(res.data.logs ?? [])
    } catch (err) {
      notifyError(message, err, '加载审计日志失败')
    } finally {
      setLoading(false)
    }
  }, [range])

  useEffect(() => {
    refresh()
  }, [refresh])

  const doVerify = useCallback(async () => {
    setVerifying(true)
    try {
      const res = await verifyAuditChain()
      setChain(res.data)
      setVerifiedAt(new Date())
      if (!res.data.valid) {
        message.error(res.data.error || '哈希链校验未通过')
      }
    } catch (err) {
      notifyError(message, err, '哈希链校验失败')
    } finally {
      setVerifying(false)
    }
  }, [])

  useEffect(() => {
    doVerify()
  }, [doVerify])

  // Actor/action/result are filtered client-side; the API only accepts
  // start/end/limit.
  const filtered = useMemo(() => {
    const kw = actorFilter.trim().toLowerCase()
    return logs.filter(
      (l) =>
        (!kw || l.actor.toLowerCase().includes(kw)) &&
        (!actionFilter || l.action === actionFilter) &&
        (!resultFilter || l.result === resultFilter),
    )
  }, [logs, actorFilter, actionFilter, resultFilter])

  const exportCsv = () => {
    const header = '时间,操作人,来源IP,动作,目标类型,目标ID,结果,参数'
    const rows = filtered.map((l) =>
      [
        formatTime(l.timestamp),
        l.actor,
        l.source_ip,
        l.action,
        l.target_type,
        l.target_id,
        l.result,
        l.params,
      ]
        .map(csvCell)
        .join(','),
    )
    const csv = '\ufeff' + header + '\n' + rows.join('\n')
    const a = document.createElement('a')
    a.href = URL.createObjectURL(new Blob([csv], { type: 'text/csv;charset=utf-8' }))
    a.download = `opsx-audit-${dayjs().format('YYYYMMDD-HHmmss')}.csv`
    a.click()
    URL.revokeObjectURL(a.href)
    message.success(`已导出 ${filtered.length} 条审计记录`)
  }

  const columns: TableProps<AuditLogView>['columns'] = [
    {
      title: '时间',
      dataIndex: 'timestamp',
      width: 170,
      render: (v: string) => formatTime(v),
    },
    {
      title: '操作人',
      dataIndex: 'actor',
      width: 120,
      render: (v: string) => <Typography.Text strong>{v || '-'}</Typography.Text>,
    },
    { title: '来源 IP', dataIndex: 'source_ip', width: 140, render: (v: string) => v || '-' },
    {
      title: '动作',
      dataIndex: 'action',
      width: 160,
      render: (v: string) => <Tag color={actionColors[v] ?? 'default'}>{v}</Tag>,
    },
    {
      title: '目标',
      render: (_: unknown, r: AuditLogView) => {
        if (!r.target_type && !r.target_id) return '-'
        return (
          <Space size={4}>
            {r.target_type && <span>{r.target_type}</span>}
            {r.target_id && (
              <Typography.Text
                type="secondary"
                style={{ maxWidth: 220, fontSize: 12 }}
                ellipsis={{ tooltip: r.target_id }}
              >
                {r.target_id}
              </Typography.Text>
            )}
          </Space>
        )
      },
    },
    {
      title: '结果',
      dataIndex: 'result',
      width: 100,
      render: (v: string) => <Tag color={resultColors[v] ?? 'default'}>{v}</Tag>,
    },
    {
      title: '参数',
      dataIndex: 'params',
      render: (v: string) =>
        v ? (
          <Typography.Paragraph
            style={{ marginBottom: 0, fontSize: 12, maxWidth: 320 }}
            ellipsis={{ rows: 1, expandable: true, symbol: '展开' }}
          >
            {v}
          </Typography.Paragraph>
        ) : (
          '-'
        ),
    },
  ]

  const rangePresets: { label: string; value: [Dayjs, Dayjs] }[] = [
    { label: '今天', value: [dayjs().startOf('day'), dayjs()] },
    { label: '近 24 小时', value: [dayjs().subtract(24, 'hour'), dayjs()] },
    { label: '近 7 天', value: [dayjs().subtract(7, 'day'), dayjs()] },
    { label: '近 30 天', value: [dayjs().subtract(30, 'day'), dayjs()] },
  ]

  const verifyMeta = verifiedAt
    ? `最近校验 ${verifiedAt.toLocaleString('zh-CN', { hour12: false })}`
    : '尚未校验'

  return (
    <div>
      <Alert
        style={{ marginBottom: 16 }}
        showIcon
        type={chain ? (chain.valid ? 'success' : 'error') : 'info'}
        message={
          chain ? (chain.valid ? '哈希链完整' : '哈希链损坏') : verifying ? '正在校验哈希链…' : '哈希链尚未校验'
        }
        description={
          <>
            {chain && !chain.valid && chain.error && <div>{chain.error}</div>}
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
              {verifyMeta} · 只读视图，审计记录不可修改或删除
            </Typography.Text>
          </>
        }
        action={
          <Button size="small" loading={verifying} onClick={doVerify}>
            重新校验
          </Button>
        }
      />
      <Space style={{ marginBottom: 16 }} wrap>
        <Input
          allowClear
          placeholder="搜索操作人"
          style={{ width: 200 }}
          value={actorFilter}
          onChange={(e) => setActorFilter(e.target.value)}
        />
        <Select
          allowClear
          placeholder="全部动作"
          style={{ width: 320 }}
          value={actionFilter}
          onChange={setActionFilter}
          options={actionOptions}
        />
        <Select
          allowClear
          placeholder="全部结果"
          style={{ width: 130 }}
          value={resultFilter}
          onChange={setResultFilter}
          options={[
            { value: 'success', label: 'success · 成功' },
            { value: 'failure', label: 'failure · 失败' },
            { value: 'denied', label: 'denied · 拒绝' },
          ]}
        />
        <DatePicker.RangePicker
          showTime
          allowClear
          presets={rangePresets}
          value={range}
          onChange={(dates) => setRange(dates)}
        />
        <Button onClick={refresh}>刷新</Button>
        <Button onClick={exportCsv} disabled={filtered.length === 0}>
          导出 CSV
        </Button>
      </Space>
      <Table
        rowKey="id"
        size="small"
        loading={loading}
        columns={columns}
        dataSource={filtered}
        scroll={{ y: TABLE_SCROLL_Y_TALL }}
        pagination={{
          pageSize: 20,
          showSizeChanger: true,
          showTotal: (total) => `共 ${total} 条`,
        }}
      />
    </div>
  )
}
