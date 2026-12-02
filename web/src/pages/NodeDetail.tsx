import { useCallback, useEffect, useMemo, useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import {
  Alert,
  Breadcrumb,
  Button,
  Card,
  Col,
  Descriptions,
  Empty,
  Popconfirm,
  Progress,
  Row,
  Segmented,
  Space,
  Spin,
  Statistic,
  Table,
  Tabs,
  Tag,
  Timeline,
  Typography,
  message,
} from 'antd'
import type { TableProps } from 'antd'
import ReactECharts from 'echarts-for-react'
import type { EChartsOption } from 'echarts'
import axios from 'axios'
import {
  canOpenTerminal,
  currentUser,
  notifyError,
  deleteNode,
  getNode,
  getNodeFacts,
  getNodeFactsHistory,
  queryMetricsRange,
  type DiskView,
  type FactsView,
  type NicView,
  type NodeDetail as NodeDetailType,
  type RangeQueryResponse,
} from '../api/client'
import AutoRefreshControl, { METRIC_TIME_RANGES } from '../components/AutoRefreshControl'

// Chart point: [unixMillis, value].
type ChartPoint = [number, number]

interface HistoryEntry {
  changed_at: string
  facts: FactsView
}

const DAY_MS = 86_400_000

const subTextStyle: React.CSSProperties = { marginTop: 8, fontSize: 12, color: '#6b7280' }

function formatTime(iso: string | null): string {
  if (!iso) return '-'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return '-'
  return d.toLocaleString('zh-CN', { hour12: false })
}

// relativeTime mirrors the nodes list ("2 分钟前").
function relativeTime(iso: string | null): string {
  if (!iso) return '从未连接'
  const diff = Date.now() - new Date(iso).getTime()
  if (Number.isNaN(diff)) return '-'
  if (diff < 60_000) return '刚刚'
  const minutes = Math.floor(diff / 60_000)
  if (minutes < 60) return `${minutes} 分钟前`
  const hours = Math.floor(minutes / 60)
  if (hours < 24) return `${hours} 小时前`
  return `${Math.floor(hours / 24)} 天前`
}

function sshHost(addr: string): string {
  const raw = addr.trim()
  if (!raw) return ''
  if (raw.startsWith('[')) {
    const end = raw.indexOf(']')
    return end > 1 ? raw.slice(1, end) : ''
  }
  const parts = raw.split(':')
  if (parts.length === 2 && /^\d+$/.test(parts[1] ?? '')) return parts[0] ?? ''
  return raw
}

async function copyText(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text)
      return true
    }
  } catch {
    // Fall through to the legacy path for non-secure pages.
  }
  try {
    const area = document.createElement('textarea')
    area.value = text
    area.style.position = 'fixed'
    area.style.opacity = '0'
    document.body.appendChild(area)
    area.select()
    const ok = document.execCommand('copy')
    document.body.removeChild(area)
    return ok
  } catch {
    return false
  }
}

function formatBytes(n: number): string {
  if (!Number.isFinite(n) || n <= 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB']
  let v = n
  let i = 0
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024
    i += 1
  }
  return `${v >= 100 || i === 0 ? Math.round(v) : v.toFixed(1)} ${units[i]}`
}

// promLabelValue escapes a string for use inside a PromQL label matcher.
function promLabelValue(v: string): string {
  return v.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, '\\n')
}

// matrixPoints flattens the first series of a range query into chart points.
// clampPct rounds and clamps percentage series to [0, 100].
function matrixPoints(res: RangeQueryResponse, clampPct = false): ChartPoint[] {
  const series = res.data.result[0]
  if (!series) return []
  const pts: ChartPoint[] = []
  for (const [t, v] of series.values) {
    let n = Number.parseFloat(v)
    if (Number.isNaN(n)) continue
    if (clampPct) n = Math.round(Math.min(100, Math.max(0, n)) * 10) / 10
    pts.push([t * 1000, n])
  }
  return pts
}

function lastValue(pts: ChartPoint[]): number | null {
  return pts.length > 0 ? pts[pts.length - 1][1] : null
}

// trendOption builds a light-themed percentage line chart (transparent
// background, muted #6b7280 text, series color passed by the caller).
function trendOption(data: ChartPoint[], color: string, name: string): EChartsOption {
  return {
    backgroundColor: 'transparent',
    textStyle: { color: '#6b7280' },
    grid: { left: 48, right: 16, top: 20, bottom: 32 },
    tooltip: {
      trigger: 'axis',
      backgroundColor: '#ffffff',
      borderColor: '#e5e7eb',
      textStyle: { color: '#18181b', fontSize: 12 },
    },
    xAxis: {
      type: 'time',
      axisLine: { lineStyle: { color: '#e5e7eb' } },
      axisLabel: { color: '#6b7280', hideOverlap: true },
      splitLine: { show: false },
    },
    yAxis: {
      type: 'value',
      min: 0,
      max: 100,
      axisLabel: { color: '#6b7280', formatter: '{value}%' },
      splitLine: { lineStyle: { color: '#eef0f3' } },
    },
    series: [
      {
        name,
        type: 'line',
        data,
        showSymbol: false,
        smooth: true,
        lineStyle: { width: 2, color },
        itemStyle: { color },
        areaStyle: { color, opacity: 0.12 },
      },
    ],
  }
}

function CenterSpin() {
  return (
    <div style={{ textAlign: 'center', padding: '64px 0' }}>
      <Spin />
    </div>
  )
}

// ---- 概览 ----

function OverviewTab({
  node,
  facts,
  cpuPoints,
  memPoints,
  loadLatest,
  metricsDisabled,
  rangeIdx,
  onRangeChange,
}: {
  node: NodeDetailType
  facts: FactsView | null
  cpuPoints: ChartPoint[]
  memPoints: ChartPoint[]
  loadLatest: number | null
  metricsDisabled: boolean
  rangeIdx: number
  onRangeChange: (idx: number) => void
}) {
  const rangeLabel = METRIC_TIME_RANGES[rangeIdx]?.label ?? '近 1 小时'
  const cpuLatest = lastValue(cpuPoints)
  const memLatest = lastValue(memPoints)
  const biggestDisk = useMemo(() => {
    if (!facts || facts.disks.length === 0) return null
    return facts.disks.reduce((a, b) => (b.total_bytes > a.total_bytes ? b : a))
  }, [facts])

  const memSubtitle =
    facts && memLatest != null
      ? `${formatBytes((facts.memory_bytes * memLatest) / 100)} / ${formatBytes(facts.memory_bytes)}`
      : facts
        ? `共 ${formatBytes(facts.memory_bytes)}`
        : '等待主机信息上报'

  return (
    <div>
      {metricsDisabled && (
        <Alert
          type="info"
          showIcon
          message="指标存储未启用，CPU / 内存趋势暂不可用。"
          style={{ marginBottom: 16 }}
        />
      )}
      <Row gutter={[16, 16]} style={{ marginBottom: 16 }}>
        <Col xs={24} sm={12} lg={6}>
          <Card>
            <Statistic
              title="CPU 使用率"
              value={cpuLatest ?? '--'}
              precision={1}
              suffix={cpuLatest == null ? '' : '%'}
              valueStyle={{ color: '#5e6ad2', fontSize: 28, fontWeight: 600 }}
            />
            <div style={subTextStyle}>{facts ? `${facts.cpu_cores} 核` : '等待主机信息上报'}</div>
          </Card>
        </Col>
        <Col xs={24} sm={12} lg={6}>
          <Card>
            <Statistic
              title="内存使用率"
              value={memLatest ?? '--'}
              precision={1}
              suffix={memLatest == null ? '' : '%'}
              valueStyle={{ color: '#16a34a', fontSize: 28, fontWeight: 600 }}
            />
            <div style={subTextStyle}>{memSubtitle}</div>
          </Card>
        </Col>
        <Col xs={24} sm={12} lg={6}>
          <Card>
            <Statistic
              title={biggestDisk ? `磁盘 ${biggestDisk.mountpoint}` : '磁盘容量'}
              value={biggestDisk ? formatBytes(biggestDisk.total_bytes) : '--'}
              valueStyle={{ color: '#0891b2', fontSize: 28, fontWeight: 600 }}
            />
            <div style={subTextStyle}>
              {biggestDisk ? `${biggestDisk.device} · ${biggestDisk.fstype}` : '等待主机信息上报'}
            </div>
          </Card>
        </Col>
        <Col xs={24} sm={12} lg={6}>
          <Card>
            <Statistic
              title="负载（1 分钟）"
              value={loadLatest ?? '--'}
              precision={2}
              valueStyle={{ color: '#d97706', fontSize: 28, fontWeight: 600 }}
            />
            <div style={subTextStyle}>1 分钟平均负载</div>
          </Card>
        </Col>
      </Row>

      <div style={{ display: 'flex', justifyContent: 'flex-end', marginBottom: 12 }}>
        <Segmented
          size="small"
          options={METRIC_TIME_RANGES.map((r) => r.label)}
          value={rangeLabel}
          onChange={(v) => {
            const idx = METRIC_TIME_RANGES.findIndex((r) => r.label === v)
            if (idx >= 0) onRangeChange(idx)
          }}
        />
      </div>

      <Row gutter={[16, 16]} style={{ marginBottom: 16 }}>
        <Col xs={24} lg={12}>
          <Card title={`CPU 趋势（${rangeLabel}）`}>
            {cpuPoints.length > 0 ? (
              <ReactECharts
                option={trendOption(cpuPoints, '#5e6ad2', 'CPU 使用率')}
                style={{ height: 260 }}
                notMerge
                lazyUpdate
              />
            ) : (
              <Empty
                description={metricsDisabled ? '指标存储未启用' : '暂无数据'}
                style={{ padding: '48px 0' }}
              />
            )}
          </Card>
        </Col>
        <Col xs={24} lg={12}>
          <Card title={`内存趋势（${rangeLabel}）`}>
            {memPoints.length > 0 ? (
              <ReactECharts
                option={trendOption(memPoints, '#16a34a', '内存使用率')}
                style={{ height: 260 }}
                notMerge
                lazyUpdate
              />
            ) : (
              <Empty
                description={metricsDisabled ? '指标存储未启用' : '暂无数据'}
                style={{ padding: '48px 0' }}
              />
            )}
          </Card>
        </Col>
      </Row>

      <Card title="基本信息">
        <Descriptions
          bordered
          size="small"
          column={{ xs: 1, sm: 2, lg: 3 }}
          items={[
            { key: 'hostname', label: '主机名', children: node.hostname },
            {
              key: 'id',
              label: '节点 ID',
              children: (
                <Typography.Text code style={{ fontSize: 12 }}>
                  {node.id}
                </Typography.Text>
              ),
            },
            {
              key: 'group',
              label: '分组',
              children: node.group ? <Tag color="blue">{node.group}</Tag> : '-',
            },
            { key: 'role', label: '角色', children: node.role || '-' },
            {
              key: 'agent',
              label: 'Agent 版本',
              children: (
                <Space size={4}>
                  <Tag>{node.agent_version || '-'}</Tag>
                  {node.outdated && <Tag color="warning">版本过旧</Tag>}
                </Space>
              ),
            },
            {
              key: 'addr',
              label: '来源 IP',
              children: (
                <Typography.Text code style={{ fontSize: 12 }}>
                  {node.last_addr || '-'}
                </Typography.Text>
              ),
            },
            {
              key: 'lastSeen',
              label: '最近在线',
              children: (
                <Space size={4}>
                  <span>{formatTime(node.last_seen)}</span>
                  <span style={{ fontSize: 12, color: '#6b7280' }}>
                    （{relativeTime(node.last_seen)}）
                  </span>
                </Space>
              ),
            },
            {
              key: 'skew',
              label: '时钟偏差',
              children: (
                <span style={{ color: Math.abs(node.clock_skew_ms) > 1000 ? '#d97706' : undefined }}>
                  {node.clock_skew_ms} ms
                </span>
              ),
            },
            { key: 'created', label: '加入时间', children: formatTime(node.created_at) },
          ]}
        />
      </Card>
    </div>
  )
}

// ---- 主机信息 ----

function FactsTab({ facts, missing }: { facts: FactsView | null; missing: boolean }) {
  if (missing) {
    return <Empty description="尚未上报主机信息" style={{ padding: '64px 0' }} />
  }
  if (!facts) return <CenterSpin />

  const diskColumns: TableProps<DiskView>['columns'] = [
    {
      title: '挂载点',
      dataIndex: 'mountpoint',
      render: (v: string) => (
        <Typography.Text code style={{ fontSize: 12 }}>
          {v}
        </Typography.Text>
      ),
    },
    { title: '设备', dataIndex: 'device' },
    { title: '文件系统', dataIndex: 'fstype' },
    { title: '容量', dataIndex: 'total_bytes', render: (v: number) => formatBytes(v) },
  ]

  const nicColumns: TableProps<NicView>['columns'] = [
    {
      title: '接口',
      dataIndex: 'name',
      render: (v: string) => (
        <Typography.Text code style={{ fontSize: 12 }}>
          {v}
        </Typography.Text>
      ),
    },
    { title: 'MAC 地址', dataIndex: 'mac', render: (v: string) => v || '-' },
    {
      title: '地址',
      dataIndex: 'addrs',
      render: (v: string[] | null) => (v && v.length > 0 ? v.join('、') : '-'),
    },
  ]

  return (
    <div>
      <Card title="系统信息" style={{ marginBottom: 16 }}>
        <Descriptions
          bordered
          size="small"
          column={{ xs: 1, sm: 2, lg: 3 }}
          items={[
            { key: 'os', label: '操作系统', children: facts.os || '-' },
            { key: 'osVersion', label: '系统版本', children: facts.os_version || '-' },
            {
              key: 'kernel',
              label: '内核',
              children: (
                <Typography.Text code style={{ fontSize: 12 }}>
                  {facts.kernel || '-'}
                </Typography.Text>
              ),
            },
            { key: 'arch', label: '架构', children: facts.arch || '-' },
            { key: 'cpu', label: 'CPU 核数', children: facts.cpu_cores },
            { key: 'mem', label: '内存', children: formatBytes(facts.memory_bytes) },
            { key: 'tz', label: '时区', children: facts.timezone || '-' },
            { key: 'docker', label: 'Docker', children: facts.docker_version || '-' },
            { key: 'containerd', label: 'containerd', children: facts.containerd_version || '-' },
            {
              key: 'selinux',
              label: 'SELinux',
              children: facts.selinux ? <Tag>{facts.selinux}</Tag> : '-',
            },
            {
              key: 'firewall',
              label: '防火墙',
              children: facts.firewall ? <Tag>{facts.firewall}</Tag> : '-',
            },
          ]}
        />
      </Card>

      <Card title="磁盘" style={{ marginBottom: 16 }}>
        <Table<DiskView>
          rowKey={(d) => `${d.device}:${d.mountpoint}`}
          size="small"
          columns={diskColumns}
          dataSource={facts.disks}
          pagination={false}
          locale={{ emptyText: '暂无磁盘信息' }}
        />
      </Card>

      <Card title="网卡">
        <Table<NicView>
          rowKey={(n) => `${n.name}:${n.mac}`}
          size="small"
          columns={nicColumns}
          dataSource={facts.nics}
          pagination={false}
          locale={{ emptyText: '暂无网卡信息' }}
        />
      </Card>
    </div>
  )
}

// ---- 证书 ----

function CertTab({ node }: { node: NodeDetailType }) {
  const notAfter = new Date(node.cert_not_after).getTime()
  const createdAt = new Date(node.created_at).getTime()
  const now = Date.now()
  const hasDates = !Number.isNaN(notAfter) && !Number.isNaN(createdAt) && notAfter > createdAt
  const expired = !Number.isNaN(notAfter) && notAfter <= now
  const remainDays = Number.isNaN(notAfter) ? null : Math.max(0, Math.ceil((notAfter - now) / DAY_MS))
  const totalDays = hasDates ? Math.round((notAfter - createdAt) / DAY_MS) : null
  const usedDays = hasDates ? Math.max(0, Math.floor((now - createdAt) / DAY_MS)) : null
  const percent = hasDates
    ? Math.min(100, Math.max(0, ((now - createdAt) / (notAfter - createdAt)) * 100))
    : 0
  const strokeColor =
    remainDays == null
      ? '#5e6ad2'
      : remainDays <= 7
        ? '#dc2626'
        : remainDays <= 30
          ? '#d97706'
          : '#16a34a'

  return (
    <div>
      {expired && (
        <Alert
          type="error"
          showIcon
          message="证书已过期"
          description="节点证书已过期，agent 将无法建立 mTLS 连接，请删除节点后重新加入。"
          style={{ marginBottom: 16 }}
        />
      )}
      {!expired && remainDays != null && remainDays <= 30 && (
        <Alert
          type="warning"
          showIcon
          message={`证书将于 ${remainDays} 天后到期`}
          description="agent 会在到期前 30 天内通过 mTLS 长连提交 CSR 自动续期，无需手动操作。"
          style={{ marginBottom: 16 }}
        />
      )}
      <Card
        title="节点证书"
        extra={<Tag color={expired ? 'error' : 'success'}>{expired ? '已过期' : '有效'}</Tag>}
      >
        <Descriptions
          bordered
          size="small"
          column={{ xs: 1, sm: 2, lg: 3 }}
          items={[
            {
              key: 'serial',
              label: '序列号',
              children: (
                <Typography.Text code copyable={{ text: node.cert_serial }} style={{ fontSize: 12 }}>
                  {node.cert_serial || '-'}
                </Typography.Text>
              ),
            },
            { key: 'created', label: '签发时间', children: formatTime(node.created_at) },
            { key: 'notAfter', label: '过期时间', children: formatTime(node.cert_not_after) },
            {
              key: 'remain',
              label: '剩余天数',
              children: remainDays == null ? '-' : `${remainDays} 天`,
            },
          ]}
        />
        <div style={{ marginTop: 16 }}>
          <div
            style={{
              display: 'flex',
              justifyContent: 'space-between',
              fontSize: 12,
              color: '#6b7280',
              marginBottom: 8,
            }}
          >
            <span>证书生命周期</span>
            <span>{hasDates ? `已使用 ${usedDays} / ${totalDays} 天` : ''}</span>
          </div>
          <Progress percent={Math.round(percent)} strokeColor={strokeColor} trailColor="#e5e7eb" />
        </div>
      </Card>
    </div>
  )
}

// ---- 身份特征 ----

function IdentityTab({ node }: { node: NodeDetailType }) {
  const identity = node.identity
  const macs = identity?.macs ?? []
  const diskSerials = identity?.disk_serials ?? []

  return (
    <div>
      <Alert
        type="info"
        showIcon
        message="身份特征在节点加入时采集，用于识别虚拟机克隆 / 镜像复制。任一特征与登记值不一致时，节点将被标记为「疑似复制」。"
        style={{ marginBottom: 16 }}
      />
      {node.suspected_copy ? (
        <Alert
          type="error"
          showIcon
          message="疑似克隆节点"
          description="当前身份特征与登记值不一致，请核实该节点是否为克隆 / 镜像复制。确认无误后可删除节点并重新加入。"
          style={{ marginBottom: 16 }}
        />
      ) : (
        <Alert
          type="success"
          showIcon
          message="身份特征正常"
          description="当前特征与首次登记一致。"
          style={{ marginBottom: 16 }}
        />
      )}
      <Card title="特征详情">
        <Descriptions
          bordered
          size="small"
          column={{ xs: 1, sm: 2, lg: 3 }}
          items={[
            {
              key: 'machineId',
              label: 'machine-id',
              children: (
                <Typography.Text code style={{ fontSize: 12 }}>
                  {identity?.machine_id || '-'}
                </Typography.Text>
              ),
            },
            { key: 'hostname', label: '登记主机名', children: identity?.hostname || '-' },
            {
              key: 'macs',
              label: '网卡 MAC',
              children:
                macs.length > 0 ? (
                  <Space size={[4, 4]} wrap>
                    {macs.map((mac) => (
                      <Typography.Text key={mac} code style={{ fontSize: 12 }}>
                        {mac}
                      </Typography.Text>
                    ))}
                  </Space>
                ) : (
                  '-'
                ),
            },
            {
              key: 'diskSerials',
              label: '磁盘序列号',
              children:
                diskSerials.length > 0 ? (
                  <Space size={[4, 4]} wrap>
                    {diskSerials.map((s) => (
                      <Typography.Text key={s} code style={{ fontSize: 12 }}>
                        {s}
                      </Typography.Text>
                    ))}
                  </Space>
                ) : (
                  '-'
                ),
            },
          ]}
        />
      </Card>
    </div>
  )
}

// ---- 变更历史 ----

// Scalar facts fields compared between consecutive snapshots.
type ScalarKey =
  | 'hostname'
  | 'os'
  | 'os_version'
  | 'kernel'
  | 'arch'
  | 'cpu_cores'
  | 'memory_bytes'
  | 'timezone'
  | 'docker_version'
  | 'containerd_version'
  | 'selinux'
  | 'firewall'

const SCALAR_FIELDS: { key: ScalarKey; label: string }[] = [
  { key: 'hostname', label: '主机名' },
  { key: 'os', label: '操作系统' },
  { key: 'os_version', label: '系统版本' },
  { key: 'kernel', label: '内核' },
  { key: 'arch', label: '架构' },
  { key: 'cpu_cores', label: 'CPU 核数' },
  { key: 'memory_bytes', label: '内存' },
  { key: 'timezone', label: '时区' },
  { key: 'docker_version', label: 'Docker' },
  { key: 'containerd_version', label: 'containerd' },
  { key: 'selinux', label: 'SELinux' },
  { key: 'firewall', label: '防火墙' },
]

function scalarText(key: ScalarKey, v: string | number): string {
  if (key === 'memory_bytes') return formatBytes(Number(v))
  const s = String(v)
  return s === '' ? '—' : s
}

function HistoryTab({ history }: { history: HistoryEntry[] | null }) {
  const items = useMemo(() => {
    if (!history) return []
    // History is newest first; compare each snapshot with the next (older) one.
    return history.map((entry, i) => {
      const older = history[i + 1]?.facts
      const changes: string[] = []
      if (older) {
        for (const f of SCALAR_FIELDS) {
          const a = older[f.key]
          const b = entry.facts[f.key]
          if (String(a) !== String(b)) {
            changes.push(`${f.label}：${scalarText(f.key, a)} → ${scalarText(f.key, b)}`)
          }
        }
        if (older.disks.length !== entry.facts.disks.length) {
          changes.push(`磁盘数量：${older.disks.length} → ${entry.facts.disks.length}`)
        }
        if (older.nics.length !== entry.facts.nics.length) {
          changes.push(`网卡数量：${older.nics.length} → ${entry.facts.nics.length}`)
        }
      }
      return {
        color: older ? 'blue' : 'green',
        children: (
          <div>
            <Space size={8} wrap>
              <Typography.Text strong>{older ? '主机信息变更' : '首次上报主机信息'}</Typography.Text>
              <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                {formatTime(entry.changed_at)}
              </Typography.Text>
            </Space>
            {older ? (
              changes.length > 0 ? (
                <ul style={{ margin: '4px 0 0', paddingLeft: 20, fontSize: 12, color: '#6b7280' }}>
                  {changes.map((c) => (
                    <li key={c}>{c}</li>
                  ))}
                </ul>
              ) : (
                <div style={{ fontSize: 12, color: '#6b7280' }}>主机信息快照</div>
              )
            ) : (
              <div style={{ fontSize: 12, color: '#6b7280' }}>
                {entry.facts.hostname} · {entry.facts.os} {entry.facts.os_version} ·{' '}
                {entry.facts.arch} · {entry.facts.cpu_cores} 核 · {formatBytes(entry.facts.memory_bytes)}
              </div>
            )}
          </div>
        ),
      }
    })
  }, [history])

  if (!history) return <CenterSpin />
  if (history.length === 0) {
    return <Empty description="暂无变更记录" style={{ padding: '64px 0' }} />
  }
  return (
    <Card title={`变更历史 · 共 ${history.length} 条`}>
      <Timeline items={items} />
    </Card>
  )
}

// ---- 页面 ----

export default function NodeDetail() {
  const { id } = useParams<{ id: string }>()
  const navigate = useNavigate()
  const [messageApi, contextHolder] = message.useMessage()

  const [node, setNode] = useState<NodeDetailType | null>(null)
  const [facts, setFacts] = useState<FactsView | null>(null)
  const [factsMissing, setFactsMissing] = useState(false)
  const [history, setHistory] = useState<HistoryEntry[] | null>(null)
  const [cpuPoints, setCpuPoints] = useState<ChartPoint[]>([])
  const [memPoints, setMemPoints] = useState<ChartPoint[]>([])
  const [loadLatest, setLoadLatest] = useState<number | null>(null)
  const [metricsDisabled, setMetricsDisabled] = useState(false)
  const [rangeIdx, setRangeIdx] = useState(2)
  const [updatedAt, setUpdatedAt] = useState<Date | null>(null)
  const [loading, setLoading] = useState(true)
  const [refreshing, setRefreshing] = useState(false)
  const [loadFailed, setLoadFailed] = useState(false)
  const [deleting, setDeleting] = useState(false)
  const [role, setRole] = useState('')

  useEffect(() => {
    currentUser()
      .then((res) => setRole(res.data.role ?? ''))
      .catch(() => setRole(''))
  }, [])

  const loadAll = useCallback(
    async (quiet = false) => {
      if (!id) return
      if (!quiet) {
        setRefreshing(true)
        setLoadFailed(false)
      }

      let detail: NodeDetailType
      try {
        const res = await getNode(id)
        detail = res.data
      } catch (err) {
        if (!quiet) {
          notifyError(messageApi, err, '加载节点详情失败')
          setLoadFailed(true)
          setRefreshing(false)
        }
        setLoading(false)
        return
      }
      setNode(detail)
      setLoading(false)

      const range = METRIC_TIME_RANGES[rangeIdx] ?? METRIC_TIME_RANGES[2]
      const end = new Date()
      const start = new Date(end.getTime() - range.seconds * 1000)
      const startISO = start.toISOString()
      const endISO = end.toISOString()
      const sel = `{node_id="${promLabelValue(id)}"}`
      // Same series as the dashboard, scoped to this node via the node_id label.
      const cpuQuery = `100 - avg(cpu_usage_idle${sel})`
      const memQuery = `100 * (1 - sum(mem_available_bytes${sel}) / sum(mem_total_bytes${sel}))`
      const loadQuery = `load1${sel}`

      const [factsRes, historyRes, cpuRes, memRes, loadRes] = await Promise.allSettled([
        getNodeFacts(id),
        getNodeFactsHistory(id),
        queryMetricsRange(cpuQuery, startISO, endISO, range.step),
        queryMetricsRange(memQuery, startISO, endISO, range.step),
        queryMetricsRange(loadQuery, startISO, endISO, range.step),
      ])

      if (factsRes.status === 'fulfilled') {
        setFacts(factsRes.value.data)
        setFactsMissing(false)
      } else if (axios.isAxiosError(factsRes.reason) && factsRes.reason.response?.status === 404) {
        setFacts(null)
        setFactsMissing(true)
      } else if (!quiet) {
        notifyError(messageApi, factsRes.reason, '加载主机信息失败')
      }

      if (historyRes.status === 'fulfilled') {
        setHistory(historyRes.value.data.history ?? [])
      } else if (!quiet) {
        setHistory([])
        notifyError(messageApi, historyRes.reason, '加载变更历史失败')
      }

      const metricResults = [cpuRes, memRes, loadRes]
      const is501 = (r: PromiseSettledResult<unknown>) =>
        r.status === 'rejected' && axios.isAxiosError(r.reason) && r.reason.response?.status === 501
      setMetricsDisabled(metricResults.every(is501))
      if (cpuRes.status === 'fulfilled') setCpuPoints(matrixPoints(cpuRes.value.data, true))
      if (memRes.status === 'fulfilled') setMemPoints(matrixPoints(memRes.value.data, true))
      if (loadRes.status === 'fulfilled') setLoadLatest(lastValue(matrixPoints(loadRes.value.data)))
      const firstErr = metricResults.find((r) => r.status === 'rejected' && !is501(r))
      if (!quiet && firstErr && firstErr.status === 'rejected') {
        notifyError(messageApi, firstErr.reason, '加载监控指标失败')
      }
      setUpdatedAt(new Date())
      if (!quiet) setRefreshing(false)
    },
    [id, messageApi, rangeIdx],
  )

  useEffect(() => {
    void loadAll(false)
  }, [loadAll])

  const handleDelete = async () => {
    if (!id) return
    setDeleting(true)
    try {
      await deleteNode(id)
      messageApi.success('节点已删除，证书已吊销')
      navigate('/nodes')
    } catch (err) {
      notifyError(messageApi, err, '删除节点失败')
    } finally {
      setDeleting(false)
    }
  }

  if (!id) {
    return <Empty description="缺少节点 ID" style={{ padding: '64px 0' }} />
  }
  if (loading && !node) {
    return (
      <div style={{ textAlign: 'center', padding: '80px 0' }}>
        <Spin size="large" />
      </div>
    )
  }
  if (loadFailed || !node) {
    return (
      <Empty description="节点不存在或加载失败" style={{ padding: '64px 0' }}>
        <Button onClick={() => navigate('/nodes')}>返回服务器列表</Button>
      </Empty>
    )
  }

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
          <Breadcrumb
            style={{ marginBottom: 8 }}
            items={[{ title: <Link to="/nodes">服务器</Link> }, { title: node.hostname }]}
          />
          <Space size={8} wrap>
            <h1 style={{ margin: 0, fontSize: 20, fontWeight: 600 }}>{node.hostname}</h1>
            <Tag color={node.status === 'online' ? 'success' : node.status === 'stopped' ? 'warning' : 'default'}>
              {node.status === 'online' ? '在线' : node.status === 'stopped' ? '已停止' : '离线'}
            </Tag>
            {node.group && <Tag color="blue">{node.group}</Tag>}
            {node.outdated && <Tag color="warning">版本过旧</Tag>}
            {node.suspected_copy && <Tag color="error">疑似克隆</Tag>}
          </Space>
          <div style={{ marginTop: 4, fontSize: 12, color: '#6b7280', fontFamily: 'monospace' }}>
            {node.id} · {node.last_addr || '-'} · agent {node.agent_version || '-'}
          </div>
          <div style={{ marginTop: 6, fontSize: 12, color: '#6b7280' }}>
            Agent 失联或平台不可用时，用内网或堡垒机直连。平台不保存主机私钥。
          </div>
        </div>
        <Space wrap>
          <AutoRefreshControl
            onRefresh={loadAll}
            loading={refreshing}
            updatedAt={updatedAt}
            storageKey="opsx.refresh.node_detail"
            defaultIntervalMs={15_000}
          />
          <Button onClick={() => navigate(`/logs?node_id=${encodeURIComponent(node.id)}`)}>查看日志</Button>
          {canOpenTerminal(role) && (
            <>
              <Button onClick={() => navigate(`/terminal?node_id=${encodeURIComponent(node.id)}`)}>
                打开终端
              </Button>
              <Button onClick={() => navigate(`/port-forwards?node_id=${encodeURIComponent(node.id)}`)}>
                端口转发
              </Button>
            </>
          )}
          <Button onClick={() => navigate('/baseline')}>应用基线</Button>
          <Button
            disabled={!sshHost(node.last_addr || '')}
            onClick={() => {
              const host = sshHost(node.last_addr || '')
              if (!host) return
              void copyText(`ssh root@${host}`).then((ok) => {
                if (ok) messageApi.success('已复制 ssh root@' + host + '，用户名不是 root 时请自行替换')
                else messageApi.error('复制失败，请手动复制')
              })
            }}
          >
            复制应急 SSH
          </Button>
          <Popconfirm
            title="删除节点"
            description="删除后将立即吊销该节点 ID 的旧证书并断开连接；如需再次纳管该主机，使用新令牌或 SSH 引导重新加入即可。确定删除？"
            okText="删除"
            okButtonProps={{ danger: true, loading: deleting }}
            cancelText="取消"
            onConfirm={() => void handleDelete()}
          >
            <Button danger loading={deleting}>
              删除节点
            </Button>
          </Popconfirm>
        </Space>
      </div>

      <Tabs
        defaultActiveKey="overview"
        items={[
          {
            key: 'overview',
            label: '概览',
            children: (
              <OverviewTab
                node={node}
                facts={facts}
                cpuPoints={cpuPoints}
                memPoints={memPoints}
                loadLatest={loadLatest}
                metricsDisabled={metricsDisabled}
                rangeIdx={rangeIdx}
                onRangeChange={setRangeIdx}
              />
            ),
          },
          {
            key: 'facts',
            label: '主机信息',
            children: <FactsTab facts={facts} missing={factsMissing} />,
          },
          { key: 'cert', label: '证书', children: <CertTab node={node} /> },
          { key: 'identity', label: '身份特征', children: <IdentityTab node={node} /> },
          { key: 'history', label: '变更历史', children: <HistoryTab history={history} /> },
        ]}
      />
    </div>
  )
}
