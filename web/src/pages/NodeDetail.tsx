import { useCallback, useEffect, useMemo, useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import {
  Alert,
  Breadcrumb,
  Button,
  Card,
  Checkbox,
  Col,
  Collapse,
  Descriptions,
  Empty,
  Form,
  Input,
  InputNumber,
  Modal,
  Popconfirm,
  Progress,
  Radio,
  Row,
  Segmented,
  Space,
  Spin,
  Statistic,
  Switch,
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
  deleteNode,
  getNode,
  getNodeFacts,
  getNodeFactsHistory,
  getSettings,
  installNodeAgent,
  listNodeInstalledApps,
  notifyError,
  queryMetricsRange,
  submitDeploymentAction,
  syncDeploymentStatus,
  testSSHNode,
  uninstallNodeAgent,
  updateSSHNode,
  type DeploymentLifecycleAction,
  type DiskView,
  type FactsView,
  type InstallNodeAgentRequest,
  type NicView,
  type NodeDetail as NodeDetailType,
  type NodeInstalledAppView,
  type RangeQueryResponse,
  type SSHOneShotCredentials,
  type UpsertSSHNodeRequest,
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

const INSTALLED_APP_STATUS: Record<string, { label: string; color: string }> = {
  running: { label: '运行中', color: 'success' },
  stopped: { label: '已停止', color: 'default' },
  deploying: { label: '部署中', color: 'processing' },
  pushed: { label: '已推送包', color: 'cyan' },
  failed: { label: '失败', color: 'error' },
  rolled_back: { label: '已回滚', color: 'warning' },
  unknown: { label: '待核实', color: 'warning' },
  pending: { label: '等待中', color: 'default' },
}

function OverviewTab({
  node,
  facts,
  installedApps,
  appActionBusy,
  cpuPoints,
  memPoints,
  loadLatest,
  metricsDisabled,
  rangeIdx,
  onRangeChange,
  onGoCatalog,
  onGoInstances,
  onAppAction,
  onAppSync,
}: {
  node: NodeDetailType
  facts: FactsView | null
  installedApps: NodeInstalledAppView[]
  appActionBusy: boolean
  cpuPoints: ChartPoint[]
  memPoints: ChartPoint[]
  loadLatest: number | null
  metricsDisabled: boolean
  rangeIdx: number
  onRangeChange: (idx: number) => void
  onGoCatalog: () => void
  onGoInstances: () => void
  onAppAction: (app: NodeInstalledAppView, action: DeploymentLifecycleAction, removeVolumes?: boolean) => void
  onAppSync: (app: NodeInstalledAppView) => void
}) {
  const [purgeOnUninstall, setPurgeOnUninstall] = useState(false)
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
      {node.access_mode === 'ssh' && (
        <Alert
          type="info"
          showIcon
          message="当前主机处于 SSH 无 Agent 模式，实时监控指标与趋势图仅在安装常驻监控 Agent 后可用。"
          style={{ marginBottom: 16 }}
        />
      )}
      {metricsDisabled && node.access_mode !== 'ssh' && (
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
              valueStyle={{ color: '#2563eb', fontSize: 28, fontWeight: 600 }}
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
                option={trendOption(cpuPoints, '#2563eb', 'CPU 使用率')}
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
            {
              key: 'accessMode',
              label: '接入方式',
              children:
                node.access_mode === 'ssh' ? (
                  <Tag color="blue">SSH 无 Agent</Tag>
                ) : (
                  <Tag color="green">常驻 Agent</Tag>
                ),
            },
            { key: 'role', label: '角色', children: node.role || '-' },
            {
              key: 'agent',
              label: 'Agent 版本',
              children:
                node.access_mode === 'ssh' ? (
                  '-'
                ) : (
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

      <Card
        title={`已安装应用（${installedApps.length}）`}
        style={{ marginTop: 16 }}
        extra={
          <Space size={8}>
            <Button size="small" onClick={onGoInstances}>
              应用实例
            </Button>
            <Button size="small" type="primary" onClick={onGoCatalog}>
              前往应用商店
            </Button>
          </Space>
        }
      >
        {installedApps.length === 0 ? (
          <Empty
            image={Empty.PRESENTED_IMAGE_SIMPLE}
            description="该主机尚未通过应用商店安装或推送任何应用"
          />
        ) : (
          <Table<NodeInstalledAppView>
            size="small"
            rowKey={(r) => `${r.deployment_id}-${r.instance}`}
            pagination={false}
            dataSource={installedApps}
            scroll={{ x: 960 }}
            columns={[
              {
                title: '应用',
                key: 'app',
                width: 180,
                render: (_, r) => (
                  <div>
                    <Typography.Text strong>{r.app_name || r.package_id}</Typography.Text>
                    <div style={{ fontSize: 11, color: '#71717a', fontFamily: 'monospace' }}>
                      {r.package_id}
                    </div>
                  </div>
                ),
              },
              {
                title: '实例名',
                dataIndex: 'instance',
                width: 140,
                render: (v: string) => <Typography.Text code style={{ fontSize: 12 }}>{v}</Typography.Text>,
              },
              {
                title: '已装版本',
                key: 'version',
                width: 150,
                render: (_, r) => (
                  <Space size={4} wrap>
                    <Tag color="blue" style={{ margin: 0 }}>
                      v{r.current_version || '-'}
                    </Tag>
                    {r.pending_version && (
                      <Tag color="gold" style={{ margin: 0 }}>
                        待装 v{r.pending_version}
                      </Tag>
                    )}
                    {r.previous_version && (
                      <Typography.Text type="secondary" style={{ fontSize: 11 }}>
                        ← v{r.previous_version}
                      </Typography.Text>
                    )}
                  </Space>
                ),
              },
              {
                title: '运行方式',
                dataIndex: 'runtime',
                width: 100,
                render: (rt: string) => (
                  <Tag color={rt === 'compose' ? 'geekblue' : 'default'} style={{ margin: 0 }}>
                    {rt === 'compose' ? 'Docker' : rt || '-'}
                  </Tag>
                ),
              },
              {
                title: '状态',
                dataIndex: 'status',
                width: 100,
                render: (st: string) => {
                  const meta = INSTALLED_APP_STATUS[st] ?? { label: st || '-', color: 'default' }
                  return (
                    <Tag color={meta.color} style={{ margin: 0 }}>
                      {meta.label}
                    </Tag>
                  )
                },
              },
              {
                title: '部署目录',
                dataIndex: 'release_dir',
                ellipsis: true,
                render: (dir?: string) =>
                  dir ? (
                    <Typography.Text code style={{ fontSize: 12 }}>
                      {dir}
                    </Typography.Text>
                  ) : (
                    '-'
                  ),
              },
              {
                title: '最近更新',
                dataIndex: 'updated_at',
                width: 160,
                render: (v: string) => (
                  <span style={{ fontSize: 12, color: '#52525b' }}>{formatTime(v)}</span>
                ),
              },
              {
                title: '操作',
                key: 'actions',
                width: 220,
                render: (_, r) => (
                  <Space size={4} wrap>
                    {node.access_mode === 'ssh' && (
                      <Button
                        type="link"
                        size="small"
                        style={{ paddingInline: 4 }}
                        loading={appActionBusy}
                        onClick={() => onAppSync(r)}
                      >
                        探测
                      </Button>
                    )}
                    <Button
                      type="link"
                      size="small"
                      style={{ paddingInline: 4 }}
                      loading={appActionBusy}
                      onClick={() => onAppAction(r, r.status === 'stopped' ? 'start' : 'restart')}
                    >
                      {r.status === 'stopped' ? '启动' : '重启'}
                    </Button>
                    <Button
                      type="link"
                      size="small"
                      style={{ paddingInline: 4 }}
                      loading={appActionBusy}
                      onClick={() => onAppAction(r, 'stop')}
                    >
                      停止
                    </Button>
                    <Popconfirm
                      title={`卸载 ${r.instance}？`}
                      description={
                        <Space direction="vertical" size={6}>
                          <span>将在该主机停止并移除该应用容器。</span>
                          <Checkbox
                            checked={purgeOnUninstall}
                            onChange={(e) => setPurgeOnUninstall(e.target.checked)}
                          >
                            同时删除数据卷和目录
                          </Checkbox>
                        </Space>
                      }
                      okText="确认卸载"
                      okButtonProps={{ danger: true, loading: appActionBusy }}
                      cancelText="取消"
                      onOpenChange={(open) => {
                        if (open) setPurgeOnUninstall(false)
                      }}
                      onConfirm={() => onAppAction(r, 'uninstall', purgeOnUninstall)}
                    >
                      <Button type="link" size="small" danger style={{ paddingInline: 4 }}>
                        卸载
                      </Button>
                    </Popconfirm>
                  </Space>
                ),
              },
            ]}
          />
        )}
      </Card>

      {node.ssh?.host && (
        <Card title="SSH 连接配置" style={{ marginTop: 16 }}>
          <Descriptions
            bordered
            size="small"
            column={{ xs: 1, sm: 2, lg: 3 }}
            items={[
              {
                key: 'sshEndpoint',
                label: 'SSH 地址',
                children: (
                  <Typography.Text code style={{ fontSize: 12 }}>
                    {node.ssh.host}:{node.ssh.port || 22}
                  </Typography.Text>
                ),
              },
              { key: 'sshUser', label: '用户名', children: node.ssh.user || '-' },
              {
                key: 'sshAuth',
                label: '认证方式',
                children: node.ssh.auth_type === 'password' ? '密码' : 'SSH 私钥',
              },
              {
                key: 'sshCred',
                label: '凭据模式',
                children:
                  node.ssh.credential_mode === 'stored' ? (
                    <Tag color={node.ssh.has_credential ? 'green' : 'warning'}>
                      {node.ssh.has_credential ? '加密托管（已保存）' : '加密托管（未保存）'}
                    </Tag>
                  ) : (
                    <Tag>临时输入（不落盘）</Tag>
                  ),
              },
              {
                key: 'deployRoot',
                label: '部署根目录',
                children: (
                  <Typography.Text code style={{ fontSize: 12 }}>
                    {node.ssh.deploy_root || '/opt/apps'}
                  </Typography.Text>
                ),
              },
              {
                key: 'hostKeyFp',
                label: '主机指纹',
                children: node.ssh.host_key_fp ? (
                  <Typography.Text code style={{ fontSize: 12 }}>
                    {node.ssh.host_key_fp}
                  </Typography.Text>
                ) : (
                  '首次连接时自动记录'
                ),
              },
              ...(node.ssh.jump_host
                ? [
                    {
                      key: 'jumpHost',
                      label: '跳板机（Bastion）',
                      children: (
                        <Typography.Text code style={{ fontSize: 12 }}>
                          {node.ssh.jump_user || node.ssh.user}@{node.ssh.jump_host}:{node.ssh.jump_port || 22}
                        </Typography.Text>
                      ),
                    },
                  ]
                : []),
            ]}
          />
        </Card>
      )}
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
  if (!node.cert_serial) {
    return (
      <Empty
        description={
          node.access_mode === 'ssh'
            ? '当前主机处于 SSH 无 Agent 模式，尚未签发 mTLS 节点证书'
            : '当前节点无有效证书记录'
        }
        style={{ padding: '64px 0' }}
      />
    )
  }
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
      ? '#2563eb'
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

interface EditSSHFormValues {
  host: string
  port: number
  user: string
  auth_type: 'key' | 'password'
  credential_mode: 'stored' | 'ephemeral'
  password?: string
  private_key_pem?: string
  passphrase?: string
  deploy_root: string
  host_key_fp?: string
  jump_host?: string
  jump_port?: number
  jump_user?: string
  jump_auth_type?: 'key' | 'password'
  jump_password?: string
  jump_private_key_pem?: string
  jump_passphrase?: string
  jump_host_key_fp?: string
}

interface OneShotTestFormValues {
  auth_type: 'key' | 'password'
  password?: string
  private_key_pem?: string
  passphrase?: string
  jump_password?: string
  jump_private_key_pem?: string
  jump_passphrase?: string
}

interface InstallAgentFormValues {
  use_reverse_tunnel: boolean
  server_url?: string
  remote_bind_port?: number
  enable_port_forward: boolean
  enable_manage: boolean
  auth_type: 'key' | 'password'
  password?: string
  private_key_pem?: string
  passphrase?: string
}

export default function NodeDetail() {
  const { id } = useParams<{ id: string }>()
  const navigate = useNavigate()
  const [messageApi, contextHolder] = message.useMessage()
  const [sshForm] = Form.useForm<EditSSHFormValues>()
  const [testCredForm] = Form.useForm<OneShotTestFormValues>()
  const [installForm] = Form.useForm<InstallAgentFormValues>()

  const [node, setNode] = useState<NodeDetailType | null>(null)
  const [facts, setFacts] = useState<FactsView | null>(null)
  const [factsMissing, setFactsMissing] = useState(false)
  const [installedApps, setInstalledApps] = useState<NodeInstalledAppView[]>([])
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
  const [allowedAccessModes, setAllowedAccessModes] = useState<string[]>(['ssh', 'agent'])

  // SSH edit modal
  const [sshModalOpen, setSshModalOpen] = useState(false)
  const [sshSaving, setSshSaving] = useState(false)

  // SSH connectivity test & ephemeral app action prompt
  const [testingSSH, setTestingSSH] = useState(false)
  const [testCredOpen, setTestCredOpen] = useState(false)
  const [appActionBusy, setAppActionBusy] = useState(false)
  const [pendingAppOp, setPendingAppOp] = useState<{
    title: string
    exec: (creds?: SSHOneShotCredentials) => Promise<void>
  } | null>(null)

  // Install monitoring Agent modal
  const [installModalOpen, setInstallModalOpen] = useState(false)
  const [installingAgent, setInstallingAgent] = useState(false)

  // Remote uninstall Agent modal
  const [uninstallModalOpen, setUninstallModalOpen] = useState(false)
  const [uninstallPurge, setUninstallPurge] = useState(false)
  const [uninstallDeleteNode, setUninstallDeleteNode] = useState(false)
  const [uninstallingAgent, setUninstallingAgent] = useState(false)

  const sshAuthType = Form.useWatch('auth_type', sshForm) ?? 'key'
  const sshCredMode = Form.useWatch('credential_mode', sshForm) ?? 'stored'
  const testCredAuthType = Form.useWatch('auth_type', testCredForm) ?? 'key'
  const installUseTunnel = Form.useWatch('use_reverse_tunnel', installForm) ?? false
  const installAuthType = Form.useWatch('auth_type', installForm) ?? 'key'

  const sshAllowed = allowedAccessModes.includes('ssh')
  const agentAllowed = allowedAccessModes.includes('agent')

  useEffect(() => {
    currentUser()
      .then((res) => setRole(res.data.role ?? ''))
      .catch(() => setRole(''))
    getSettings()
      .then((res) => {
        const raw = res.data.settings?.allowed_access_modes ?? res.data.defaults?.allowed_access_modes
        if (!raw) return
        const modes = raw
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean)
        if (modes.length > 0) setAllowedAccessModes(modes)
      })
      .catch(() => {
        // Keep defaults if settings cannot be read.
      })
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

      const [factsRes, historyRes, installedRes, cpuRes, memRes, loadRes] = await Promise.allSettled([
        getNodeFacts(id),
        getNodeFactsHistory(id),
        listNodeInstalledApps(id),
        queryMetricsRange(cpuQuery, startISO, endISO, range.step),
        queryMetricsRange(memQuery, startISO, endISO, range.step),
        queryMetricsRange(loadQuery, startISO, endISO, range.step),
      ])

      if (installedRes.status === 'fulfilled') {
        setInstalledApps(installedRes.value.data.apps ?? [])
      } else if (!quiet) {
        setInstalledApps([])
      }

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

  const openEditSSH = () => {
    if (!node) return
    sshForm.resetFields()
    sshForm.setFieldsValue({
      host: node.ssh?.host || sshHost(node.last_addr || ''),
      port: node.ssh?.port || 22,
      user: node.ssh?.user || 'root',
      auth_type: node.ssh?.auth_type || 'key',
      credential_mode: node.ssh?.credential_mode || 'ephemeral',
      password: '',
      private_key_pem: '',
      passphrase: '',
      deploy_root: node.ssh?.deploy_root || '/opt/apps',
      host_key_fp: node.ssh?.host_key_fp || '',
      jump_host: node.ssh?.jump_host || '',
      jump_port: node.ssh?.jump_port || 22,
      jump_user: node.ssh?.jump_user || '',
      jump_auth_type: node.ssh?.jump_auth_type || 'key',
      jump_password: '',
      jump_private_key_pem: '',
      jump_passphrase: '',
      jump_host_key_fp: node.ssh?.jump_host_key_fp || '',
    })
    setSshModalOpen(true)
  }

  const handleSaveSSH = async () => {
    if (!node) return
    let values: EditSSHFormValues
    try {
      values = await sshForm.validateFields()
    } catch {
      return
    }
    const jumpHost = values.jump_host?.trim() || ''
    const payload: UpsertSSHNodeRequest = {
      host: values.host.trim(),
      port: values.port || 22,
      user: values.user.trim(),
      auth_type: values.auth_type,
      credential_mode: values.credential_mode,
      deploy_root: (values.deploy_root || '/opt/apps').trim(),
      host_key_fp: values.host_key_fp?.trim() || undefined,
      jump_host: jumpHost,
      ...(jumpHost
        ? {
            jump_port: values.jump_port || 22,
            jump_user: values.jump_user?.trim() || undefined,
            jump_auth_type: values.jump_auth_type || values.auth_type,
            jump_host_key_fp: values.jump_host_key_fp?.trim() || undefined,
          }
        : {}),
    }
    if (values.credential_mode === 'stored') {
      if (values.auth_type === 'password' && values.password) {
        payload.password = values.password
      }
      if (values.auth_type === 'key' && values.private_key_pem?.trim()) {
        payload.private_key_pem = values.private_key_pem.trim()
        if (values.passphrase) payload.passphrase = values.passphrase
      }
      if (jumpHost) {
        if (values.jump_password) payload.jump_password = values.jump_password
        if (values.jump_private_key_pem?.trim()) {
          payload.jump_private_key_pem = values.jump_private_key_pem.trim()
          if (values.jump_passphrase) payload.jump_passphrase = values.jump_passphrase
        }
      }
    }
    setSshSaving(true)
    try {
      await updateSSHNode(node.id, payload)
      messageApi.success('SSH 配置已保存')
      setSshModalOpen(false)
      void loadAll(false)
    } catch (err) {
      notifyError(messageApi, err, '更新 SSH 配置失败')
    } finally {
      setSshSaving(false)
    }
  }

  const runTestSSH = async (creds?: SSHOneShotCredentials) => {
    if (!node) return
    setTestingSSH(true)
    try {
      const res = await testSSHNode(node.id, creds)
      if (res.data.ok) {
        const archText = [res.data.os, res.data.arch].filter(Boolean).join('/') || '未知架构'
        const dockerText = res.data.docker_version ? `Docker ${res.data.docker_version}` : '未检测到 Docker'
        messageApi.success(`连通正常：${archText} · ${dockerText}`)
      } else {
        messageApi.error(res.data.message || 'SSH 连通性测试失败')
      }
      void loadAll(true)
    } catch (err) {
      notifyError(messageApi, err, 'SSH 连通性测试失败')
    } finally {
      setTestingSSH(false)
    }
  }

  const handleClickTestSSH = () => {
    if (!node) return
    if (node.ssh?.credential_mode === 'stored' && node.ssh?.has_credential) {
      void runTestSSH()
      return
    }
    setPendingAppOp(null)
    testCredForm.resetFields()
    testCredForm.setFieldsValue({
      auth_type: node.ssh?.auth_type || 'key',
      password: '',
      private_key_pem: '',
      passphrase: '',
    })
    setTestCredOpen(true)
  }

  const runNodeAppOpWithCreds = (
    title: string,
    exec: (creds?: SSHOneShotCredentials) => Promise<void>,
  ) => {
    if (!node) return
    const needsOneShot =
      node.access_mode === 'ssh' &&
      (node.ssh?.credential_mode === 'ephemeral' || !node.ssh?.has_credential)
    if (!needsOneShot) {
      void exec()
      return
    }
    setPendingAppOp({ title, exec })
    testCredForm.resetFields()
    testCredForm.setFieldsValue({
      auth_type: node.ssh?.auth_type || 'key',
      password: '',
      private_key_pem: '',
      passphrase: '',
    })
    setTestCredOpen(true)
  }

  const handleAppAction = (
    app: NodeInstalledAppView,
    action: DeploymentLifecycleAction,
    removeVolumes = false,
  ) => {
    if (!node) return
    const labels: Record<DeploymentLifecycleAction, string> = {
      start: '启动',
      stop: '停止',
      restart: '重启',
      uninstall: '卸载',
    }
    runNodeAppOpWithCreds(`${labels[action]}应用 · ${app.instance}`, async (creds) => {
      setAppActionBusy(true)
      try {
        const res = await submitDeploymentAction(app.deployment_id, {
          action,
          node_ids: [node.id],
          remove_volumes: removeVolumes,
          ...(creds ? { ssh_credentials: { [node.id]: creds } } : {}),
        })
        if (res.pending) {
          messageApi.info('卸载待审批，等待另一位有权限的人批准后，请再次确认卸载')
          return
        }
        const result = res.results.length === 1 ? res.results[0] : undefined
        const title = `${app.instance} ${labels[action]}`
        if (result?.outcome === 'submitted' && result.task_id) {
          messageApi.info(<Link to={`/tasks?task_id=${encodeURIComponent(result.task_id)}`}>{title}已提交，查看任务</Link>, 8)
        } else if (result?.outcome === 'succeeded') {
          messageApi.success(`${title}成功`)
        } else {
          messageApi.warning(`${title}${result?.outcome === 'failed' ? '失败' : '结果未知'}，请核查任务和实例状态`)
        }
        await loadAll(true)
      } catch (err) {
        if (axios.isAxiosError(err) && err.response && err.response.status < 500) {
          notifyError(messageApi, err, `${labels[action]}请求被拒绝`)
        } else {
          messageApi.warning(`${labels[action]}结果未知，请核查任务和实例状态`)
        }
      } finally {
        setAppActionBusy(false)
      }
    })
  }

  const handleAppSync = (app: NodeInstalledAppView) => {
    if (!node) return
    runNodeAppOpWithCreds(`探测应用状态 · ${app.instance}`, async (creds) => {
      setAppActionBusy(true)
      try {
        const res = await syncDeploymentStatus(app.deployment_id, {
          node_ids: [node.id],
          ...(creds ? { ssh_credentials: { [node.id]: creds } } : {}),
        })
        const errItem = (res.data.results ?? []).find((r) => r.error)
        if (errItem?.error) {
          messageApi.error(`探测失败：${errItem.error}`)
        } else {
          messageApi.success(`已同步 ${app.instance} 运行状态`)
        }
        await loadAll(true)
      } catch (err) {
        notifyError(messageApi, err, '探测应用状态失败')
      } finally {
        setAppActionBusy(false)
      }
    })
  }

  const handleSubmitTestCred = async () => {
    let values: OneShotTestFormValues
    try {
      values = await testCredForm.validateFields()
    } catch {
      return
    }
    const creds: SSHOneShotCredentials = { auth_type: values.auth_type }
    if (values.auth_type === 'password') {
      creds.password = values.password
    } else {
      creds.private_key_pem = values.private_key_pem?.trim()
      if (values.passphrase) creds.passphrase = values.passphrase
    }
    if (node?.ssh?.jump_host) {
      if (values.jump_password) creds.jump_password = values.jump_password
      if (values.jump_private_key_pem?.trim()) {
        creds.jump_private_key_pem = values.jump_private_key_pem.trim()
        if (values.jump_passphrase) creds.jump_passphrase = values.jump_passphrase
      }
    }
    const op = pendingAppOp
    setPendingAppOp(null)
    setTestCredOpen(false)
    if (op) {
      await op.exec(creds)
      return
    }
    await runTestSSH(creds)
  }

  const openInstallAgent = () => {
    if (!node) return
    installForm.resetFields()
    installForm.setFieldsValue({
      use_reverse_tunnel: false,
      server_url: typeof window !== 'undefined' ? window.location.origin : '',
      remote_bind_port: undefined,
      enable_port_forward: false,
      enable_manage: true,
      auth_type: node.ssh?.auth_type || 'key',
      password: '',
      private_key_pem: '',
      passphrase: '',
    })
    setInstallModalOpen(true)
  }

  const handleInstallAgent = async () => {
    if (!node) return
    let values: InstallAgentFormValues
    try {
      values = await installForm.validateFields()
    } catch {
      return
    }
    const needsOneShot = node.ssh?.credential_mode === 'ephemeral' || !node.ssh?.has_credential
    const req: InstallNodeAgentRequest = {
      use_reverse_tunnel: values.use_reverse_tunnel,
      server_url: values.use_reverse_tunnel ? undefined : values.server_url?.trim(),
      remote_bind_port:
        values.use_reverse_tunnel && values.remote_bind_port ? values.remote_bind_port : undefined,
      enable_port_forward: values.enable_port_forward,
      enable_manage: values.enable_manage,
    }
    if (needsOneShot) {
      req.auth_type = values.auth_type
      if (values.auth_type === 'password') {
        req.password = values.password
      } else {
        req.private_key_pem = values.private_key_pem?.trim()
        if (values.passphrase) req.passphrase = values.passphrase
      }
    }
    setInstallingAgent(true)
    try {
      const res = await installNodeAgent(node.id, req)
      const archInfo = res.data.result?.arch ? `（${res.data.result.arch}）` : ''
      messageApi.success(`监控 Agent 安装完成${archInfo}，已切换为常驻 Agent 模式`)
      setInstallModalOpen(false)
      void loadAll(false)
    } catch (err) {
      notifyError(messageApi, err, '安装监控 Agent 失败')
    } finally {
      setInstallingAgent(false)
    }
  }

  const openUninstallAgent = () => {
    setUninstallPurge(false)
    setUninstallDeleteNode(false)
    setUninstallModalOpen(true)
  }

  const handleUninstallAgent = async () => {
    if (!node) return
    const hasSSH = Boolean(node.ssh?.host)
    setUninstallingAgent(true)
    try {
      const res = await uninstallNodeAgent(node.id, {
        purge: uninstallPurge,
        delete_node: !hasSSH && uninstallDeleteNode,
      })
      setUninstallModalOpen(false)
      if (res.data.deleted) {
        messageApi.success('已下发卸载任务并删除节点记录')
        navigate('/nodes')
      } else if (hasSSH) {
        messageApi.success('已下发卸载任务，节点已切回 SSH 无 Agent 模式')
        void loadAll(false)
      } else {
        messageApi.success('已下发远程卸载任务，节点状态已更新为已停止')
        void loadAll(false)
      }
    } catch (err) {
      notifyError(messageApi, err, '远程卸载 Agent 失败')
    } finally {
      setUninstallingAgent(false)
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
            <Tag color={node.access_mode === 'ssh' ? 'blue' : 'green'}>
              {node.access_mode === 'ssh' ? 'SSH 无 Agent' : '常驻 Agent'}
            </Tag>
            <Tag color={node.status === 'online' ? 'success' : node.status === 'stopped' ? 'warning' : 'default'}>
              {node.status === 'online' ? '在线' : node.status === 'stopped' ? '已停止' : '离线'}
            </Tag>
            {node.group && <Tag color="blue">{node.group}</Tag>}
            {node.outdated && <Tag color="warning">版本过旧</Tag>}
            {node.suspected_copy && <Tag color="error">疑似克隆</Tag>}
          </Space>
          <div style={{ marginTop: 4, fontSize: 12, color: '#6b7280', fontFamily: 'monospace' }}>
            {node.id} · {node.last_addr || '-'} ·{' '}
            {node.access_mode === 'ssh' && node.ssh?.host
              ? `ssh ${node.ssh.user}@${node.ssh.host}:${node.ssh.port || 22}`
              : `agent ${node.agent_version || '-'}`}
          </div>
          <div style={{ marginTop: 6, fontSize: 12, color: '#6b7280' }}>
            {node.access_mode === 'ssh'
              ? `当前采用 SSH 无 Agent 接入，凭据模式：${
                  node.ssh?.credential_mode === 'stored' ? '控制面加密托管' : '临时输入（不落盘）'
                }。`
              : 'Agent 失联或平台不可用时，用内网或堡垒机直连。'}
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
          {node.ssh?.host && (
            <Button loading={testingSSH} onClick={handleClickTestSSH}>
              测试连通
            </Button>
          )}
          {(node.ssh?.host || sshAllowed) && (
            <Button onClick={openEditSSH}>编辑 SSH</Button>
          )}
          {node.access_mode === 'ssh' && agentAllowed && node.ssh?.host && (
            <Button type="primary" onClick={openInstallAgent}>
              安装监控 Agent
            </Button>
          )}
          {node.access_mode !== 'ssh' && (
            <Button onClick={openUninstallAgent}>远程卸载 Agent</Button>
          )}
          {node.access_mode !== 'ssh' && (
            <Button onClick={() => navigate(`/logs?node_id=${encodeURIComponent(node.id)}`)}>查看日志</Button>
          )}
          {node.access_mode !== 'ssh' && canOpenTerminal(role) && (
            <Button onClick={() => navigate(`/port-forwards?node_id=${encodeURIComponent(node.id)}`)}>
              端口转发
            </Button>
          )}
          {node.access_mode !== 'ssh' && (
            <Button onClick={() => navigate('/baseline')}>应用基线</Button>
          )}
          <Button
            disabled={!(node.ssh?.host || sshHost(node.last_addr || ''))}
            onClick={() => {
              const host = node.ssh?.host || sshHost(node.last_addr || '')
              const user = node.ssh?.user || 'root'
              const port = node.ssh?.port && node.ssh.port !== 22 ? ` -p ${node.ssh.port}` : ''
              if (!host) return
              const cmd = `ssh${port} ${user}@${host}`
              void copyText(cmd).then((ok) => {
                if (ok) messageApi.success(`已复制 ${cmd}`)
                else messageApi.error('复制失败，请手动复制')
              })
            }}
          >
            复制应急 SSH
          </Button>
          <Popconfirm
            title="删除节点"
            description="删除后将立即吊销该节点 ID 的旧证书并断开连接；如需再次纳管该主机，使用新令牌或 SSH 重新加入即可。确定删除？"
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
                installedApps={installedApps}
                appActionBusy={appActionBusy}
                cpuPoints={cpuPoints}
                memPoints={memPoints}
                loadLatest={loadLatest}
                metricsDisabled={metricsDisabled}
                rangeIdx={rangeIdx}
                onRangeChange={setRangeIdx}
                onGoCatalog={() => navigate('/catalog')}
                onGoInstances={() => navigate('/instances')}
                onAppAction={handleAppAction}
                onAppSync={handleAppSync}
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

      <Modal
        title={`编辑 SSH 配置 · ${node.hostname}`}
        open={sshModalOpen}
        width={600}
        onCancel={() => setSshModalOpen(false)}
        onOk={() => void handleSaveSSH()}
        confirmLoading={sshSaving}
        okText="保存配置"
        cancelText="取消"
      >
        <Form<EditSSHFormValues> form={sshForm} layout="vertical">
          <Row gutter={12}>
            <Col span={14}>
              <Form.Item
                name="host"
                label="SSH 地址"
                rules={[{ required: true, whitespace: true, message: '请输入主机 IP 或域名' }]}
              >
                <Input placeholder="例如 192.168.10.20" />
              </Form.Item>
            </Col>
            <Col span={4}>
              <Form.Item
                name="port"
                label="端口"
                rules={[{ required: true, type: 'number', min: 1, max: 65535, message: '1-65535' }]}
              >
                <InputNumber min={1} max={65535} precision={0} style={{ width: '100%' }} />
              </Form.Item>
            </Col>
            <Col span={6}>
              <Form.Item
                name="user"
                label="用户名"
                rules={[{ required: true, whitespace: true, message: '请输入 SSH 用户名' }]}
              >
                <Input placeholder="root" />
              </Form.Item>
            </Col>
          </Row>
          <Row gutter={12}>
            <Col span={10}>
              <Form.Item name="auth_type" label="认证方式" rules={[{ required: true }]}>
                <Radio.Group
                  options={[
                    { label: 'SSH 私钥', value: 'key' },
                    { label: '密码', value: 'password' },
                  ]}
                />
              </Form.Item>
            </Col>
            <Col span={14}>
              <Form.Item name="credential_mode" label="凭据模式" rules={[{ required: true }]}>
                <Radio.Group
                  options={[
                    { label: '加密托管', value: 'stored' },
                    { label: '不保存，每次临时输入', value: 'ephemeral' },
                  ]}
                />
              </Form.Item>
            </Col>
          </Row>
          {sshCredMode === 'stored' ? (
            sshAuthType === 'key' ? (
              <>
                <Form.Item
                  name="private_key_pem"
                  label="SSH 私钥 (PEM)"
                  rules={
                    !node.ssh?.has_credential || node.ssh?.auth_type !== 'key'
                      ? [{ required: true, whitespace: true, message: '请输入 SSH 私钥内容' }]
                      : undefined
                  }
                  extra={
                    node.ssh?.has_credential && node.ssh.auth_type === 'key'
                      ? '已加密保存，留空表示沿用现有私钥。'
                      : '使用控制面主密钥 AES-GCM 加密落盘，接口与审计日志永不回显明文。'
                  }
                >
                  <Input.TextArea
                    rows={4}
                    placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
                    style={{ fontFamily: "'JetBrains Mono', monospace", fontSize: 12 }}
                  />
                </Form.Item>
                <Form.Item name="passphrase" label="私钥口令（可选）">
                  <Input.Password autoComplete="new-password" placeholder="无口令请留空" />
                </Form.Item>
              </>
            ) : (
              <Form.Item
                name="password"
                label="SSH 密码"
                rules={
                  !node.ssh?.has_credential || node.ssh?.auth_type !== 'password'
                    ? [{ required: true, message: '请输入 SSH 密码' }]
                    : undefined
                }
                extra={
                  node.ssh?.has_credential && node.ssh.auth_type === 'password'
                    ? '已加密保存，留空表示沿用现有密码。'
                    : '使用控制面主密钥 AES-GCM 加密落盘，接口与审计日志永不回显明文。'
                }
              >
                <Input.Password autoComplete="new-password" placeholder="输入 SSH 登录密码" />
              </Form.Item>
            )
          ) : (
            <Alert
              type="info"
              showIcon
              style={{ marginBottom: 16 }}
              message="临时输入模式下不保存任何私钥或密码，执行连通测试、部署或安装 Agent 时再临时输入。"
            />
          )}
          <Row gutter={12}>
            <Col span={12}>
              <Form.Item
                name="deploy_root"
                label="部署根目录"
                rules={[
                  { required: true, whitespace: true, message: '请输入部署根目录' },
                  { pattern: /^\/.+/, message: '必须为绝对路径，例如 /opt/apps' },
                ]}
              >
                <Input placeholder="/opt/apps" />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item
                name="host_key_fp"
                label="主机指纹（可选）"
                extra="留空则在首次 SSH 连通时自动记录并锁定"
              >
                <Input placeholder="SHA256:..." />
              </Form.Item>
            </Col>
          </Row>
          <Collapse
            size="small"
            ghost
            style={{ background: '#f8fafc', border: '1px solid #e4e4e7', borderRadius: 6 }}
            items={[
              {
                key: 'bastion',
                forceRender: true,
                label: '跳板机 / Bastion（ProxyJump，可选，用于穿透隔离内网）',
                children: (
                  <div>
                    <Row gutter={12}>
                      <Col span={12}>
                        <Form.Item name="jump_host" label="跳板机地址">
                          <Input placeholder="留空表示直连，如 bastion.corp.internal" />
                        </Form.Item>
                      </Col>
                      <Col span={4}>
                        <Form.Item name="jump_port" label="端口">
                          <InputNumber min={1} max={65535} precision={0} style={{ width: '100%' }} placeholder="22" />
                        </Form.Item>
                      </Col>
                      <Col span={8}>
                        <Form.Item name="jump_user" label="跳板机用户">
                          <Input placeholder="留空同目标用户" />
                        </Form.Item>
                      </Col>
                    </Row>
                    <Row gutter={12}>
                      <Col span={10}>
                        <Form.Item name="jump_auth_type" label="跳板机认证方式">
                          <Radio.Group
                            options={[
                              { label: '私钥', value: 'key' },
                              { label: '密码', value: 'password' },
                            ]}
                          />
                        </Form.Item>
                      </Col>
                      <Col span={14}>
                        <Form.Item name="jump_host_key_fp" label="跳板机指纹（可选）">
                          <Input placeholder="SHA256:..." />
                        </Form.Item>
                      </Col>
                    </Row>
                    {sshCredMode === 'stored' && (
                      <>
                        <Form.Item
                          name="jump_password"
                          label="跳板机密码（留空则复用目标主机凭据）"
                        >
                          <Input.Password autoComplete="new-password" placeholder="仅跳板机使用独立密码时填写" />
                        </Form.Item>
                        <Form.Item
                          name="jump_private_key_pem"
                          label="跳板机私钥 PEM（留空则复用目标主机私钥）"
                          style={{ marginBottom: 8 }}
                        >
                          <Input.TextArea
                            rows={3}
                            placeholder="仅跳板机使用独立私钥时粘贴"
                            style={{ fontFamily: "'JetBrains Mono', monospace", fontSize: 12 }}
                          />
                        </Form.Item>
                        <Form.Item name="jump_passphrase" label="跳板机私钥口令（可选）" style={{ marginBottom: 0 }}>
                          <Input.Password autoComplete="new-password" placeholder="无口令请留空" />
                        </Form.Item>
                      </>
                    )}
                  </div>
                ),
              },
            ]}
          />
        </Form>
      </Modal>

      <Modal
        title={pendingAppOp ? pendingAppOp.title : `测试 SSH 连通性 · ${node.hostname}`}
        open={testCredOpen}
        onCancel={() => {
          setPendingAppOp(null)
          setTestCredOpen(false)
        }}
        onOk={() => void handleSubmitTestCred()}
        okText={pendingAppOp ? '确认执行' : '开始测试'}
        cancelText="取消"
      >
        <Alert
          type="info"
          showIcon
          style={{ marginBottom: 16 }}
          message="当前主机未托管凭据，请输入本次测试所需的临时 SSH 凭据（不会被保存）。"
        />
        <Form<OneShotTestFormValues> form={testCredForm} layout="vertical">
          <Form.Item name="auth_type" label="认证方式" rules={[{ required: true }]}>
            <Radio.Group
              options={[
                { label: 'SSH 私钥', value: 'key' },
                { label: '密码', value: 'password' },
              ]}
            />
          </Form.Item>
          {testCredAuthType === 'key' ? (
            <>
              <Form.Item
                name="private_key_pem"
                label="SSH 私钥 (PEM)"
                rules={[{ required: true, whitespace: true, message: '请输入 SSH 私钥' }]}
              >
                <Input.TextArea
                  rows={4}
                  placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
                  style={{ fontFamily: "'JetBrains Mono', monospace", fontSize: 12 }}
                />
              </Form.Item>
              <Form.Item name="passphrase" label="私钥口令（可选）">
                <Input.Password autoComplete="new-password" placeholder="无口令请留空" />
              </Form.Item>
            </>
          ) : (
            <Form.Item
              name="password"
              label="SSH 密码"
              rules={[{ required: true, message: '请输入 SSH 密码' }]}
            >
              <Input.Password autoComplete="new-password" placeholder="输入 SSH 登录密码" />
            </Form.Item>
          )}
          {node.ssh?.jump_host && (
            <div style={{ paddingTop: 8, borderTop: '1px dashed #e4e4e7' }}>
              <Typography.Text type="secondary" style={{ fontSize: 12, display: 'block', marginBottom: 8 }}>
                跳板机 {node.ssh.jump_user || node.ssh.user}@{node.ssh.jump_host}:{node.ssh.jump_port || 22} 独立凭据（可选，留空复用上方目标主机凭据）
              </Typography.Text>
              {node.ssh.jump_auth_type === 'password' ? (
                <Form.Item name="jump_password" label="跳板机密码">
                  <Input.Password autoComplete="new-password" placeholder="留空复用目标主机密码" />
                </Form.Item>
              ) : (
                <>
                  <Form.Item name="jump_private_key_pem" label="跳板机私钥 (PEM)">
                    <Input.TextArea
                      rows={3}
                      placeholder="留空复用目标主机私钥"
                      style={{ fontFamily: "'JetBrains Mono', monospace", fontSize: 12 }}
                    />
                  </Form.Item>
                  <Form.Item name="jump_passphrase" label="跳板机私钥口令（可选）" style={{ marginBottom: 0 }}>
                    <Input.Password autoComplete="new-password" placeholder="无口令请留空" />
                  </Form.Item>
                </>
              )}
            </div>
          )}
        </Form>
      </Modal>

      <Modal
        title={`安装监控 Agent · ${node.hostname}`}
        open={installModalOpen}
        width={560}
        onCancel={() => !installingAgent && setInstallModalOpen(false)}
        onOk={() => void handleInstallAgent()}
        confirmLoading={installingAgent}
        okText="开始安装"
        cancelText="取消"
      >
        <Alert
          type="info"
          showIcon
          style={{ marginBottom: 16 }}
          message="保留原有节点 ID 与 SSH 配置，通过 SSH 安装常驻 opsx-agent 以启用实时监控、日志流与端口转发。"
        />
        <Form<InstallAgentFormValues> form={installForm} layout="vertical">
          <Form.Item
            name="use_reverse_tunnel"
            label="通过 SSH 反向隧道连接控制面"
            valuePropName="checked"
            extra="适用于目标主机无法直连控制面（内网/NAT 穿透）的场景。"
          >
            <Switch />
          </Form.Item>
          {!installUseTunnel ? (
            <Form.Item
              name="server_url"
              label="控制面接入地址 (server_url)"
              rules={[{ required: true, whitespace: true, message: '请输入控制面接入地址' }]}
            >
              <Input placeholder="https://opsx.example.com:8443" />
            </Form.Item>
          ) : (
            <Form.Item
              name="remote_bind_port"
              label="远端回环监听端口（可选）"
              extra="留空自动分配远端 127.0.0.1 端口"
            >
              <InputNumber min={1024} max={65535} precision={0} style={{ width: '100%' }} />
            </Form.Item>
          )}
          <Row gutter={12}>
            <Col span={12}>
              <Form.Item name="enable_port_forward" label="启用端口转发" valuePropName="checked">
                <Switch />
              </Form.Item>
            </Col>
            <Col span={12}>
              <Form.Item name="enable_manage" label="启用运维管理权限" valuePropName="checked">
                <Switch />
              </Form.Item>
            </Col>
          </Row>
          {(node.ssh?.credential_mode === 'ephemeral' || !node.ssh?.has_credential) && (
            <>
              <Alert
                type="warning"
                showIcon
                style={{ marginBottom: 12 }}
                message="该主机为临时凭据模式，请输入本次安装 Agent 所需的 SSH 凭据（不落盘）。"
              />
              <Form.Item name="auth_type" label="SSH 认证方式" rules={[{ required: true }]}>
                <Radio.Group
                  options={[
                    { label: 'SSH 私钥', value: 'key' },
                    { label: '密码', value: 'password' },
                  ]}
                />
              </Form.Item>
              {installAuthType === 'key' ? (
                <>
                  <Form.Item
                    name="private_key_pem"
                    label="SSH 私钥 (PEM)"
                    rules={[{ required: true, whitespace: true, message: '请输入 SSH 私钥' }]}
                  >
                    <Input.TextArea
                      rows={4}
                      placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
                      style={{ fontFamily: "'JetBrains Mono', monospace", fontSize: 12 }}
                    />
                  </Form.Item>
                  <Form.Item name="passphrase" label="私钥口令（可选）">
                    <Input.Password autoComplete="new-password" placeholder="无口令请留空" />
                  </Form.Item>
                </>
              ) : (
                <Form.Item
                  name="password"
                  label="SSH 密码"
                  rules={[{ required: true, message: '请输入 SSH 密码' }]}
                >
                  <Input.Password autoComplete="new-password" placeholder="输入 SSH 登录密码" />
                </Form.Item>
              )}
            </>
          )}
        </Form>
      </Modal>

      <Modal
        title={`远程卸载 Agent · ${node.hostname}`}
        open={uninstallModalOpen}
        onCancel={() => !uninstallingAgent && setUninstallModalOpen(false)}
        onOk={() => void handleUninstallAgent()}
        confirmLoading={uninstallingAgent}
        okText="确认卸载"
        okButtonProps={{ danger: true }}
        cancelText="取消"
      >
        <Alert
          type="warning"
          showIcon
          style={{ marginBottom: 16 }}
          message="仅卸载 opsx-agent 服务与证书，不会停止或删除节点上已部署的业务容器与业务数据。"
          description={
            node.ssh?.host
              ? '该节点保留有 SSH 配置，卸载完成后将自动降级回「SSH 无 Agent」模式并保留节点 ID。'
              : '该节点未配置 SSH 连接，卸载后将吊销证书并标记为已停止（也可勾选下方选项同时删除节点记录）。'
          }
        />
        <Space direction="vertical" size={12} style={{ width: '100%' }}>
          <Checkbox
            checked={uninstallPurge}
            onChange={(e) => setUninstallPurge(e.target.checked)}
          >
            清理 /etc/opsx 与数据目录 (purge)
          </Checkbox>
          {!node.ssh?.host && (
            <Checkbox
              checked={uninstallDeleteNode}
              onChange={(e) => setUninstallDeleteNode(e.target.checked)}
            >
              同时删除节点记录（仅无 SSH 配置时）
            </Checkbox>
          )}
        </Space>
      </Modal>
    </div>
  )
}
