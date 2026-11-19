import { useCallback, useEffect, useRef, useState } from 'react'
import { Alert, Button, Card, Col, Progress, Row, Segmented, Space, Statistic, message } from 'antd'
import ReactECharts from 'echarts-for-react'
import axios from 'axios'
import {
  listNodes,
  queryMetrics,
  queryMetricsRange,
  type QueryResponse,
  type RangeQueryResponse,
} from '../api/client'

const REFRESH_INTERVAL_MS = 15_000

// PromQL fleet aggregates over the agent-reported series
// (internal/agent/metrics/collector*.go).
const QUERIES = {
  cpu: '100 - avg(cpu_usage_idle)',
  mem: '100 * (1 - sum(mem_available_bytes) / sum(mem_total_bytes))',
  disk: 'avg(100 * disk_used_bytes / disk_total_bytes)',
} as const

// Trend chart definitions: each panel runs one or more range queries.
const TRENDS = [
  { title: 'CPU 使用率趋势', unit: '%', max: 100, series: [{ name: 'CPU', query: QUERIES.cpu, color: '#5e6ad2' }] },
  { title: '内存使用率趋势', unit: '%', max: 100, series: [{ name: '内存', query: QUERIES.mem, color: '#7c3aed' }] },
  { title: '磁盘使用率趋势', unit: '%', max: 100, series: [{ name: '磁盘', query: QUERIES.disk, color: '#0891b2' }] },
  {
    title: '网络流量趋势',
    unit: 'B/s',
    series: [
      { name: '入站', query: 'sum(rate(net_bytes_recv_total[5m]))', color: '#5e6ad2' },
      { name: '出站', query: 'sum(rate(net_bytes_sent_total[5m]))', color: '#16a34a' },
    ],
  },
] as const

const BOARD_OPTIONS = ['主机', 'JVM', 'Postgres', 'Redis', 'Nginx'] as const
type Board = (typeof BOARD_OPTIONS)[number]

const BOARD_CHARTS: Record<
  Exclude<Board, '主机'>,
  readonly { title: string; unit: string; name: string; query: string; color: string }[]
> = {
  JVM: [
    { title: 'JVM 内存', unit: 'B', name: 'jvm_memory_used_bytes', query: 'jvm_memory_used_bytes', color: '#5e6ad2' },
    { title: '进程 CPU', unit: '', name: 'process_cpu_usage', query: 'process_cpu_usage', color: '#7c3aed' },
  ],
  Postgres: [
    { title: 'Postgres 存活', unit: '', name: 'pg_up', query: 'pg_up', color: '#5e6ad2' },
    { title: '连接数', unit: '', name: 'pg_stat_activity_count', query: 'pg_stat_activity_count', color: '#16a34a' },
  ],
  Redis: [
    { title: 'Redis 存活', unit: '', name: 'redis_up', query: 'redis_up', color: '#dc2626' },
    { title: '内存', unit: 'B', name: 'redis_memory_used_bytes', query: 'redis_memory_used_bytes', color: '#d97706' },
  ],
  Nginx: [
    { title: 'Nginx 存活', unit: '', name: 'nginx_up', query: 'nginx_up', color: '#0891b2' },
    { title: '活跃连接', unit: '', name: 'nginx_connections_active', query: 'nginx_connections_active', color: '#5e6ad2' },
  ],
}

const RANGES = [
  { label: '近 1 小时', seconds: 3600, step: '60s' },
  { label: '近 6 小时', seconds: 6 * 3600, step: '300s' },
  { label: '近 24 小时', seconds: 24 * 3600, step: '900s' },
]

interface Stats {
  online: number
  total: number
  cpu: number | null
  mem: number | null
  disk: number | null
}

const EMPTY_STATS: Stats = { online: 0, total: 0, cpu: null, mem: null, disk: null }

function firstScalar(res: QueryResponse): number | null {
  const sample = res.data.result[0]
  if (!sample) return null
  const v = Number.parseFloat(sample.value[1])
  if (Number.isNaN(v)) return null
  return Math.round(Math.min(100, Math.max(0, v)) * 10) / 10
}

function usageColor(v: number | null): string {
  if (v == null) return '#e5e7eb'
  if (v >= 85) return '#dc2626'
  if (v >= 60) return '#d97706'
  return '#5e6ad2'
}

function UsageCard({ title, value }: { title: string; value: number | null }) {
  return (
    <Card>
      <Statistic
        title={title}
        value={value ?? '--'}
        precision={1}
        suffix={value == null ? '' : '%'}
        valueStyle={{ color: '#18181b', fontSize: 28, fontWeight: 600 }}
      />
      <Progress
        percent={value ?? 0}
        showInfo={false}
        strokeColor={usageColor(value)}
        trailColor="#eef0f3"
        style={{ marginTop: 8 }}
      />
    </Card>
  )
}

// toSeries converts a Prometheus matrix result into echarts [tsMs, value] points.
function toSeries(res: RangeQueryResponse): [number, number][] {
  const sample = res.data.result[0]
  if (!sample) return []
  return sample.values
    .map(([ts, v]) => [ts * 1000, Number.parseFloat(v)] as [number, number])
    .filter(([, v]) => !Number.isNaN(v))
}

function TrendChart({
  title,
  unit,
  max,
  series,
  rangeSeconds,
  step,
}: {
  title: string
  unit: string
  max?: number
  series: readonly { name: string; query: string; color: string }[]
  rangeSeconds: number
  step: string
}) {
  const [data, setData] = useState<Record<string, [number, number][]>>({})
  const [empty, setEmpty] = useState(false)

  const load = useCallback(async () => {
    const end = new Date()
    const start = new Date(end.getTime() - rangeSeconds * 1000)
    const results = await Promise.allSettled(
      series.map((s) =>
        queryMetricsRange(s.query, start.toISOString(), end.toISOString(), step),
      ),
    )
    const next: Record<string, [number, number][]> = {}
    let any = false
    results.forEach((r, i) => {
      if (r.status === 'fulfilled') {
        const pts = toSeries(r.value.data)
        next[series[i].name] = pts
        if (pts.length > 0) any = true
      } else {
        next[series[i].name] = []
      }
    })
    setData(next)
    setEmpty(!any)
  }, [series, rangeSeconds, step])

  useEffect(() => {
    void load()
    const timer = setInterval(() => void load(), REFRESH_INTERVAL_MS)
    return () => clearInterval(timer)
  }, [load])

  const option = {
    backgroundColor: 'transparent',
    textStyle: { color: '#6b7280' },
    tooltip: { trigger: 'axis', backgroundColor: '#ffffff', borderColor: '#e5e7eb', textStyle: { color: '#18181b' } },
    legend: { data: series.map((s) => s.name), textStyle: { color: '#6b7280' }, top: 0 },
    grid: { left: 48, right: 16, top: 36, bottom: 28 },
    xAxis: { type: 'time', axisLine: { lineStyle: { color: '#e5e7eb' } }, axisLabel: { color: '#9ca3af' } },
    yAxis: {
      type: 'value',
      max,
      axisLabel: { color: '#9ca3af', formatter: unit === '%' ? '{value}%' : '{value}' },
      splitLine: { lineStyle: { color: '#eef0f3' } },
    },
    series: series.map((s) => ({
      name: s.name,
      type: 'line',
      smooth: true,
      showSymbol: false,
      data: data[s.name] ?? [],
      lineStyle: { color: s.color, width: 2 },
      itemStyle: { color: s.color },
      areaStyle: { color: s.color, opacity: 0.08 },
    })),
  }

  return (
    <Card title={title} styles={{ body: { padding: 12 } }}>
      {empty ? (
        <div style={{ height: 220, display: 'flex', alignItems: 'center', justifyContent: 'center', color: '#9ca3af' }}>
          暂无趋势数据
        </div>
      ) : (
        <ReactECharts option={option} style={{ height: 220 }} notMerge lazyUpdate />
      )}
    </Card>
  )
}

export default function Dashboard() {
  const [messageApi, contextHolder] = message.useMessage()
  const [stats, setStats] = useState<Stats>(EMPTY_STATS)
  const [loading, setLoading] = useState(false)
  const [updatedAt, setUpdatedAt] = useState<Date | null>(null)
  const [metricsDisabled, setMetricsDisabled] = useState(false)
  const [rangeIdx, setRangeIdx] = useState(0)
  const [board, setBoard] = useState<Board>('主机')
  const warnedRef = useRef(false)

  const load = useCallback(async () => {
    setLoading(true)
    const [nodesRes, cpuRes, memRes, diskRes] = await Promise.allSettled([
      listNodes(),
      queryMetrics(QUERIES.cpu),
      queryMetrics(QUERIES.mem),
      queryMetrics(QUERIES.disk),
    ])

    let anyFailed = false
    let disabled = false
    const next: Stats = { ...EMPTY_STATS }

    if (nodesRes.status === 'fulfilled') {
      const nodes = nodesRes.value.data.nodes
      next.total = nodes.length
      next.online = nodes.filter((n) => n.status === 'online').length
    } else {
      anyFailed = true
    }

    const metricResults = [
      ['cpu', cpuRes],
      ['mem', memRes],
      ['disk', diskRes],
    ] as const
    for (const [key, res] of metricResults) {
      if (res.status === 'fulfilled') {
        next[key] = firstScalar(res.value.data)
      } else {
        anyFailed = true
        if (axios.isAxiosError(res.reason) && res.reason.response?.status === 501) {
          disabled = true
        }
      }
    }

    setStats(next)
    setMetricsDisabled(disabled)
    setUpdatedAt(new Date())
    if (anyFailed && !warnedRef.current) {
      warnedRef.current = true
      messageApi.warning('部分数据加载失败，将自动重试')
    } else if (!anyFailed) {
      warnedRef.current = false
    }
    setLoading(false)
  }, [messageApi])

  useEffect(() => {
    void load()
    const timer = setInterval(() => void load(), REFRESH_INTERVAL_MS)
    return () => clearInterval(timer)
  }, [load])

  const range = RANGES[rangeIdx]

  return (
    <div>
      {contextHolder}
      <div
        style={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          marginBottom: 24,
          gap: 16,
          flexWrap: 'wrap',
        }}
      >
        <h1 style={{ margin: 0, fontSize: 20, fontWeight: 600 }}>系统概览</h1>
        <Space wrap>
          <Segmented options={[...BOARD_OPTIONS]} value={board} onChange={(v) => setBoard(v as Board)} />
          <Segmented
            options={RANGES.map((r) => r.label)}
            value={RANGES[rangeIdx].label}
            onChange={(v) => setRangeIdx(RANGES.findIndex((r) => r.label === v))}
          />
          <span style={{ fontSize: 12, color: '#6b7280' }}>
            {updatedAt ? `最后更新 ${updatedAt.toLocaleTimeString('zh-CN', { hour12: false })}` : ''}
            {' · 每 15 秒自动刷新'}
          </span>
          <Button onClick={() => void load()} loading={loading}>
            刷新
          </Button>
        </Space>
      </div>

      {metricsDisabled && (
        <Alert
          type="info"
          showIcon
          message="指标存储未启用，CPU / 内存 / 磁盘使用率暂不可用。"
          style={{ marginBottom: 16 }}
        />
      )}

      {board !== '主机' ? (
        <Row gutter={[16, 16]}>
          {BOARD_CHARTS[board].map((chart) => (
            <Col xs={24} lg={12} key={chart.query}>
              <TrendChart
                title={chart.title}
                unit={chart.unit}
                series={[{ name: chart.name, query: chart.query, color: chart.color }]}
                rangeSeconds={range.seconds}
                step={range.step}
              />
            </Col>
          ))}
        </Row>
      ) : (
        <>
      <Row gutter={[16, 16]}>
        <Col xs={24} sm={12} lg={6}>
          <Card>
            <Statistic
              title="在线服务器"
              value={stats.online}
              suffix={`/ ${stats.total}`}
              valueStyle={{ color: '#18181b', fontSize: 28, fontWeight: 600 }}
            />
            <div style={{ marginTop: 8, fontSize: 12, color: '#6b7280' }}>
              共 {stats.total} 台服务器
            </div>
          </Card>
        </Col>
        <Col xs={24} sm={12} lg={6}>
          <UsageCard title="CPU 使用率" value={stats.cpu} />
        </Col>
        <Col xs={24} sm={12} lg={6}>
          <UsageCard title="内存使用率" value={stats.mem} />
        </Col>
        <Col xs={24} sm={12} lg={6}>
          <UsageCard title="磁盘使用率" value={stats.disk} />
        </Col>
      </Row>

      <Row gutter={[16, 16]} style={{ marginTop: 16 }}>
        {TRENDS.map((t) => (
          <Col xs={24} lg={12} key={t.title}>
            <TrendChart
              title={t.title}
              unit={t.unit}
              max={'max' in t ? t.max : undefined}
              series={t.series}
              rangeSeconds={range.seconds}
              step={range.step}
            />
          </Col>
        ))}
      </Row>
        </>
      )}
    </div>
  )
}
