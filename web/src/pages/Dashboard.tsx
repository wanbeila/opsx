import { useCallback, useEffect, useRef, useState } from 'react'
import { Alert, Button, Card, Col, Progress, Row, Space, Statistic, message } from 'antd'
import axios from 'axios'
import { listNodes, queryMetrics, type QueryResponse } from '../api/client'

const REFRESH_INTERVAL_MS = 15_000

// PromQL fleet aggregates over the agent-reported series
// (internal/agent/metrics/collector*.go).
const QUERIES = {
  cpu: '100 - avg(cpu_usage_idle)',
  mem: '100 * (1 - sum(mem_available_bytes) / sum(mem_total_bytes))',
  disk: 'avg(100 * disk_used_bytes / disk_total_bytes)',
} as const

interface Stats {
  online: number
  total: number
  cpu: number | null
  mem: number | null
  disk: number | null
}

const EMPTY_STATS: Stats = { online: 0, total: 0, cpu: null, mem: null, disk: null }

// firstScalar extracts the numeric value of a single-sample instant vector.
function firstScalar(res: QueryResponse): number | null {
  const sample = res.data.result[0]
  if (!sample) return null
  const v = Number.parseFloat(sample.value[1])
  if (Number.isNaN(v)) return null
  return Math.round(Math.min(100, Math.max(0, v)) * 10) / 10
}

function usageColor(v: number | null): string {
  if (v == null) return '#334155'
  if (v >= 85) return '#ef4444'
  if (v >= 60) return '#f59e0b'
  return '#3b82f6'
}

function UsageCard({ title, value }: { title: string; value: number | null }) {
  return (
    <Card>
      <Statistic
        title={title}
        value={value ?? '--'}
        precision={1}
        suffix={value == null ? '' : '%'}
        valueStyle={{ color: '#f1f5f9', fontSize: 28, fontWeight: 600 }}
      />
      <Progress
        percent={value ?? 0}
        showInfo={false}
        strokeColor={usageColor(value)}
        trailColor="#334155"
        style={{ marginTop: 8 }}
      />
    </Card>
  )
}

export default function Dashboard() {
  const [messageApi, contextHolder] = message.useMessage()
  const [stats, setStats] = useState<Stats>(EMPTY_STATS)
  const [loading, setLoading] = useState(false)
  const [updatedAt, setUpdatedAt] = useState<Date | null>(null)
  const [metricsDisabled, setMetricsDisabled] = useState(false)
  // Warn once per failure streak so the 15s refresh does not spam toasts.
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
        <Space>
          <span style={{ fontSize: 12, color: '#94a3b8' }}>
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

      <Row gutter={[16, 16]}>
        <Col xs={24} sm={12} lg={6}>
          <Card>
            <Statistic
              title="在线服务器"
              value={stats.online}
              suffix={`/ ${stats.total}`}
              valueStyle={{ color: '#f1f5f9', fontSize: 28, fontWeight: 600 }}
            />
            <div style={{ marginTop: 8, fontSize: 12, color: '#94a3b8' }}>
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
    </div>
  )
}
