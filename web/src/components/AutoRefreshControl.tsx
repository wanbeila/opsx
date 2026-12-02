import { useCallback, useEffect, useRef, useState } from 'react'
import { Button, Select, Space, Tooltip } from 'antd'
import { RefreshCw } from 'lucide-react'

export interface MetricTimeRange {
  key: string
  label: string
  seconds: number
  step: string
}

// Aligned with opsx-agent's 15s default metrics collection cadence so short
// windows render fresh points on every scrape cycle.
export const METRIC_TIME_RANGES: readonly MetricTimeRange[] = [
  { key: '5m', label: '近 5 分钟', seconds: 5 * 60, step: '15s' },
  { key: '15m', label: '近 15 分钟', seconds: 15 * 60, step: '15s' },
  { key: '1h', label: '近 1 小时', seconds: 3600, step: '30s' },
  { key: '6h', label: '近 6 小时', seconds: 6 * 3600, step: '120s' },
  { key: '24h', label: '近 24 小时', seconds: 24 * 3600, step: '600s' },
]

export interface RefreshIntervalOption {
  value: number
  label: string
}

export const REFRESH_INTERVAL_OPTIONS: readonly RefreshIntervalOption[] = [
  { value: 0, label: '关闭' },
  { value: 5_000, label: '5s' },
  { value: 10_000, label: '10s' },
  { value: 15_000, label: '15s' },
  { value: 30_000, label: '30s' },
  { value: 60_000, label: '1m' },
  { value: 300_000, label: '5m' },
]

const VALID_INTERVALS = new Set(REFRESH_INTERVAL_OPTIONS.map((o) => o.value))

function readStoredInterval(storageKey: string, fallback: number): number {
  try {
    const raw = window.localStorage.getItem(storageKey)
    if (raw === null) return fallback
    const parsed = Number(raw)
    if (VALID_INTERVALS.has(parsed)) return parsed
  } catch {
    // Ignore storage access errors (private mode / restricted environments).
  }
  return fallback
}

function writeStoredInterval(storageKey: string, value: number): void {
  try {
    window.localStorage.setItem(storageKey, String(value))
  } catch {
    // Ignore storage write errors.
  }
}

export interface AutoRefreshControlProps {
  /** Called on manual click (quiet=false) and on each automatic tick (quiet=true). */
  onRefresh: (quiet: boolean) => void | Promise<void>
  loading?: boolean
  updatedAt?: Date | null
  /** localStorage key to remember the user's selected refresh interval. */
  storageKey?: string
  /** Initial interval in ms when no preference is saved yet. Defaults to 15s. */
  defaultIntervalMs?: number
  /** Optional size matching Ant Design Button/Select sizes. */
  size?: 'small' | 'middle' | 'large'
}

/**
 * Grafana-style split refresh control: manual refresh trigger on the left,
 * configurable auto-refresh interval dropdown on the right. Automatically
 * pauses while the browser tab is hidden and refreshes once upon return.
 */
export default function AutoRefreshControl({
  onRefresh,
  loading = false,
  updatedAt = null,
  storageKey = 'opsx.auto_refresh_ms',
  defaultIntervalMs = 15_000,
  size = 'middle',
}: AutoRefreshControlProps) {
  const [intervalMs, setIntervalMs] = useState<number>(() =>
    readStoredInterval(storageKey, defaultIntervalMs),
  )
  const onRefreshRef = useRef(onRefresh)
  onRefreshRef.current = onRefresh
  const inFlightRef = useRef(false)

  const runRefresh = useCallback(async (quiet: boolean) => {
    if (quiet && inFlightRef.current) return
    inFlightRef.current = true
    try {
      await onRefreshRef.current(quiet)
    } finally {
      inFlightRef.current = false
    }
  }, [])

  useEffect(() => {
    if (intervalMs <= 0) return

    const timer = window.setInterval(() => {
      if (document.visibilityState === 'hidden') return
      void runRefresh(true)
    }, intervalMs)

    const handleVisibility = () => {
      if (document.visibilityState === 'visible') {
        void runRefresh(true)
      }
    }
    document.addEventListener('visibilitychange', handleVisibility)

    return () => {
      window.clearInterval(timer)
      document.removeEventListener('visibilitychange', handleVisibility)
    }
  }, [intervalMs, runRefresh])

  const handleIntervalChange = (next: number) => {
    setIntervalMs(next)
    writeStoredInterval(storageKey, next)
    if (next > 0) {
      void runRefresh(true)
    }
  }

  const activeLabel = REFRESH_INTERVAL_OPTIONS.find((o) => o.value === intervalMs)?.label ?? '关闭'
  const lastTimeText = updatedAt
    ? `上次更新 ${updatedAt.toLocaleTimeString('zh-CN', { hour12: false })}`
    : '点击立即刷新'
  const tooltipTitle =
    intervalMs > 0
      ? `${lastTimeText} · 每 ${activeLabel} 自动刷新`
      : `${lastTimeText} · 自动刷新已关闭`

  return (
    <Space size={8} wrap={false}>
      {updatedAt && (
        <span style={{ fontSize: 12, color: '#6b7280', whiteSpace: 'nowrap' }}>
          {updatedAt.toLocaleTimeString('zh-CN', { hour12: false })}
        </span>
      )}
      <Space.Compact size={size}>
        <Tooltip title={tooltipTitle}>
          <Button
            size={size}
            loading={loading}
            onClick={() => void runRefresh(false)}
            icon={<RefreshCw size={14} />}
            aria-label="立即刷新"
          >
            刷新
          </Button>
        </Tooltip>
        <Select
          size={size}
          value={intervalMs}
          onChange={handleIntervalChange}
          aria-label="自动刷新频率"
          popupMatchSelectWidth={false}
          style={{ width: 92 }}
          options={REFRESH_INTERVAL_OPTIONS.map((opt) => ({
            value: opt.value,
            label: (
              <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                <span
                  style={{
                    width: 6,
                    height: 6,
                    borderRadius: '50%',
                    background: opt.value > 0 ? '#16a34a' : '#d1d5db',
                    display: 'inline-block',
                    flexShrink: 0,
                  }}
                />
                {opt.label}
              </span>
            ),
          }))}
        />
      </Space.Compact>
    </Space>
  )
}
