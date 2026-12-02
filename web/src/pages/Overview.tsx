import { useCallback, useEffect, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Card, Col, Row, Tag } from 'antd'
import {
  listAlerts,
  listApprovals,
  listDeployments,
  listNodes,
  listTasks,
  listTokens,
} from '../api/client'
import AutoRefreshControl from '../components/AutoRefreshControl'

interface GuideStep {
  title: string
  detail: string
  to: string
  action: string
  done: boolean
}

const DAY_MS = 86_400_000

export default function Overview() {
  const navigate = useNavigate()
  const [online, setOnline] = useState(0)
  const [hosts, setHosts] = useState(0)
  const [failed, setFailed] = useState(0)
  const [firing, setFiring] = useState(0)
  const [pending, setPending] = useState(0)
  const [steps, setSteps] = useState<GuideStep[]>([])
  const [guideOpen, setGuideOpen] = useState(true)
  const [loading, setLoading] = useState(false)
  const [updatedAt, setUpdatedAt] = useState<Date | null>(null)
  const guideInitRef = useRef(false)

  const load = useCallback(async (quiet = false) => {
    if (!quiet) setLoading(true)
    const [nodesRes, tokensRes, deploymentsRes, tasksRes, alertsRes, approvalsRes] =
      await Promise.allSettled([
        listNodes(),
        listTokens(),
        listDeployments(),
        listTasks(),
        listAlerts(),
        listApprovals(),
      ])
    const nodes = nodesRes.status === 'fulfilled' ? (nodesRes.value.data.nodes ?? []) : []
    const tokens = tokensRes.status === 'fulfilled' ? (tokensRes.value.data.tokens ?? []) : []
    const deployments =
      deploymentsRes.status === 'fulfilled' ? (deploymentsRes.value.data.deployments ?? []) : []
    const tasks = tasksRes.status === 'fulfilled' ? (tasksRes.value.data.tasks ?? []) : []
    const alerts = alertsRes.status === 'fulfilled' ? (alertsRes.value.data.alerts ?? []) : []
    const approvals =
      approvalsRes.status === 'fulfilled' ? (approvalsRes.value.data.approvals ?? []) : []
    const since = Date.now() - DAY_MS
    setHosts(nodes.length)
    setOnline(nodes.filter((node) => node.status === 'online').length)
    setFailed(
      tasks.filter(
        (task) => task.status === 'failed' && new Date(task.updated_at).getTime() >= since,
      ).length,
    )
    setFiring(alerts.filter((alert) => alert.state === 'firing').length)
    setPending(approvals.filter((row) => row.status === 'pending').length)
    const next: GuideStep[] = [
      {
        title: '创建加入令牌',
        detail: '在目标主机上安装并启动 opsx-agent，用一次性令牌把它接入平台。',
        to: '/tokens',
        action: '去创建令牌',
        done: tokens.length > 0 || nodes.length > 0,
      },
      {
        title: '确认主机在线',
        detail: '服务器列表里出现在线主机后，再按需要做基线。',
        to: '/nodes',
        action: '查看服务器',
        done: nodes.some((node) => node.status === 'online'),
      },
      {
        title: '部署第一个实例',
        detail: '从软件目录或安装包选择一个服务，部署到已经在线的主机。',
        to: '/instances',
        action: '去部署',
        done: deployments.length > 0,
      },
      {
        title: '确认运行结果',
        detail: '到任务里看这次部署是否成功，需要排障时再打开实时日志。',
        to: '/tasks',
        action: '查看任务',
        done: tasks.some((task) => task.status === 'succeeded'),
      },
    ]
    setSteps(next)
    if (!guideInitRef.current) {
      guideInitRef.current = true
      if (next.every((step) => step.done)) setGuideOpen(false)
    }
    setUpdatedAt(new Date())
    if (!quiet) setLoading(false)
  }, [])

  useEffect(() => {
    void load(false)
  }, [load])

  const cards = [
    { label: '在线主机', value: hosts === 0 ? '0' : `${online} / ${hosts}`, to: '/nodes' },
    { label: '近 24 小时失败任务', value: String(failed), to: '/tasks' },
    { label: '活跃告警', value: String(firing), to: '/alerts' },
    { label: '待处理审批', value: String(pending), to: '/approvals' },
  ]

  return (
    <div>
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
        <h1 style={{ margin: 0, fontSize: 20, fontWeight: 600 }}>概览</h1>
        <AutoRefreshControl
          onRefresh={load}
          loading={loading}
          updatedAt={updatedAt}
          storageKey="opsx.refresh.overview"
          defaultIntervalMs={15_000}
        />
      </div>
      <Row gutter={[16, 16]}>
        {cards.map((card) => (
          <Col key={card.label} xs={24} sm={12} lg={6}>
            <Card
              hoverable
              style={{ borderRadius: 12, border: '1px solid #eef0f3' }}
              onClick={() => navigate(card.to)}
            >
              <div style={{ fontSize: 13, color: '#6b7280' }}>{card.label}</div>
              <div style={{ marginTop: 8, fontSize: 28, fontWeight: 650, color: '#18181b' }}>{card.value}</div>
            </Card>
          </Col>
        ))}
      </Row>

      <Card
        style={{ marginTop: 16, borderRadius: 12, border: '1px solid #eef0f3' }}
        title="第一次使用"
        extra={
          <button
            type="button"
            onClick={() => setGuideOpen((open) => !open)}
            style={{
              border: 'none',
              background: 'transparent',
              color: '#5e6ad2',
              cursor: 'pointer',
              padding: 0,
            }}
          >
            {guideOpen ? '收起' : '展开'}
          </button>
        }
      >
        {guideOpen ? (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            {steps.map((step, index) => (
              <div
                key={step.title}
                style={{
                  display: 'flex',
                  gap: 12,
                  alignItems: 'flex-start',
                  padding: '12px 0',
                  borderTop: index === 0 ? 'none' : '1px solid #eef0f3',
                }}
              >
                <Tag color={step.done ? 'success' : 'default'} style={{ marginTop: 2 }}>
                  {step.done ? '已完成' : `步骤 ${index + 1}`}
                </Tag>
                <div style={{ flex: 1 }}>
                  <div style={{ fontWeight: 600, color: '#18181b' }}>{step.title}</div>
                  <div style={{ marginTop: 4, color: '#6b7280', fontSize: 13 }}>{step.detail}</div>
                </div>
                <button
                  type="button"
                  onClick={() => navigate(step.to)}
                  style={{
                    border: '1px solid #e5e7eb',
                    background: '#fff',
                    borderRadius: 8,
                    padding: '6px 10px',
                    cursor: 'pointer',
                    color: '#18181b',
                  }}
                >
                  {step.action}
                </button>
              </div>
            ))}
            <div style={{ color: '#6b7280', fontSize: 13 }}>
              接入、网关、密钥和备份可以等实例跑起来之后再看。它们在左侧「接入与配置」和「安全与系统」里。
            </div>
          </div>
        ) : (
          <div style={{ color: '#6b7280' }}>上手步骤已收起。需要时可以再展开。</div>
        )}
      </Card>
    </div>
  )
}
