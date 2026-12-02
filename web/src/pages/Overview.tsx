import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Badge, Button, Card, Col, Empty, Row, Space, Table, Tag, Typography } from 'antd'
import {
  listAlerts,
  listApprovals,
  listDeployments,
  listNodes,
  listRegistries,
  listStoreSubmissions,
  listTasks,
  type DeploymentView,
  type NodeView,
  type TaskView,
} from '../api/client'
import AutoRefreshControl from '../components/AutoRefreshControl'

interface GuideStep {
  title: string
  detail: string
  to: string
  action: string
  done: boolean
}

const taskStatusMeta: Record<string, { label: string; color: string }> = {
  pending: { label: '等待中', color: 'default' },
  running: { label: '执行中', color: 'processing' },
  succeeded: { label: '已成功', color: 'success' },
  failed: { label: '失败', color: 'error' },
  cancelled: { label: '已取消', color: 'warning' },
  unknown: { label: '未知', color: 'gold' },
}

function formatTime(iso: string): string {
  if (!iso) return '-'
  return new Date(iso).toLocaleString('zh-CN', { hour12: false })
}

export default function Overview() {
  const navigate = useNavigate()
  const [nodes, setNodes] = useState<NodeView[]>([])
  const [deployments, setDeployments] = useState<DeploymentView[]>([])
  const [tasks, setTasks] = useState<TaskView[]>([])
  const [firing, setFiring] = useState(0)
  const [pendingApprovals, setPendingApprovals] = useState(0)
  const [pendingSubs, setPendingSubs] = useState(0)
  const [steps, setSteps] = useState<GuideStep[]>([])
  const [guideOpen, setGuideOpen] = useState(true)
  const [loading, setLoading] = useState(false)
  const [updatedAt, setUpdatedAt] = useState<Date | null>(null)
  const guideInitRef = useRef(false)

  const load = useCallback(async (quiet = false) => {
    if (!quiet) setLoading(true)
    const [nodesRes, deploymentsRes, tasksRes, alertsRes, approvalsRes, subsRes, regsRes] =
      await Promise.allSettled([
        listNodes(),
        listDeployments(),
        listTasks(),
        listAlerts(),
        listApprovals(),
        listStoreSubmissions('pending_review'),
        listRegistries(),
      ])
    const nextNodes = nodesRes.status === 'fulfilled' ? (nodesRes.value.data.nodes ?? []) : []
    const nextDeps =
      deploymentsRes.status === 'fulfilled' ? (deploymentsRes.value.data.deployments ?? []) : []
    const nextTasks = tasksRes.status === 'fulfilled' ? (tasksRes.value.data.tasks ?? []) : []
    const nextAlerts = alertsRes.status === 'fulfilled' ? (alertsRes.value.data.alerts ?? []) : []
    const nextApprovals =
      approvalsRes.status === 'fulfilled' ? (approvalsRes.value.data.approvals ?? []) : []
    const nextSubs = subsRes.status === 'fulfilled' ? (subsRes.value.data.submissions ?? []) : []
    const nextRegs = regsRes.status === 'fulfilled' ? (regsRes.value.data.registries ?? []) : []

    setNodes(nextNodes)
    setDeployments(nextDeps)
    setTasks(nextTasks)
    setFiring(nextAlerts.filter((a) => a.state === 'firing').length)
    setPendingApprovals(nextApprovals.filter((r) => r.status === 'pending').length)
    setPendingSubs(nextSubs.length)

    const nextSteps: GuideStep[] = [
      {
        title: '接入第一台服务器',
        detail: '通过 SSH 一键纳管或加入令牌安装 opsx-agent，让目标主机在线。',
        to: '/nodes',
        action: '前往服务器',
        done: nextNodes.some((n) => n.status === 'online'),
      },
      {
        title: '配置外部镜像仓库（可选）',
        detail: '登记华为云 SWR、阿里云 ACR、腾讯云 TCR 或自建 Harbor 凭证，供在线拉取与离线导出使用。',
        to: '/registries',
        action: '配置镜像仓库',
        done: nextRegs.length > 0,
      },
      {
        title: '从应用商店部署应用',
        detail: '选择运行环境（如 Docker 引擎）或业务应用，先跑环境体检再一键部署。',
        to: '/catalog',
        action: '逛应用商店',
        done: nextDeps.length > 0 || nextTasks.some((t) => Boolean(t.instance)),
      },
      {
        title: '追踪任务与运行状态',
        detail: '在任务中心实时查看部署步骤与日志，部署完成后可在应用实例页统一升级与回滚。',
        to: '/tasks',
        action: '查看任务中心',
        done: nextTasks.some((t) => t.status === 'succeeded'),
      },
    ]
    setSteps(nextSteps)
    if (!guideInitRef.current) {
      guideInitRef.current = true
      if (nextSteps.every((s) => s.done)) setGuideOpen(false)
    }
    setUpdatedAt(new Date())
    if (!quiet) setLoading(false)
  }, [])

  useEffect(() => {
    void load(false)
  }, [load])

  const onlineCount = useMemo(() => nodes.filter((n) => n.status === 'online').length, [nodes])
  const runningInstances = useMemo(
    () =>
      deployments.filter((d) => (d.nodes ?? []).length > 0 && (d.nodes ?? []).every((n) => n.status === 'running'))
        .length,
    [deployments],
  )
  const nodeNameById = useMemo(() => {
    const map: Record<string, string> = {}
    for (const n of nodes) map[n.id] = n.hostname
    return map
  }, [nodes])
  const recentTasks = useMemo(() => tasks.slice(0, 6), [tasks])
  const pendingTotal = pendingSubs + pendingApprovals

  const cards = [
    {
      label: '在线服务器',
      value: nodes.length === 0 ? '0' : `${onlineCount} / ${nodes.length}`,
      sub: nodes.length === 0 ? '暂未接入主机' : onlineCount === nodes.length ? '全部在线' : `${nodes.length - onlineCount} 台离线`,
      accent: nodes.length > 0 && onlineCount < nodes.length ? '#d97706' : '#18181b',
      to: '/nodes',
    },
    {
      label: '应用实例',
      value: deployments.length === 0 ? '0' : `${runningInstances} / ${deployments.length}`,
      sub: deployments.length === 0 ? '可在应用商店一键部署' : `${runningInstances} 个全部运行中`,
      accent: '#18181b',
      to: '/instances',
    },
    {
      label: '活跃告警',
      value: String(firing),
      sub: firing > 0 ? '建议优先处理触发告警' : '当前无触发告警',
      accent: firing > 0 ? '#dc2626' : '#16a34a',
      to: '/alerts',
    },
    {
      label: '待审核 / 待审批',
      value: String(pendingTotal),
      sub: `应用待审 ${pendingSubs} · 操作审批 ${pendingApprovals}`,
      accent: pendingTotal > 0 ? '#5e6ad2' : '#18181b',
      to: pendingSubs > 0 ? '/catalog' : '/approvals',
    },
  ]

  return (
    <Space direction="vertical" size={16} style={{ width: '100%' }}>
      <div
        style={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          gap: 12,
          flexWrap: 'wrap',
        }}
      >
        <Typography.Text type="secondary" style={{ fontSize: 13 }}>
          全局运行态势与常用入口
        </Typography.Text>
        <Space wrap>
          <AutoRefreshControl
            onRefresh={load}
            loading={loading}
            updatedAt={updatedAt}
            storageKey="opsx.refresh.overview"
            defaultIntervalMs={15_000}
          />
          <Button type="primary" onClick={() => navigate('/catalog')}>
            打开应用商店
          </Button>
        </Space>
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
              <div style={{ marginTop: 6, fontSize: 28, fontWeight: 650, color: card.accent }}>
                {card.value}
              </div>
              <div style={{ marginTop: 4, fontSize: 12, color: '#9ca3af' }}>{card.sub}</div>
            </Card>
          </Col>
        ))}
      </Row>

      <Row gutter={[16, 16]}>
        <Col xs={24} lg={14}>
          <Card
            title="最近任务动态"
            size="small"
            style={{ borderRadius: 12, border: '1px solid #eef0f3', height: '100%' }}
            extra={
              <Button type="link" size="small" onClick={() => navigate('/tasks')}>
                全部任务 →
              </Button>
            }
          >
            {recentTasks.length === 0 ? (
              <Empty
                image={Empty.PRESENTED_IMAGE_SIMPLE}
                description="还没有任务记录"
                style={{ margin: '24px 0' }}
              >
                <Button size="small" type="primary" onClick={() => navigate('/catalog')}>
                  去应用商店部署
                </Button>
              </Empty>
            ) : (
              <Table<TaskView>
                rowKey="id"
                size="small"
                pagination={false}
                dataSource={recentTasks}
                onRow={(t) => ({
                  onClick: () => navigate(`/tasks?task_id=${encodeURIComponent(t.id)}`),
                  style: { cursor: 'pointer' },
                })}
                columns={[
                  {
                    title: '服务器',
                    dataIndex: 'node_id',
                    render: (v: string) => nodeNameById[v] ?? `${v.slice(0, 10)}…`,
                  },
                  {
                    title: '实例 / 动作',
                    dataIndex: 'instance',
                    render: (v: string) => v || '-',
                  },
                  {
                    title: '状态',
                    dataIndex: 'status',
                    width: 96,
                    render: (s: string) => {
                      const m = taskStatusMeta[s] ?? { label: s, color: 'default' }
                      return <Tag color={m.color}>{m.label}</Tag>
                    },
                  },
                  {
                    title: '时间',
                    dataIndex: 'created_at',
                    width: 155,
                    render: (v: string) => (
                      <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                        {formatTime(v)}
                      </Typography.Text>
                    ),
                  },
                ]}
              />
            )}
          </Card>
        </Col>

        <Col xs={24} lg={10}>
          <Card
            title={`服务器快览（${onlineCount}/${nodes.length} 在线）`}
            size="small"
            style={{ borderRadius: 12, border: '1px solid #eef0f3', height: '100%' }}
            extra={
              <Space size={4}>
                <Button
                  type="link"
                  size="small"
                  onClick={() => navigate('/port-forwards?tab=ssh&bootstrap=1')}
                >
                  SSH 纳管
                </Button>
                <Button type="link" size="small" onClick={() => navigate('/nodes')}>
                  全部 →
                </Button>
              </Space>
            }
          >
            {nodes.length === 0 ? (
              <Empty
                image={Empty.PRESENTED_IMAGE_SIMPLE}
                description="还没有接入服务器"
                style={{ margin: '24px 0' }}
              >
                <Button
                  size="small"
                  type="primary"
                  onClick={() => navigate('/port-forwards?tab=ssh&bootstrap=1')}
                >
                  SSH 一键纳管
                </Button>
              </Empty>
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                {nodes.slice(0, 6).map((n) => (
                  <div
                    key={n.id}
                    onClick={() => navigate(`/nodes/${encodeURIComponent(n.id)}`)}
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'center',
                      padding: '8px 10px',
                      borderRadius: 8,
                      border: '1px solid #f1f5f9',
                      cursor: 'pointer',
                    }}
                  >
                    <Space size={8}>
                      <Badge
                        status={n.status === 'online' ? 'success' : n.status === 'stopped' ? 'warning' : 'error'}
                      />
                      <div>
                        <div style={{ fontWeight: 500, fontSize: 13 }}>{n.hostname}</div>
                        <div style={{ fontSize: 11, color: '#9ca3af', fontFamily: 'monospace' }}>
                          {n.last_addr || n.id.slice(0, 12)}
                        </div>
                      </div>
                    </Space>
                    <Space size={4}>
                      {n.group && <Tag style={{ margin: 0 }}>{n.group}</Tag>}
                      <Tag color={n.status === 'online' ? 'green' : 'default'} style={{ margin: 0 }}>
                        {n.status === 'online' ? '在线' : '离线'}
                      </Tag>
                    </Space>
                  </div>
                ))}
              </div>
            )}
          </Card>
        </Col>
      </Row>

      <Card
        style={{ borderRadius: 12, border: '1px solid #eef0f3' }}
        title="快速上手指南"
        size="small"
        extra={
          <Button type="link" size="small" onClick={() => setGuideOpen((open) => !open)}>
            {guideOpen ? '收起' : '展开'}
          </Button>
        }
      >
        {guideOpen ? (
          <div style={{ display: 'flex', flexDirection: 'column' }}>
            {steps.map((step, index) => (
              <div
                key={step.title}
                style={{
                  display: 'flex',
                  gap: 12,
                  alignItems: 'center',
                  padding: '10px 0',
                  borderTop: index === 0 ? 'none' : '1px solid #eef0f3',
                }}
              >
                <Tag color={step.done ? 'success' : 'default'} style={{ margin: 0 }}>
                  {step.done ? '已完成' : `步骤 ${index + 1}`}
                </Tag>
                <div style={{ flex: 1 }}>
                  <div style={{ fontWeight: 600, color: '#18181b', fontSize: 13 }}>{step.title}</div>
                  <div style={{ marginTop: 2, color: '#6b7280', fontSize: 12 }}>{step.detail}</div>
                </div>
                <Button size="small" onClick={() => navigate(step.to)}>
                  {step.action}
                </Button>
              </div>
            ))}
          </div>
        ) : (
          <Typography.Text type="secondary" style={{ fontSize: 13 }}>
            上手步骤已收起，随时可点击右上角展开。
          </Typography.Text>
        )}
      </Card>
    </Space>
  )
}
