import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Badge, Button, Card, Col, Empty, Row, Skeleton, Space, Table, Tag, Typography } from 'antd'
import {
  getSettings,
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
  const [allowedAccessModes, setAllowedAccessModes] = useState<string[]>(['ssh', 'agent'])
  const [allowedDeliveryModes, setAllowedDeliveryModes] = useState<string[]>([
    'direct',
    'push_bundle',
    'export_bundle',
  ])
  const [steps, setSteps] = useState<GuideStep[]>([])
  const [guideOpen, setGuideOpen] = useState(true)
  const [loading, setLoading] = useState(false)
  const [updatedAt, setUpdatedAt] = useState<Date | null>(null)
  const guideInitRef = useRef(false)

  const load = useCallback(async (quiet = false) => {
    if (!quiet) setLoading(true)
    const [nodesRes, deploymentsRes, tasksRes, alertsRes, approvalsRes, subsRes, regsRes, settingsRes] =
      await Promise.allSettled([
        listNodes(),
        listDeployments(),
        listTasks(),
        listAlerts(),
        listApprovals(),
        listStoreSubmissions('pending_review'),
        listRegistries(),
        getSettings(),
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

    let nextAccessModes = ['ssh', 'agent']
    if (settingsRes.status === 'fulfilled') {
      const s = settingsRes.value.data.settings ?? {}
      const d = settingsRes.value.data.defaults ?? {}
      const rawAccess = (s.allowed_access_modes ?? d.allowed_access_modes ?? '').split(',').map((x) => x.trim()).filter(Boolean)
      if (rawAccess.length > 0) {
        nextAccessModes = rawAccess
        setAllowedAccessModes(rawAccess)
      }
      const rawDelivery = (s.allowed_delivery_modes ?? d.allowed_delivery_modes ?? '').split(',').map((x) => x.trim()).filter(Boolean)
      if (rawDelivery.length > 0) {
        setAllowedDeliveryModes(rawDelivery)
      }
    }
    const agentAllowed = nextAccessModes.includes('agent')

    setNodes(nextNodes)
    setDeployments(nextDeps)
    setTasks(nextTasks)
    setFiring(nextAlerts.filter((a) => a.state === 'firing').length)
    setPendingApprovals(nextApprovals.filter((r) => r.status === 'pending').length)
    setPendingSubs(nextSubs.length)

    const nextSteps: GuideStep[] = [
      {
        title: '接入第一台服务器',
        detail: agentAllowed
          ? '通过 SSH 无 Agent 纳管，或使用加入令牌安装常驻监控 Agent。'
          : '在服务器列表添加 SSH 主机并测试连通，无需安装常驻 Agent。',
        to: '/nodes',
        action: '前往服务器',
        done: nextNodes.some((n) => n.status === 'online' || n.access_mode === 'ssh'),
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
        detail: '支持直接部署、仅推送部署包或导出离线交付包，自动记录版本台账。',
        to: '/catalog',
        action: '逛应用商店',
        done: nextDeps.length > 0 || nextTasks.some((t) => Boolean(t.instance)),
      },
      {
        title: '追踪任务与运行状态',
        detail: '在任务中心查看实时日志，在应用实例页统一执行启停、升级、回滚与卸载。',
        to: '/tasks',
        action: '查看任务中心',
        done: nextTasks.some((t) => t.status === 'succeeded') || nextDeps.length > 0,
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

  const agentEnabled = allowedAccessModes.includes('agent')
  const onlineCount = useMemo(() => nodes.filter((n) => n.status === 'online').length, [nodes])
  const sshNodeCount = useMemo(() => nodes.filter((n) => n.access_mode === 'ssh').length, [nodes])
  const pendingSSHCount = useMemo(
    () => nodes.filter((n) => n.access_mode === 'ssh' && n.status === 'pending').length,
    [nodes],
  )
  const offlineCount = useMemo(
    () => nodes.filter((n) => n.status !== 'online' && !(n.access_mode === 'ssh' && n.status === 'pending')).length,
    [nodes],
  )
  const runningInstances = useMemo(
    () =>
      deployments.filter((d) => (d.nodes ?? []).length > 0 && (d.nodes ?? []).every((n) => n.status === 'running'))
        .length,
    [deployments],
  )
  const pushedInstances = useMemo(
    () => deployments.filter((d) => (d.nodes ?? []).some((n) => n.status === 'pushed')).length,
    [deployments],
  )
  const stoppedInstances = useMemo(
    () =>
      deployments.filter((d) => (d.nodes ?? []).length > 0 && (d.nodes ?? []).every((n) => n.status === 'stopped'))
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

  const deliveryLabelMap: Record<string, string> = {
    direct: '直接部署',
    push_bundle: '推包',
    export_bundle: '离线包',
  }

  const nodeSub = useMemo(() => {
    if (nodes.length === 0) return '暂未接入主机'
    const parts: string[] = []
    if (sshNodeCount > 0) parts.push(`SSH ${sshNodeCount}`)
    if (nodes.length - sshNodeCount > 0) parts.push(`Agent ${nodes.length - sshNodeCount}`)
    if (pendingSSHCount > 0) parts.push(`${pendingSSHCount} 台待测连通`)
    if (offlineCount > 0) parts.push(`${offlineCount} 台离线`)
    if (pendingSSHCount === 0 && offlineCount === 0) parts.push('全部在线')
    return parts.join(' · ')
  }, [nodes.length, sshNodeCount, pendingSSHCount, offlineCount])

  const instanceSub = useMemo(() => {
    if (deployments.length === 0) return '可在应用商店部署'
    const parts = [`${runningInstances} 运行中`]
    if (pushedInstances > 0) parts.push(`${pushedInstances} 已推送包`)
    if (stoppedInstances > 0) parts.push(`${stoppedInstances} 已停止`)
    return parts.join(' · ')
  }, [deployments.length, runningInstances, pushedInstances, stoppedInstances])

  const cards = [
    {
      label: agentEnabled ? '在线服务器' : '已纳管服务器',
      value: nodes.length === 0 ? '0' : `${onlineCount} / ${nodes.length}`,
      sub: nodeSub,
      accent: offlineCount > 0 ? '#d97706' : '#18181b',
      to: '/nodes',
    },
    {
      label: '应用实例',
      value: deployments.length === 0 ? '0' : `${runningInstances} / ${deployments.length}`,
      sub: instanceSub,
      accent: '#18181b',
      to: '/instances',
    },
    agentEnabled
      ? {
          label: '活跃告警',
          value: String(firing),
          sub: firing > 0 ? '有触发告警待处理' : '无活跃告警',
          accent: firing > 0 ? '#dc2626' : '#16a34a',
          to: '/alerts',
        }
      : {
          label: '当前交付策略',
          value: `${allowedDeliveryModes.length} 种`,
          sub: allowedDeliveryModes.map((m) => deliveryLabelMap[m] ?? m).join(' / '),
          accent: '#2563eb',
          to: '/settings',
        },
    {
      label: '待审核 / 待审批',
      value: String(pendingTotal),
      sub: `应用待审 ${pendingSubs} · 操作审批 ${pendingApprovals}`,
      accent: pendingTotal > 0 ? '#2563eb' : '#18181b',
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
        <div className="tabular-nums" style={{ fontSize: 13, color: 'var(--text-2)' }}>
          {updatedAt
            ? `已纳管 ${nodes.length} 台服务器 · ${deployments.length} 个应用实例`
            : '正在同步控制台运行状态…'}
        </div>
        <Space wrap>
          <AutoRefreshControl
            onRefresh={load}
            loading={loading}
            updatedAt={updatedAt}
            storageKey="opsx.refresh.overview"
            defaultIntervalMs={15_000}
          />
          <Button type="primary" onClick={() => navigate('/catalog')}>
            应用商店
          </Button>
        </Space>
      </div>

      <Row gutter={[16, 16]}>
        {cards.map((card) => (
          <Col key={card.label} xs={24} sm={12} lg={6}>
            <Card
              hoverable
              style={{ borderRadius: 10, border: '1px solid var(--border)' }}
              styles={{ body: { padding: '18px 20px' } }}
              onClick={() => navigate(card.to)}
            >
              {loading && !updatedAt ? (
                <Skeleton active paragraph={{ rows: 1 }} title={{ width: '50%' }} />
              ) : (
                <>
                  <div style={{ fontSize: 13, fontWeight: 500, color: '#64748b' }}>{card.label}</div>
                  <div
                    className="tabular-nums"
                    style={{
                      marginTop: 6,
                      fontSize: 28,
                      lineHeight: 1.2,
                      fontWeight: 650,
                      letterSpacing: '-0.02em',
                      color: card.accent,
                    }}
                  >
                    {card.value}
                  </div>
                  <div style={{ marginTop: 6, fontSize: 12, color: '#64748b' }}>{card.sub}</div>
                </>
              )}
            </Card>
          </Col>
        ))}
      </Row>

      <Row gutter={[16, 16]}>
        <Col xs={24} lg={14}>
          <Card
            title="最近任务动态"
            size="small"
            style={{ borderRadius: 10, border: '1px solid var(--border)', height: '100%' }}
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
            style={{ borderRadius: 10, border: '1px solid var(--border)', height: '100%' }}
            extra={
              <Space size={4}>
                <Button
                  type="link"
                  size="small"
                  onClick={() => navigate('/nodes?add_ssh=1')}
                >
                  添加 SSH 主机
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
                  onClick={() => navigate('/nodes?add_ssh=1')}
                >
                  添加 SSH 主机
                </Button>
              </Empty>
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column' }}>
                {nodes.slice(0, 6).map((n) => {
                  const isSSH = n.access_mode === 'ssh'
                  const isPendingSSH = isSSH && n.status === 'pending'
                  const badgeStatus =
                    n.status === 'online'
                      ? 'success'
                      : isPendingSSH
                        ? 'default'
                        : n.status === 'stopped'
                          ? 'warning'
                          : 'error'
                  const statusLabel =
                    n.status === 'online'
                      ? '在线'
                      : isPendingSSH
                        ? '待测连通'
                        : n.status === 'stopped'
                          ? '已停止'
                          : '离线'
                  const statusColor =
                    n.status === 'online'
                      ? '#15803d'
                      : isPendingSSH
                        ? 'var(--text-3)'
                        : n.status === 'stopped'
                          ? '#b45309'
                          : '#dc2626'
                  const metaParts = [isSSH ? 'SSH' : 'Agent']
                  if (n.group) metaParts.push(n.group)
                  return (
                    <div
                      key={n.id}
                      className="opsx-list-row"
                      onClick={() => navigate(`/nodes/${encodeURIComponent(n.id)}`)}
                    >
                      <Space size={10} style={{ minWidth: 0 }}>
                        <Badge status={badgeStatus} />
                        <div style={{ minWidth: 0 }}>
                          <div
                            style={{
                              fontWeight: 500,
                              fontSize: 14,
                              color: '#18181b',
                              overflow: 'hidden',
                              textOverflow: 'ellipsis',
                              whiteSpace: 'nowrap',
                            }}
                          >
                            {n.hostname}
                          </div>
                          <div style={{ fontSize: 12, color: 'var(--text-3)', fontFamily: 'var(--mono)' }}>
                            {n.ssh?.host || n.last_addr || n.id.slice(0, 12)}
                          </div>
                        </div>
                      </Space>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexShrink: 0 }}>
                        <span style={{ fontSize: 12, color: 'var(--text-3)' }}>
                          {metaParts.join(' · ')}
                        </span>
                        <span style={{ fontSize: 12, fontWeight: 500, color: statusColor }}>
                          {statusLabel}
                        </span>
                      </div>
                    </div>
                  )
                })}
              </div>
            )}
          </Card>
        </Col>
      </Row>

      <Card
        style={{ borderRadius: 10, border: '1px solid var(--border)' }}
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
                  padding: '12px 0',
                  borderTop: index === 0 ? 'none' : '1px solid var(--border-soft)',
                }}
              >
                <span
                  className="opsx-step-index"
                  style={{
                    background: step.done ? '#dcfce7' : '#f1f5f9',
                    color: step.done ? '#15803d' : '#475569',
                  }}
                >
                  {step.done ? '✓' : index + 1}
                </span>
                <div style={{ flex: 1, minWidth: 0 }}>
                  <div style={{ fontWeight: 600, color: '#18181b', fontSize: 14 }}>{step.title}</div>
                  <div style={{ marginTop: 2, color: 'var(--text-2)', fontSize: 13 }}>{step.detail}</div>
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
