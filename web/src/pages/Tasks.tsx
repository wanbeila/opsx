import { useCallback, useEffect, useRef, useState } from 'react'
import {
  Button,
  Drawer,
  Popconfirm,
  Select,
  Space,
  Switch,
  Table,
  Tag,
  Timeline,
  Typography,
  message,
} from 'antd'
import {
  apiErrorMessage,
  cancelTask,
  getTask,
  listNodes,
  listTasks,
  type NodeView,
  type TaskEventView,
  type TaskView,
} from '../api/client'
import { TABLE_SCROLL_Y } from '../layout'

const statusColors: Record<string, string> = {
  pending: 'default',
  running: 'processing',
  succeeded: 'success',
  failed: 'error',
  cancelled: 'warning',
  unknown: 'gold',
}

const eventColors: Record<string, string> = {
  task_started: 'blue',
  step_started: 'blue',
  log: 'gray',
  step_succeeded: 'green',
  step_failed: 'red',
  task_succeeded: 'green',
  task_failed: 'red',
  task_cancelled: 'orange',
}

function formatTime(iso: string): string {
  if (!iso) return '-'
  return new Date(iso).toLocaleString('zh-CN', { hour12: false })
}

export default function Tasks() {
  const [tasks, setTasks] = useState<TaskView[]>([])
  const [nodes, setNodes] = useState<NodeView[]>([])
  const [nodeFilter, setNodeFilter] = useState<string>()
  const [statusFilter, setStatusFilter] = useState<string>()
  const [autoRefresh, setAutoRefresh] = useState(true)
  const [loading, setLoading] = useState(false)
  const [detail, setDetail] = useState<{ task: TaskView; events: TaskEventView[] } | null>(null)
  const [detailOpen, setDetailOpen] = useState(false)
  const timer = useRef<number>()

  const refresh = useCallback(async () => {
    setLoading(true)
    try {
      const res = await listTasks(nodeFilter, statusFilter)
      setTasks(res.data.tasks ?? [])
    } catch (err) {
      message.error(apiErrorMessage(err, '加载任务列表失败'))
    } finally {
      setLoading(false)
    }
  }, [nodeFilter, statusFilter])

  useEffect(() => {
    listNodes()
      .then((res) => setNodes(res.data.nodes ?? []))
      .catch(() => undefined)
  }, [])

  useEffect(() => {
    refresh()
  }, [refresh])

  useEffect(() => {
    if (!autoRefresh) return
    timer.current = window.setInterval(refresh, 5000)
    return () => window.clearInterval(timer.current)
  }, [autoRefresh, refresh])

  const openDetail = async (id: string) => {
    try {
      const res = await getTask(id)
      setDetail(res.data)
      setDetailOpen(true)
    } catch (err) {
      message.error(apiErrorMessage(err, '加载任务详情失败'))
    }
  }

  const doCancel = async (id: string) => {
    try {
      await cancelTask(id)
      message.success('已提交取消请求')
      refresh()
    } catch (err) {
      message.error(apiErrorMessage(err, '取消任务失败'))
    }
  }

  const columns = [
    {
      title: 'ID',
      dataIndex: 'id',
      render: (id: string) => (
        <Typography.Text code style={{ fontSize: 12 }}>
          {id.slice(0, 13)}…
        </Typography.Text>
      ),
    },
    { title: '节点', dataIndex: 'node_id', render: (v: string) => v.slice(0, 13) + '…' },
    { title: '实例', dataIndex: 'instance', render: (v: string) => v || '-' },
    {
      title: '状态',
      dataIndex: 'status',
      render: (s: string) => <Tag color={statusColors[s] ?? 'default'}>{s}</Tag>,
    },
    { title: '创建时间', dataIndex: 'created_at', render: formatTime },
    {
      title: '操作',
      render: (_: unknown, t: TaskView) =>
        t.status === 'running' || t.status === 'pending' ? (
          <Popconfirm title="确认取消该任务？" onConfirm={() => doCancel(t.id)}>
            <Button size="small" danger>
              取消
            </Button>
          </Popconfirm>
        ) : null,
    },
  ]

  return (
    <div>
      <Space style={{ marginBottom: 16 }} wrap>
        <Select
          allowClear
          placeholder="按节点过滤"
          style={{ width: 220 }}
          value={nodeFilter}
          onChange={setNodeFilter}
          options={nodes.map((n) => ({ value: n.id, label: `${n.hostname} (${n.id.slice(0, 8)})` }))}
        />
        <Select
          allowClear
          placeholder="按状态过滤"
          style={{ width: 160 }}
          value={statusFilter}
          onChange={setStatusFilter}
          options={['pending', 'running', 'succeeded', 'failed', 'cancelled', 'unknown'].map(
            (s) => ({ value: s, label: s }),
          )}
        />
        <span>
          自动刷新 <Switch size="small" checked={autoRefresh} onChange={setAutoRefresh} />
        </span>
        <Button onClick={refresh}>刷新</Button>
      </Space>
      <Table
        rowKey="id"
        size="small"
        loading={loading}
        columns={columns}
        dataSource={tasks}
        onRow={(t) => ({ onClick: () => openDetail(t.id), style: { cursor: 'pointer' } })}
        scroll={{ y: TABLE_SCROLL_Y }}
        pagination={{ pageSize: 20, showSizeChanger: false }}
      />
      <Drawer
        title={detail ? `任务 ${detail.task.id}` : '任务详情'}
        width={640}
        open={detailOpen}
        onClose={() => setDetailOpen(false)}
      >
        {detail && (
          <>
            <Space style={{ marginBottom: 16 }} wrap>
              <Tag color={statusColors[detail.task.status]}>{detail.task.status}</Tag>
              <span>节点：{detail.task.node_id}</span>
              <span>实例：{detail.task.instance || '-'}</span>
            </Space>
            <Timeline
              items={detail.events.map((ev) => ({
                color: eventColors[ev.type] ?? 'gray',
                children: (
                  <div>
                    <Space size={8} wrap>
                      <Typography.Text strong>{ev.type}</Typography.Text>
                      {ev.step_id && <Tag>{ev.step_id}</Tag>}
                      <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                        #{ev.seq} · {formatTime(ev.timestamp)}
                      </Typography.Text>
                    </Space>
                    {ev.message && (
                      <pre
                        style={{
                          margin: '4px 0',
                          fontSize: 12,
                          whiteSpace: 'pre-wrap',
                          wordBreak: 'break-all',
                          color: ev.type === 'step_failed' || ev.type === 'task_failed' ? '#dc2626' : undefined,
                        }}
                      >
                        {ev.message}
                      </pre>
                    )}
                    {ev.result && (
                      <details>
                        <summary style={{ fontSize: 12, cursor: 'pointer' }}>结果 JSON</summary>
                        <pre style={{ fontSize: 12, whiteSpace: 'pre-wrap' }}>
                          {JSON.stringify(ev.result, null, 2)}
                        </pre>
                      </details>
                    )}
                  </div>
                ),
              }))}
            />
          </>
        )}
      </Drawer>
    </div>
  )
}
