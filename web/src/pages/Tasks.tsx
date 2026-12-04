import { useCallback, useEffect, useMemo, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import {
  Alert,
  App,
  Button,
  Drawer,
  Form,
  Input,
  Modal,
  Popconfirm,
  Select,
  Space,
  Switch,
  Table,
  Tag,
  Timeline,
  Typography,
  Upload,
} from 'antd'
import {
  approvalHold,
  approvalPending,
  cancelTask,
  distributeFile,
  getTask,
  listNodes,
  listTasks,
  notifyError,
  retryWhenApproved,
  runAdhocCommand,
  type NodeView,
  type TaskEventView,
  type TaskView,
} from '../api/client'
import AutoRefreshControl from '../components/AutoRefreshControl'
import { TABLE_SCROLL_Y } from '../layout'

const statusMeta: Record<string, { label: string; color: string }> = {
  pending: { label: '等待中', color: 'default' },
  running: { label: '执行中', color: 'processing' },
  succeeded: { label: '已成功', color: 'success' },
  failed: { label: '失败', color: 'error' },
  cancelled: { label: '已取消', color: 'warning' },
  unknown: { label: '未知', color: 'gold' },
}

const eventMeta: Record<string, { label: string; color: string }> = {
  task_started: { label: '任务开始', color: 'blue' },
  step_started: { label: '步骤开始', color: 'blue' },
  log: { label: '日志输出', color: 'gray' },
  step_succeeded: { label: '步骤完成', color: 'green' },
  step_failed: { label: '步骤失败', color: 'red' },
  task_succeeded: { label: '任务完成', color: 'green' },
  task_failed: { label: '任务失败', color: 'red' },
  task_cancelled: { label: '任务取消', color: 'orange' },
}

function isActiveStatus(status?: string): boolean {
  return status === 'pending' || status === 'running'
}

function formatTime(iso: string): string {
  if (!iso) return '-'
  return new Date(iso).toLocaleString('zh-CN', { hour12: false })
}

// parseArgv splits a command line into argv tokens (supports single/double quotes).
function parseArgv(line: string): string[] {
  const tokens: string[] = []
  let current = ''
  let quote: '"' | "'" | null = null
  for (let i = 0; i < line.length; i++) {
    const ch = line[i]
    if (quote) {
      if (ch === quote) {
        quote = null
      } else {
        current += ch
      }
      continue
    }
    if (ch === '"' || ch === "'") {
      quote = ch
      continue
    }
    if (/\s/.test(ch)) {
      if (current.length > 0) {
        tokens.push(current)
        current = ''
      }
      continue
    }
    current += ch
  }
  if (current.length > 0) tokens.push(current)
  return tokens
}

function bytesToBase64(bytes: Uint8Array): string {
  let bin = ''
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i])
  }
  return window.btoa(bin)
}

async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const copy = new Uint8Array(bytes.byteLength)
  copy.set(bytes)
  const digest = await window.crypto.subtle.digest('SHA-256', copy.buffer)
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')
}

interface CommandFormValues {
  node_id: string
  command: string
}

interface FileFormValues {
  node_id: string
  path: string
  text?: string
}

export default function Tasks() {
  const { message } = App.useApp()
  const [searchParams, setSearchParams] = useSearchParams()
  const [tasks, setTasks] = useState<TaskView[]>([])
  const [nodes, setNodes] = useState<NodeView[]>([])
  const [nodeFilter, setNodeFilter] = useState<string>()
  const [statusFilter, setStatusFilter] = useState<string>()
  const [loading, setLoading] = useState(false)
  const [updatedAt, setUpdatedAt] = useState<Date | null>(null)
  const [detail, setDetail] = useState<{ task: TaskView; events: TaskEventView[] } | null>(null)
  const [detailOpen, setDetailOpen] = useState(false)
  const [detailRefreshing, setDetailRefreshing] = useState(false)
  const [errorsOnly, setErrorsOnly] = useState(false)

  const [cmdOpen, setCmdOpen] = useState(false)
  const [cmdSubmitting, setCmdSubmitting] = useState(false)
  const [cmdForm] = Form.useForm<CommandFormValues>()

  const [fileOpen, setFileOpen] = useState(false)
  const [fileSubmitting, setFileSubmitting] = useState(false)
  const [pickedFile, setPickedFile] = useState<File | null>(null)
  const [fileForm] = Form.useForm<FileFormValues>()

  const nodeNameById = useMemo(() => {
    const map: Record<string, string> = {}
    for (const n of nodes) {
      map[n.id] = n.hostname
    }
    return map
  }, [nodes])

  const refresh = useCallback(
    async (quiet = false) => {
      if (!quiet) setLoading(true)
      try {
        const res = await listTasks(nodeFilter, statusFilter)
        setTasks(res.data.tasks ?? [])
        setUpdatedAt(new Date())
      } catch (err) {
        if (!quiet) notifyError(message, err, '加载任务列表失败')
      } finally {
        if (!quiet) setLoading(false)
      }
    },
    [nodeFilter, statusFilter, message],
  )

  const openDetail = useCallback(
    async (id: string, quiet = false) => {
      if (!quiet) setDetailRefreshing(true)
      try {
        const res = await getTask(id)
        setDetail(res.data)
        setDetailOpen(true)
      } catch (err) {
        if (!quiet) notifyError(message, err, '加载任务详情失败')
      } finally {
        if (!quiet) setDetailRefreshing(false)
      }
    },
    [message],
  )

  useEffect(() => {
    listNodes()
      .then((res) => setNodes(res.data.nodes ?? []))
      .catch(() => undefined)
  }, [])

  useEffect(() => {
    void refresh(false)
  }, [refresh])

  // Deep-link support: /tasks?task_id=<id> opens the task drawer automatically.
  const queryTaskId = searchParams.get('task_id')
  useEffect(() => {
    if (!queryTaskId) return
    void openDetail(queryTaskId, false)
  }, [queryTaskId, openDetail])

  // Live polling for active tasks while the detail drawer is open.
  const activeDetailId = detailOpen ? detail?.task.id : undefined
  const activeDetailStatus = detailOpen ? detail?.task.status : undefined
  useEffect(() => {
    if (!activeDetailId || !isActiveStatus(activeDetailStatus)) return
    let stopped = false
    const timer = window.setInterval(async () => {
      if (stopped || document.hidden) return
      try {
        const res = await getTask(activeDetailId)
        if (stopped) return
        setDetail(res.data)
        if (!isActiveStatus(res.data.task.status)) {
          void refresh(true)
        }
      } catch {
        // Transient poll error; keep existing timeline visible.
      }
    }, 2000)
    return () => {
      stopped = true
      window.clearInterval(timer)
    }
  }, [activeDetailId, activeDetailStatus, refresh])

  const closeDetail = () => {
    setDetailOpen(false)
    setErrorsOnly(false)
    if (searchParams.has('task_id')) {
      const next = new URLSearchParams(searchParams)
      next.delete('task_id')
      setSearchParams(next, { replace: true })
    }
  }

  const visibleEvents = useMemo(() => {
    if (!detail) return []
    if (!errorsOnly) return detail.events
    return detail.events.filter((ev) => {
      if (ev.type !== 'log') return true
      const msg = (ev.message || '').toLowerCase()
      return msg.includes('error') || msg.includes('fail') || msg.includes('err') || msg.includes('失败')
    })
  }, [detail, errorsOnly])

  const copyTaskLogs = async () => {
    if (!detail) return
    const lines = detail.events.map((ev) => {
      const step = ev.step_id ? `[${ev.step_id}] ` : ''
      const body = ev.message ? `\n${ev.message}` : ''
      return `#${ev.seq} [${formatTime(ev.timestamp)}] ${step}${ev.type}${body}`
    })
    const header = `Task ${detail.task.id} (${detail.task.status}) · Node ${nodeNameById[detail.task.node_id] ?? detail.task.node_id}`
    try {
      await navigator.clipboard.writeText(`${header}\n${lines.join('\n')}`)
      message.success(`已复制 ${detail.events.length} 条任务日志`)
    } catch {
      message.error('复制失败，请检查浏览器剪贴板权限')
    }
  }

  const doCancel = async (id: string) => {
    try {
      await cancelTask(id)
      message.success('已提交取消请求')
      void refresh(true)
      if (detail?.task.id === id) {
        void openDetail(id, true)
      }
    } catch (err) {
      notifyError(message, err, '取消任务失败')
    }
  }

  const handleRunCommand = async () => {
    let values: CommandFormValues
    try {
      values = await cmdForm.validateFields()
    } catch {
      return
    }
    const argv = parseArgv(values.command.trim())
    if (argv.length === 0) {
      message.error('请输入要执行的命令及参数')
      return
    }
    setCmdSubmitting(true)
    try {
      const res = await retryWhenApproved((approvalId) =>
        runAdhocCommand({ node_id: values.node_id, argv }, approvalId),
      )
      if (approvalPending(res)) {
        const hold = approvalHold(res.data)
        message.info(
          `该命令不在节点只读白名单中，已发起两人审批（ID: ${hold?.id ?? '-'}），待「审批与审计 → 操作审批」批准后再次提交即可执行`,
        )
        return
      }
      message.success('临时命令任务已下发')
      setCmdOpen(false)
      cmdForm.resetFields()
      await refresh(true)
      if (res.data.task?.id) {
        void openDetail(res.data.task.id)
      }
    } catch (err) {
      notifyError(message, err, '下发临时命令失败')
    } finally {
      setCmdSubmitting(false)
    }
  }

  const handleDistributeFile = async () => {
    let values: FileFormValues
    try {
      values = await fileForm.validateFields()
    } catch {
      return
    }
    let bytes: Uint8Array
    if (pickedFile) {
      bytes = new Uint8Array(await pickedFile.arrayBuffer())
    } else if (values.text !== undefined && values.text.length > 0) {
      bytes = new TextEncoder().encode(values.text)
    } else {
      message.error('请选择本地文件或填写文件内容')
      return
    }
    if (!window.crypto?.subtle) {
      message.error('当前浏览器上下文不支持 WebCrypto SHA-256（请通过 HTTPS 或 localhost 访问）')
      return
    }
    setFileSubmitting(true)
    try {
      const sha = await sha256Hex(bytes)
      const content = bytesToBase64(bytes)
      const res = await distributeFile({
        node_id: values.node_id,
        path: values.path.trim(),
        sha256: sha,
        content,
      })
      message.success('文件分发任务已下发')
      setFileOpen(false)
      setPickedFile(null)
      fileForm.resetFields()
      await refresh(true)
      if (res.data.task?.id) {
        void openDetail(res.data.task.id)
      }
    } catch (err) {
      notifyError(message, err, '下发文件分发任务失败')
    } finally {
      setFileSubmitting(false)
    }
  }

  const renderNodeLabel = (nodeId: string) => {
    const hostname = nodeNameById[nodeId]
    if (!hostname) {
      return <Typography.Text code style={{ fontSize: 12 }}>{nodeId.slice(0, 13)}…</Typography.Text>
    }
    return (
      <Space size={6}>
        <span>{hostname}</span>
        <Typography.Text type="secondary" style={{ fontSize: 11, fontFamily: 'monospace' }}>
          {nodeId.slice(0, 8)}
        </Typography.Text>
      </Space>
    )
  }

  const columns = [
    {
      title: '任务 ID',
      dataIndex: 'id',
      width: 160,
      render: (id: string) => (
        <Typography.Text code style={{ fontSize: 12 }}>
          {id.slice(0, 13)}…
        </Typography.Text>
      ),
    },
    {
      title: '目标服务器',
      dataIndex: 'node_id',
      render: (v: string) => renderNodeLabel(v),
    },
    { title: '实例 / 动作', dataIndex: 'instance', render: (v: string) => v || '-' },
    {
      title: '状态',
      dataIndex: 'status',
      width: 110,
      render: (s: string) => {
        const meta = statusMeta[s] ?? { label: s, color: 'default' }
        return <Tag color={meta.color}>{meta.label}</Tag>
      },
    },
    { title: '创建时间', dataIndex: 'created_at', width: 175, render: formatTime },
    {
      title: '操作',
      width: 130,
      render: (_: unknown, t: TaskView) => (
        <Space size={4} onClick={(e) => e.stopPropagation()}>
          <Button type="link" size="small" onClick={() => void openDetail(t.id)}>
            日志
          </Button>
          {isActiveStatus(t.status) && (
            <Popconfirm title="确认取消该任务？" onConfirm={() => void doCancel(t.id)}>
              <Button type="link" size="small" danger>
                取消
              </Button>
            </Popconfirm>
          )}
        </Space>
      ),
    },
  ]

  const nodeOptions = nodes.map((n) => ({
    value: n.id,
    label: `${n.hostname} (${n.status === 'online' ? '在线' : '离线'} · ${n.id.slice(0, 8)})`,
  }))

  return (
    <div>
      <div
        style={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          marginBottom: 16,
          flexWrap: 'wrap',
          gap: 12,
        }}
      >
        <Space wrap>
          <Select
            allowClear
            placeholder="按服务器过滤"
            style={{ width: 220 }}
            value={nodeFilter}
            onChange={setNodeFilter}
            options={nodeOptions}
          />
          <Select
            allowClear
            placeholder="按状态过滤"
            style={{ width: 140 }}
            value={statusFilter}
            onChange={setStatusFilter}
            options={Object.entries(statusMeta).map(([value, meta]) => ({
              value,
              label: meta.label,
            }))}
          />
          <AutoRefreshControl
            onRefresh={refresh}
            loading={loading}
            updatedAt={updatedAt}
            storageKey="opsx.refresh.tasks"
            defaultIntervalMs={5_000}
          />
        </Space>
        <Space wrap>
          <Button onClick={() => setCmdOpen(true)}>执行临时命令</Button>
          <Button type="primary" onClick={() => setFileOpen(true)}>
            分发文件
          </Button>
        </Space>
      </div>

      <Table
        rowKey="id"
        size="small"
        loading={loading}
        columns={columns}
        dataSource={tasks}
        onRow={(t) => ({ onClick: () => void openDetail(t.id), style: { cursor: 'pointer' } })}
        scroll={{ y: TABLE_SCROLL_Y }}
        pagination={{ pageSize: 20, showSizeChanger: false, showTotal: (t) => `共 ${t} 条` }}
      />

      <Drawer
        title={
          detail ? (
            <Space size={8} wrap>
              <span>任务详情</span>
              <Typography.Text code style={{ fontSize: 12 }}>
                {detail.task.id.slice(0, 16)}
              </Typography.Text>
              {isActiveStatus(detail.task.status) && <Tag color="processing">实时追踪中…</Tag>}
            </Space>
          ) : (
            '任务详情'
          )
        }
        width={680}
        open={detailOpen}
        onClose={closeDetail}
        extra={
          detail && (
            <Space size={8} wrap>
              <Space size={4}>
                <Switch size="small" checked={errorsOnly} onChange={setErrorsOnly} />
                <span style={{ fontSize: 12, color: '#52525b' }}>仅关键步骤</span>
              </Space>
              <Button size="small" onClick={() => void copyTaskLogs()}>
                复制日志
              </Button>
              <Button
                size="small"
                loading={detailRefreshing}
                onClick={() => void openDetail(detail.task.id)}
              >
                刷新
              </Button>
              {isActiveStatus(detail.task.status) && (
                <Popconfirm title="确认取消该任务？" onConfirm={() => void doCancel(detail.task.id)}>
                  <Button size="small" danger>
                    取消任务
                  </Button>
                </Popconfirm>
              )}
            </Space>
          )
        }
      >
        {detail && (
          <>
            <Space style={{ marginBottom: 16 }} wrap>
              <Tag color={statusMeta[detail.task.status]?.color ?? 'default'}>
                {statusMeta[detail.task.status]?.label ?? detail.task.status}
              </Tag>
              <span>
                服务器：
                <Typography.Text strong>
                  {nodeNameById[detail.task.node_id] ?? detail.task.node_id}
                </Typography.Text>
              </span>
              <span>实例：{detail.task.instance || '-'}</span>
              <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                创建于 {formatTime(detail.task.created_at)}
              </Typography.Text>
              {errorsOnly && (
                <Tag color="blue" style={{ margin: 0 }}>
                  显示 {visibleEvents.length} / {detail.events.length} 条
                </Tag>
              )}
            </Space>
            <Timeline
              items={visibleEvents.map((ev) => {
                const em = eventMeta[ev.type] ?? { label: ev.type, color: 'gray' }
                const isFail = ev.type === 'step_failed' || ev.type === 'task_failed'
                return {
                  color: em.color,
                  children: (
                    <div>
                      <Space size={8} wrap>
                        <Typography.Text strong>{em.label}</Typography.Text>
                        {ev.step_id && <Tag>{ev.step_id}</Tag>}
                        <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                          #{ev.seq} · {formatTime(ev.timestamp)}
                        </Typography.Text>
                      </Space>
                      {ev.message && (
                        <pre
                          style={{
                            margin: '6px 0',
                            padding: '8px 10px',
                            background: isFail ? '#fef2f2' : '#f8fafc',
                            border: `1px solid ${isFail ? '#fecaca' : '#e2e8f0'}`,
                            borderRadius: 6,
                            fontSize: 12,
                            fontFamily: 'var(--mono)',
                            whiteSpace: 'pre-wrap',
                            wordBreak: 'break-all',
                            color: isFail ? '#b91c1c' : '#1e293b',
                          }}
                        >
                          {ev.message}
                        </pre>
                      )}
                      {ev.result && (
                        <details>
                          <summary style={{ fontSize: 12, cursor: 'pointer', color: '#6b7280' }}>
                            查看返回 JSON
                          </summary>
                          <pre
                            style={{
                              fontSize: 12,
                              fontFamily: 'var(--mono)',
                              whiteSpace: 'pre-wrap',
                              background: '#f8fafc',
                              border: '1px solid #e2e8f0',
                              borderRadius: 6,
                              padding: '8px 10px',
                              marginTop: 4,
                            }}
                          >
                            {JSON.stringify(ev.result, null, 2)}
                          </pre>
                        </details>
                      )}
                    </div>
                  ),
                }
              })}
            />
          </>
        )}
      </Drawer>

      <Modal
        title="执行临时命令"
        open={cmdOpen}
        onCancel={() => setCmdOpen(false)}
        onOk={() => void handleRunCommand()}
        confirmLoading={cmdSubmitting}
        okText="下发执行"
        cancelText="取消"
        width={560}
      >
        <Alert
          type="info"
          showIcon
          style={{ marginBottom: 16 }}
          message="不通过 shell 执行（禁止 sh/bash/cmd/powershell）。只读白名单命令免审批，其余命令需 command.exec 两人审批且受节点本地策略约束。"
        />
        <Form<CommandFormValues> form={cmdForm} layout="vertical">
          <Form.Item
            name="node_id"
            label="目标服务器"
            rules={[{ required: true, message: '请选择目标服务器' }]}
          >
            <Select showSearch placeholder="选择服务器" options={nodeOptions} />
          </Form.Item>
          <Form.Item
            name="command"
            label="命令与参数（直接传 argv，支持引号）"
            rules={[{ required: true, whitespace: true, message: '请输入命令' }]}
          >
            <Input
              placeholder="例如 df -h 或 systemctl status opsx-agent"
              style={{ fontFamily: "'JetBrains Mono', monospace" }}
            />
          </Form.Item>
        </Form>
      </Modal>

      <Modal
        title="分发文件到服务器"
        open={fileOpen}
        onCancel={() => {
          setFileOpen(false)
          setPickedFile(null)
        }}
        onOk={() => void handleDistributeFile()}
        confirmLoading={fileSubmitting}
        okText="计算 SHA-256 并分发"
        cancelText="取消"
        width={580}
      >
        <Alert
          type="info"
          showIcon
          style={{ marginBottom: 16 }}
          message="审计日志只记录目标路径与 SHA-256，不记录文件内容；写入路径仍受节点 /etc/opsx/policy.yaml 允许目录约束。"
        />
        <Form<FileFormValues> form={fileForm} layout="vertical">
          <Form.Item
            name="node_id"
            label="目标服务器"
            rules={[{ required: true, message: '请选择目标服务器' }]}
          >
            <Select showSearch placeholder="选择服务器" options={nodeOptions} />
          </Form.Item>
          <Form.Item
            name="path"
            label="目标绝对路径"
            rules={[{ required: true, whitespace: true, message: '请输入目标路径' }]}
          >
            <Input
              placeholder="例如 /opt/opsx/shared/app.conf"
              style={{ fontFamily: "'JetBrains Mono', monospace" }}
            />
          </Form.Item>
          <Form.Item label="方式一：选择本地文件">
            <Space wrap>
              <Upload
                showUploadList={false}
                beforeUpload={(file) => {
                  setPickedFile(file)
                  return false
                }}
              >
                <Button>选择本地文件</Button>
              </Upload>
              {pickedFile ? (
                <Space size={6}>
                  <Typography.Text style={{ fontSize: 12 }}>
                    {pickedFile.name}（{pickedFile.size} 字节）
                  </Typography.Text>
                  <Button size="small" type="link" danger onClick={() => setPickedFile(null)}>
                    清除
                  </Button>
                </Space>
              ) : (
                <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                  未选择文件时将使用下方文本内容
                </Typography.Text>
              )}
            </Space>
          </Form.Item>
          <Form.Item name="text" label="方式二：直接粘贴文本内容（未选文件时生效）">
            <Input.TextArea
              rows={5}
              placeholder="粘贴配置文件或文本内容..."
              style={{ fontFamily: "'JetBrains Mono', monospace", fontSize: 12 }}
            />
          </Form.Item>
        </Form>
      </Modal>
    </div>
  )
}
