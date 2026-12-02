import { useCallback, useEffect, useRef, useState } from 'react'
import {
  Alert,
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
  message,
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
  const [tasks, setTasks] = useState<TaskView[]>([])
  const [nodes, setNodes] = useState<NodeView[]>([])
  const [nodeFilter, setNodeFilter] = useState<string>()
  const [statusFilter, setStatusFilter] = useState<string>()
  const [autoRefresh, setAutoRefresh] = useState(true)
  const [loading, setLoading] = useState(false)
  const [detail, setDetail] = useState<{ task: TaskView; events: TaskEventView[] } | null>(null)
  const [detailOpen, setDetailOpen] = useState(false)
  const timer = useRef<number>()

  const [cmdOpen, setCmdOpen] = useState(false)
  const [cmdSubmitting, setCmdSubmitting] = useState(false)
  const [cmdForm] = Form.useForm<CommandFormValues>()

  const [fileOpen, setFileOpen] = useState(false)
  const [fileSubmitting, setFileSubmitting] = useState(false)
  const [pickedFile, setPickedFile] = useState<File | null>(null)
  const [fileForm] = Form.useForm<FileFormValues>()

  const refresh = useCallback(async () => {
    setLoading(true)
    try {
      const res = await listTasks(nodeFilter, statusFilter)
      setTasks(res.data.tasks ?? [])
    } catch (err) {
      notifyError(message, err, '加载任务列表失败')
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
      notifyError(message, err, '加载任务详情失败')
    }
  }

  const doCancel = async (id: string) => {
    try {
      await cancelTask(id)
      message.success('已提交取消请求')
      refresh()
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
          `该命令不在节点只读白名单中，已发起两人审批（ID: ${hold?.id ?? '-'}），待「审批」页批准后再次提交即可执行`,
        )
        return
      }
      message.success('临时命令任务已下发')
      setCmdOpen(false)
      cmdForm.resetFields()
      await refresh()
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
      await refresh()
      if (res.data.task?.id) {
        void openDetail(res.data.task.id)
      }
    } catch (err) {
      notifyError(message, err, '下发文件分发任务失败')
    } finally {
      setFileSubmitting(false)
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

  const nodeOptions = nodes.map((n) => ({
    value: n.id,
    label: `${n.hostname} (${n.id.slice(0, 8)})`,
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
            placeholder="按节点过滤"
            style={{ width: 220 }}
            value={nodeFilter}
            onChange={setNodeFilter}
            options={nodeOptions}
          />
          <Select
            allowClear
            placeholder="按状态过滤"
            style={{ width: 160 }}
            value={statusFilter}
            onChange={setStatusFilter}
            options={['pending', 'running', 'succeeded', 'failed', 'cancelled', 'unknown'].map((s) => ({
              value: s,
              label: s,
            }))}
          />
          <span>
            自动刷新 <Switch size="small" checked={autoRefresh} onChange={setAutoRefresh} />
          </span>
          <Button onClick={refresh}>刷新</Button>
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
            <input
              type="file"
              onChange={(e) => setPickedFile(e.target.files?.[0] ?? null)}
            />
            {pickedFile && (
              <div style={{ marginTop: 6, fontSize: 12, color: '#6b7280' }}>
                已选择：{pickedFile.name}（{pickedFile.size} 字节）
              </div>
            )}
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
