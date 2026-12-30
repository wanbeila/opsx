import { useCallback, useEffect, useReducer, useState } from 'react'
import {
  Alert,
  Button,
  Checkbox,
  Form,
  Input,
  InputNumber,
  Modal,
  Popconfirm,
  Select,
  Space,
  Table,
  Tabs,
  Tag,
  Tooltip,
  Typography,
  message,
} from 'antd'
import type { TableProps } from 'antd'
import axios from 'axios'
import {
  apiErrorMessage,
  approvalHold,
  currentUser,
  deleteInstanceBackupSchedule,
  listInstanceBackupSources,
  listInstanceBackups,
  listInstanceBackupSchedules,
  notifyError,
  restoreInstanceBackup,
  restoreRedisInstanceBackup,
  retryWhenApproved,
  runInstanceBackupSchedule,
  saveInstanceBackupSchedule,
  verifyInstanceBackup,
  type InstanceBackupCandidate,
  type InstanceBackupScheduleView,
  type InstanceBackupView,
} from '../api/client'
import { TABLE_SCROLL_Y } from '../layout'

interface ScheduleFormValues {
  id: string
  deployment: string
  every_minutes: number
  keep: number
  same_disk_ack: boolean
}

const redisPackage = 'redis-7.4.2-1'

function packageEngine(id: string) {
  if (id === redisPackage) return 'Redis 7.4'
  if (id === 'mysql-8.0.40-1') return 'MySQL 8.0'
  if (id === 'postgres-16.6.0-1') return 'PostgreSQL 16'
  return id || '未知引擎'
}

function archiveEngine(kind: InstanceBackupView['kind']) {
  if (kind === 'redis_rdb') return 'Redis'
  if (kind === 'mysql_sql') return 'MySQL'
  if (kind === 'postgres_custom') return 'PostgreSQL'
}

function formatEvery(seconds: number): string {
  if (seconds >= 86400 && seconds % 86400 === 0) return `每 ${seconds / 86400} 天`
  if (seconds >= 3600 && seconds % 3600 === 0) return `每 ${seconds / 3600} 小时`
  if (seconds >= 60 && seconds % 60 === 0) return `每 ${seconds / 60} 分钟`
  return `每 ${seconds} 秒`
}

function formatTime(iso: string): string {
  if (!iso) return '-'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toLocaleString('zh-CN', { hour12: false })
}

function backupError(err: unknown, fallback: string) {
  if (axios.isAxiosError(err)) {
    if (err.response?.status === 403) return '无权执行此操作，请核对角色、部署、环境和节点组权限。'
    if (err.response?.status === 404) return '未找到对应记录，请刷新列表并检查保留策略。'
  }
  return apiErrorMessage(err, fallback)
}

interface PendingRestore {
  target: string
  approvalId: string
  approved?: boolean
}

interface RestoreProps {
  initial?: PendingRestore
  backup: InstanceBackupView
  onClose: (request?: PendingRestore) => void
  onSuccess: (destination: string) => void
}

function redisError(err: unknown, fallback: string) {
  if (axios.isCancel(err) || (axios.isAxiosError(err) && !err.response)) {
    const reason = axios.isCancel(err) ? '已取消请求' : '连接中断'
    return `${reason}，执行结果未知。请暂停重试，核对任务、审计和容器状态。`
  }
  return backupError(err, fallback)
}

function RedisRestoreModal({ backup, initial, onClose, onSuccess }: RestoreProps) {
  const [target, setTarget] = useState(initial?.target ?? '')
  const [pending, setPending] = useState(initial)
  const [failure, setFailure] = useState('')
  const [request, setRequest] = useState<AbortController>()
  useEffect(() => () => request?.abort(), [request])
  const valid = /^[a-z][a-z0-9-]{0,31}$/.test(target)
  const container = `opsx-redis-restore-${target}`

  const submit = async () => {
    if (!valid || request) return
    const controller = new AbortController()
    setRequest(controller)
    setFailure('')
    try {
      // Even a previously approved request needs an explicit execution click.
      const { status, data } = await restoreRedisInstanceBackup(backup.id, target, pending?.approvalId, controller.signal)
      const hold = approvalHold(data)
      if (!pending && status === 202 && hold && typeof hold.id === 'string' && hold.id.trim() &&
        (hold.status === 'pending' || hold.status === 'approved')) {
        setPending({ target, approvalId: hold.id, approved: hold.status === 'approved' })
      } else if (pending && status === 200 && data?.restored === true && data.id === backup.id &&
        data.target_instance === target && data.container === container) {
        onSuccess(container)
      } else {
        setPending(undefined)
        setFailure('未确认恢复结果，请核对审批记录和目标实例。')
      }
    } catch (err) {
      setPending(undefined)
      setFailure(redisError(err, pending ? 'Redis 恢复失败' : '恢复申请失败'))
    } finally {
      setRequest(undefined)
    }
  }

  return (
    <Modal
      title="恢复到隔离实例"
      open
      okText={pending ? '确认执行恢复' : '申请恢复'}
      cancelText={request ? (pending ? '取消恢复' : '取消请求') : '关闭'}
      okButtonProps={{ disabled: !valid || !!request, loading: !!request }}
      closable={!request}
      maskClosable={!request}
      keyboard={!request}
      onCancel={() => request ? request.abort() : onClose(pending)}
      onOk={() => void submit()}
    >
      <Typography.Paragraph>
        Redis RDB <Typography.Text code>{backup.id}</Typography.Text><br />
        部署 {backup.deployment_id} · 节点 {backup.node_id} · Redis 全部逻辑库
      </Typography.Paragraph>
      <Form layout="vertical">
        <Form.Item
          label="隔离实例短名"
          htmlFor="target_instance"
          validateStatus={target && !valid ? 'error' : undefined}
          extra="以小写字母开头，仅限小写字母、数字和连字符，最多 32 个字符。"
        >
          <Input
            id="target_instance"
            placeholder="例如 drill-01"
            value={target}
            disabled={!!request}
            onChange={(event) => {
              setTarget(event.target.value)
              setPending(undefined)
              setFailure('')
            }}
          />
        </Form.Item>
      </Form>
      <Space direction="vertical" style={{ width: '100%' }}>
        {valid && <Typography.Text>目标容器 <Typography.Text code>{container}</Typography.Text></Typography.Text>}
        <Alert
          type="warning"
          showIcon
          message="原节点独立容器，仅供检查，不对外开放端口"
          description="先为源实例创建保护性备份，失败即停止。键按原到期时刻自然过期。目标仅通过容器内套接字访问，不能切换业务。检查后请确认归属并人工清理容器和专属目录。"
        />
        {request ? (
          <Alert type="info" showIcon message={pending ? '正在执行恢复，最长 1 小时' : '正在提交恢复申请'} />
        ) : pending && (
          <Alert
            type="info"
            showIcon
            message={pending.approved ? '审批已通过，请确认目标' : '等待审批'}
            description={`申请 ID 为 ${pending.approvalId}。请确认另一账号已在「审批与审计 → 操作审批」核对目标并批准，再点击「确认执行恢复」。修改短名需重新申请。`}
          />
        )}
        {failure && (
          <Alert type="error" showIcon message={failure}
            description="暂停重试并保留现场。核对任务、审计和保护副本，检查目标容器、临时容器及专属目录是否残留。按完整 ID 和标签确认归属后再清理。"
          />
        )}
      </Space>
    </Modal>
  )
}

function RestoreModal({ backup, initial, onClose, onSuccess }: RestoreProps) {
  const [target, setTarget] = useState(initial?.target ?? '')
  const [pending, setPending] = useState(initial?.approvalId ?? '')
  const [failure, setFailure] = useState('')
  const [busy, setBusy] = useState(false)
  const mysql = backup.kind === 'mysql_sql'
  const valid = mysql
    ? /^[a-z][a-z0-9_]{0,63}$/.test(target) &&
      ![backup.database.toLowerCase(), 'mysql', 'sys', 'performance_schema', 'information_schema'].includes(target)
    : /^[a-z][a-z0-9_]{0,62}$/.test(target) &&
      ![backup.database, 'postgres', 'template0', 'template1'].includes(target)

  const submit = async () => {
    if (!valid || busy) return
    setBusy(true)
    setFailure('')
    try {
      const res = await retryWhenApproved((id) => restoreInstanceBackup(backup.id, target, id))
      const hold = approvalHold(res.data)
      if (res.status === 202 && hold) {
        setPending(hold.id)
      } else if (res.status === 200 && res.data?.restored === true &&
        res.data.id === backup.id && res.data.target_database === target) {
        onSuccess(res.data.target_database)
      } else {
        setPending('')
        setFailure('未确认恢复结果，请先核对审计记录和目标库状态。')
      }
    } catch (err) {
      setPending('')
      setFailure(backupError(err, '恢复失败，请检查归档和目标库状态。'))
    } finally {
      setBusy(false)
    }
  }

  return (
    <Modal
      title="恢复到新库"
      open
      okText={pending ? '确认执行恢复' : '申请恢复'}
      cancelText="关闭"
      confirmLoading={busy}
      okButtonProps={{ disabled: !valid }}
      cancelButtonProps={{ disabled: busy }}
      onCancel={() => {
        if (!busy) onClose(pending ? { target, approvalId: pending } : undefined)
      }}
      onOk={() => void submit()}
    >
      <Typography.Paragraph>
        {archiveEngine(backup.kind)} 备份 <Typography.Text code>{backup.id}</Typography.Text><br />
        部署 {backup.deployment_id} · 节点 {backup.node_id} · 源库 <strong>{backup.database}</strong>
      </Typography.Paragraph>
      <Form layout="vertical">
        <Form.Item
          label="新库名"
          htmlFor="target_database"
          validateStatus={target && !valid ? 'error' : undefined}
          extra={`使用小写字母开头，限小写字母、数字和下划线，最多 ${mysql ? 64 : 63} 个字符。不能使用源库名${mysql ? '（忽略大小写）' : ''}或系统库名。`}
        >
          <Input
            id="target_database"
            placeholder="例如 orders_copy"
            value={target}
            disabled={busy}
            onChange={(event) => {
              setTarget(event.target.value)
              setPending('')
              setFailure('')
            }}
          />
        </Form.Item>
      </Form>
      <Space direction="vertical" style={{ width: '100%' }}>
        <Alert
          type="warning"
          showIcon
          message="仅在原实例创建新库，已有库不会被覆盖"
          description={mysql
            ? '执行前自动为源库创建保护性备份，失败即停止。视图按 SQL SECURITY INVOKER 重建，调用者需有新库基表的读取权限。'
            : '执行前自动为源库创建保护性备份，失败即停止。请确认归档包含用户表等对象。'}
        />
        {pending && (
          <Alert
            type="info"
            showIcon
            message="等待审批"
            description={`申请 ID 为 ${pending}。请另一人在「审批与审计 → 操作审批」核对目标并批准，再点击「确认执行恢复」。修改新库名需重新申请。`}
          />
        )}
        {failure && (
          <Alert
            type="error"
            showIcon
            message={failure}
            description={mysql
              ? '请先停止重试，核查审计记录。系统不会自动删除残留新库，请 DBA 检查新库和本次临时账号（opsx_i_、opsx_v_）是否残留。'
              : '重试前请核查审计记录和是否残留新库，避免重复建库。'}
          />
        )}
      </Space>
    </Modal>
  )
}

export default function InstanceBackups() {
  const [messageApi, contextHolder] = message.useMessage()
  const [form] = Form.useForm<ScheduleFormValues>()
  const [schedules, setSchedules] = useState<InstanceBackupScheduleView[]>([])
  const [backups, setBackups] = useState<InstanceBackupView[]>([])
  const [sources, setSources] = useState<InstanceBackupCandidate[]>([])
  const [scheduleFilter, setScheduleFilter] = useState<string | undefined>()
  const [backupRevision, refreshBackups] = useReducer((revision: number) => revision + 1, 0)
  const [loadingSchedules, setLoadingSchedules] = useState(false)
  const [loadingBackups, setLoadingBackups] = useState(false)
  const [modalOpen, setModalOpen] = useState(false)
  const [editing, setEditing] = useState(false)
  const [saving, setSaving] = useState(false)
  const [role, setRole] = useState('')
  const canApply = ['admin', 'ops', 'release', 'sysadmin'].includes(role)
  const canDelete = role === 'admin' || role === 'release'
  const [runningID, setRunningID] = useState<string | null>(null)
  const [redisRun, setRedisRun] = useState<AbortController>()
  const [runFailure, setRunFailure] = useState('')
  useEffect(() => () => redisRun?.abort(), [redisRun])
  const [verifyingID, setVerifyingID] = useState<string | null>(null)
  const [restore, setRestore] = useState<InstanceBackupView>()
  const RestoreDialog = restore?.kind === 'redis_rdb' ? RedisRestoreModal : RestoreModal
  const [pendingRestores, setPendingRestores] = useState<Record<string, PendingRestore | undefined>>({})
  const [checks, setChecks] = useState<Record<string, boolean>>({})

  const loadSources = useCallback(async () => {
    try {
      const res = await listInstanceBackupSources()
      setSources(res.data.sources ?? [])
    } catch (err) {
      setSources([])
      notifyError(messageApi, err, '加载可备份实例失败')
    }
  }, [messageApi])

  const loadSchedules = useCallback(async () => {
    setLoadingSchedules(true)
    try {
      const res = await listInstanceBackupSchedules()
      setSchedules(res.data.schedules ?? [])
    } catch (err) {
      notifyError(messageApi, err, '加载实例备份计划失败')
    } finally {
      setLoadingSchedules(false)
    }
  }, [messageApi])

  useEffect(() => {
    void loadSchedules()
    void loadSources()
    currentUser().then((res) => setRole(res.data.role))
      .catch((err) => notifyError(messageApi, err, '无法加载角色权限'))
  }, [loadSchedules, loadSources, messageApi])

  useEffect(() => {
    let current = true
    setLoadingBackups(true)
    listInstanceBackups(scheduleFilter)
      .then(({ data }) => {
        if (current) setBackups(data.backups ?? [])
      })
      .catch(err => {
        if (current) notifyError(messageApi, err, '加载实例备份记录失败')
      })
      .finally(() => {
        if (current) setLoadingBackups(false)
      })
    return () => { current = false }
  }, [backupRevision, messageApi, scheduleFilter])

  const openSchedule = (sch?: InstanceBackupScheduleView) => {
    setEditing(Boolean(sch))
    form.setFieldsValue({
      id: sch?.id ?? '',
      deployment: sch?.deployment_id || undefined,
      every_minutes: sch ? Math.max(1, Math.round(sch.every_seconds / 60)) : 60,
      keep: sch?.keep ?? 7,
      same_disk_ack: Boolean(sch?.deployment_id && sch.same_disk_ack),
    })
    setModalOpen(true)
  }

  const handleSave = async () => {
    let values: ScheduleFormValues
    try {
      values = await form.validateFields()
    } catch {
      return
    }
    setSaving(true)
    try {
      await saveInstanceBackupSchedule({
        id: values.id.trim(),
        deployment: values.deployment.trim(),
        every_seconds: Math.max(60, Math.round(values.every_minutes * 60)),
        keep: values.keep,
        dest_kind: 'local',
        dest_path: 'instance-backups',
        dest_endpoint: '',
        verify: true,
        same_disk_ack: Boolean(values.same_disk_ack),
      })
      messageApi.success(editing ? '备份计划已更新' : '备份计划已创建')
      setModalOpen(false)
      void loadSchedules()
    } catch (err) {
      messageApi.error(backupError(err, '保存备份计划失败'))
    } finally {
      setSaving(false)
    }
  }

  const handleDeleteSchedule = async (id: string) => {
    try {
      await deleteInstanceBackupSchedule(id)
      messageApi.success('备份计划已删除')
      void loadSchedules()
    } catch (err) {
      notifyError(messageApi, err, '删除备份计划失败')
    }
  }

  const handleRunNow = async ({ id, package_id }: InstanceBackupScheduleView) => {
    if (runningID) return
    const redis = package_id === redisPackage
    const controller = redis ? new AbortController() : undefined
    setRedisRun(controller)
    if (redis) setRunFailure('')
    setRunningID(id)
    try {
      const res = await runInstanceBackupSchedule(id, { redis, signal: controller?.signal })
      const { backup } = res.data
      if (redis && (!backup?.id || backup.kind !== 'redis_rdb' || backup.schedule_id !== id)) {
        setRunFailure('未确认 Redis 备份结果，请核对任务、审计和容器状态。')
        return
      }
      const engine = archiveEngine(backup.kind)
      if (engine) {
        messageApi.success(`${engine} 备份完成（${backup.id}）`)
      } else if (backup.kind === 'metadata') {
        messageApi.info('已保存部署元数据，未备份业务数据')
      } else {
        messageApi.error('未知归档类型，请核对备份记录')
      }
      refreshBackups()
    } catch (err) {
      if (redis) setRunFailure(redisError(err, 'Redis 备份失败'))
      else messageApi.error(backupError(err, '立即备份失败'))
    } finally {
      setRunningID(null)
      setRedisRun(undefined)
    }
  }

  const closeRestore = (pending?: PendingRestore) => {
    if (restore) setPendingRestores((prev) => ({ ...prev, [restore.id]: pending }))
    setRestore(undefined)
  }

  const handleVerify = async (id: string) => {
    setVerifyingID(id)
    try {
      const { data } = await verifyInstanceBackup(id)
      const valid = data?.verified === true && data.id === id
      setChecks((prev) => ({ ...prev, [id]: valid }))
      if (!valid) messageApi.error('未确认归档完整性，请重试校验')
    } catch (err) {
      setChecks((prev) => ({ ...prev, [id]: false }))
      messageApi.error(backupError(err, '备份校验失败，请检查归档文件'))
    } finally {
      setVerifyingID(null)
    }
  }

  const scheduleColumns: TableProps<InstanceBackupScheduleView>['columns'] = [
    {
      title: '计划 ID',
      dataIndex: 'id',
      width: 160,
      render: (id: string) => <Typography.Text code>{id}</Typography.Text>,
    },
    {
      title: '关联部署 / 源库',
      key: 'source',
      width: 280,
      render: (_, sch) => sch.deployment_id ? (
        <div>
          <Tag>{packageEngine(sch.package_id)}</Tag>
          <strong>{sch.package_id === redisPackage ? 'Redis 全部逻辑库' : sch.database}</strong> · {sch.node_id}
          <div>{sch.deployment_id}</div>
        </div>
      ) : <span>{sch.deployment} <Tag color="warning">需编辑确认来源</Tag></span>,
    },
    {
      title: '周期',
      dataIndex: 'every_seconds',
      width: 110,
      render: (s: number) => formatEvery(s),
    },
    {
      title: '保留份数',
      dataIndex: 'keep',
      width: 90,
      render: (k: number) => `${k} 份`,
    },
    {
      title: '存储目标',
      key: 'dest',
      render: (_, sch) => (
        <Space size={6} wrap>
          <Tag color={sch.dest_kind === 's3' ? 'blue' : 'default'}>
            {sch.dest_kind === 's3' ? 'S3' : sch.deployment_id ? '控制面本地' : '本地/NFS'}
          </Tag>
          <Typography.Text code style={{ fontSize: 12 }}>
            {sch.dest_kind === 's3' ? `${sch.dest_endpoint}/${sch.dest_path}` : sch.dest_path}
          </Typography.Text>
          {sch.same_disk_ack && <Tag color="warning">同盘已确认</Tag>}
        </Space>
      ),
    },
    {
      title: '自动校验',
      dataIndex: 'verify',
      width: 90,
      render: (v: boolean, sch) => (sch.deployment_id || v ? <Tag color="success">开启</Tag> : <Tag>关闭</Tag>),
    },
    {
      title: '操作',
      key: 'actions',
      width: 220,
      render: (_, sch) => (
        <Space size={4}>
          <Button
            type="link"
            size="small"
            disabled={!canApply || !sch.deployment_id || !!runningID}
            loading={runningID === sch.id}
            onClick={() => void handleRunNow(sch)}
          >
            立即备份
          </Button>
          <Button type="link" size="small" disabled={!canApply} onClick={() => openSchedule(sch)}>
            编辑
          </Button>
          <Popconfirm
            disabled={!canDelete}
            title="删除备份计划？"
            description="已生成的历史备份记录不会被删除。"
            okText="删除"
            okButtonProps={{ danger: true }}
            cancelText="取消"
            onConfirm={() => void handleDeleteSchedule(sch.id)}
          >
            <Button type="link" size="small" danger disabled={!canDelete}>
              删除
            </Button>
          </Popconfirm>
        </Space>
      ),
    },
  ]

  const backupColumns: TableProps<InstanceBackupView>['columns'] = [
    {
      title: '备份 ID',
      dataIndex: 'id',
      width: 220,
      render: (id: string) => (
        <Typography.Text code style={{ fontSize: 12 }}>
          {id}
        </Typography.Text>
      ),
    },
    { title: '所属计划', dataIndex: 'schedule_id', width: 140 },
    {
      title: '归档类型',
      dataIndex: 'kind',
      width: 140,
      render: (kind: InstanceBackupView['kind']) => {
        if (kind === 'redis_rdb') return <Tag color="volcano">Redis RDB</Tag>
        const engine = archiveEngine(kind)
        return engine
          ? <Tag color={kind === 'mysql_sql' ? 'cyan' : 'blue'}>{engine} 数据</Tag>
          : <Tag>{kind === 'metadata' ? '部署元数据' : '未知类型'}</Tag>
      },
    },
    {
      title: '源库 / 节点 / 部署',
      key: 'source',
      width: 210,
      render: (_, b) => b.deployment_id ? (
        <Tooltip title={`包 ID　${b.package_id}`}>
          <div>
            <strong>{b.kind === 'redis_rdb' ? 'Redis 全部逻辑库' : b.database}</strong> · {b.node_id}
            <div>{b.deployment_id}</div>
          </div>
        </Tooltip>
      ) : '未知',
    },
    {
      title: '大小',
      dataIndex: 'size_bytes',
      width: 120,
      render: (size: number) => (size > 0 ? `${size.toLocaleString('zh-CN')} B` : '未知'),
    },
    {
      title: '归档路径',
      dataIndex: 'path',
      ellipsis: true,
      render: (p: string, b) => (
        <Tooltip title={p}>
          <span>
            <Tag>{b.dest_kind === 's3' ? 'S3' : archiveEngine(b.kind) ? '控制面本地' : b.dest_kind === 'local' ? '本地/NFS' : '未知'}</Tag>
            <Typography.Text code style={{ fontSize: 12 }}>
              {p}
            </Typography.Text>
          </span>
        </Tooltip>
      ),
    },
    {
      title: 'SHA-256',
      dataIndex: 'sha256',
      width: 170,
      render: (sha: string) => (
        <Typography.Text copyable={{ text: sha }} code style={{ fontSize: 12 }}>
          {sha.slice(0, 14)}…
        </Typography.Text>
      ),
    },
    {
      title: '创建时间',
      dataIndex: 'created_at',
      width: 175,
      render: formatTime,
    },
    {
      title: '本次手动校验',
      key: 'check',
      width: 118,
      fixed: 'right',
      render: (_, b) => checks[b.id] === undefined ? '未校验' : checks[b.id]
        ? <Tag color="success">校验通过</Tag> : <Tag color="error">校验失败</Tag>,
    },
    {
      title: '操作',
      key: 'actions',
      width: 232,
      fixed: 'right',
      render: (_, b) => (
        <Space size={4}>
          <Button
            type="link"
            size="small"
            disabled={!canApply}
            loading={verifyingID === b.id}
            onClick={() => void handleVerify(b.id)}
          >
            校验完整性
          </Button>
          {canApply && archiveEngine(b.kind) && (
            <Button
              type="link"
              size="small"
              onClick={() => setRestore(b)}
            >
              {b.kind === 'redis_rdb' ? '恢复到隔离实例' : '恢复到新库'}
            </Button>
          )}
        </Space>
      ),
    },
  ]

  return (
    <div>
      {contextHolder}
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
        <Typography.Text type="secondary" style={{ fontSize: 13 }}>
          管理应用实例的定时备份计划、校验与恢复
        </Typography.Text>
        <Space>
          <Button
            onClick={() => {
              void loadSources()
              void loadSchedules()
              refreshBackups()
            }}
          >
            刷新
          </Button>
          <Button type="primary" disabled={!canApply} onClick={() => openSchedule()}>
            新建备份计划
          </Button>
        </Space>
      </div>

      <Alert
        type="warning"
        showIcon
        message="PostgreSQL、MySQL 和 Redis 归档保存在控制面本地，未加密，仅用于合成数据演练"
        description="Redis 快照会增加源节点的内存和磁盘开销，请先检查余量。部署元数据仅记录部署配置，不含业务数据，仅可校验。"
        style={{ marginBottom: 16 }}
      />
      {redisRun && (
        <Alert
          type="info"
          showIcon
          message={`正在执行 Redis 备份（${runningID}），最长 1 小时`}
          action={<Button size="small" onClick={() => redisRun.abort()}>取消备份</Button>}
          style={{ marginBottom: 12 }}
        />
      )}
      {runFailure && <Alert type="error" showIcon message={runFailure} closable
        onClose={() => setRunFailure('')} style={{ marginBottom: 12 }} />}

      <Tabs
        items={[
          {
            key: 'schedules',
            label: `备份计划（${schedules.length}）`,
            children: (
              <Table
                rowKey="id"
                size="small"
                loading={loadingSchedules}
                columns={scheduleColumns}
                dataSource={schedules}
                scroll={{ x: 1140, y: TABLE_SCROLL_Y }}
                pagination={false}
              />
            ),
          },
          {
            key: 'backups',
            label: `备份记录（${backups.length}）`,
            children: (
              <div>
                <Space style={{ marginBottom: 12 }}>
                  <Select
                    allowClear
                    placeholder="按备份计划筛选"
                    style={{ width: 220 }}
                    value={scheduleFilter}
                    onChange={value => {
                      setBackups([])
                      setScheduleFilter(value)
                    }}
                    options={schedules.map((s) => ({
                      value: s.id,
                      label: `${s.id} (${s.deployment})`,
                    }))}
                  />
                </Space>
                <Table
                  rowKey="id"
                  size="small"
                  loading={loadingBackups}
                  columns={backupColumns}
                  dataSource={backups}
                  scroll={{ x: 1750, y: TABLE_SCROLL_Y }}
                  pagination={{ pageSize: 20, showSizeChanger: false }}
                />
              </div>
            ),
          },
        ]}
      />

      <Modal
        title={editing ? '编辑备份计划' : '新建备份计划'}
        open={modalOpen}
        onCancel={() => setModalOpen(false)}
        onOk={() => void handleSave()}
        confirmLoading={saving}
        okText="保存"
        cancelText="取消"
        width={560}
      >
        <Form form={form} layout="vertical">
          <Form.Item
            name="id"
            label="计划 ID"
            rules={[
              { required: true, whitespace: true, message: '请输入计划 ID' },
              { validator: (_, id) => !editing && schedules.some((sch) => sch.id === id?.trim())
                ? Promise.reject(new Error('计划 ID 已存在，请从列表编辑')) : Promise.resolve() },
            ]}
          >
            <Input placeholder="例如 pg-daily" disabled={editing} />
          </Form.Item>
          <Form.Item
            name="deployment"
            label="关联部署"
            extra="支持运行中的内置 PostgreSQL 16、MySQL 8.0 和 Redis 7.4 单节点 Compose 实例。需托管 SSH 凭据并确认主机指纹。MySQL 仅支持 InnoDB 基表及其同库普通视图，禁止并发 DDL。Redis 需托管密码，快照覆盖全部逻辑库，请预留源节点内存和磁盘空间。"
            rules={[
              { required: true, message: '请选择部署' },
              { validator: (_, id) => !id || sources.some((d) => d.deployment_id === id)
                ? Promise.resolve() : Promise.reject(new Error('原部署不可用，请检查实例状态和权限')) },
            ]}
          >
            <Select
              showSearch
              optionFilterProp="label"
              placeholder="选择要备份的数据库实例"
              notFoundContent="没有符合条件的实例"
              options={sources.map((d) => ({
                value: d.deployment_id,
                label: `${packageEngine(d.package_id)} · ${d.name} · ${d.package_id === redisPackage ? 'Redis 全部逻辑库' : d.database} · ${d.node_id} (${d.deployment_id})`,
              }))}
            />
          </Form.Item>
          <Space style={{ width: '100%' }} size={16}>
            <Form.Item
              name="every_minutes"
              label="备份间隔（分钟）"
              rules={[{ required: true, message: '至少 1 分钟' }]}
            >
              <InputNumber min={1} precision={0} style={{ width: 180 }} />
            </Form.Item>
            <Form.Item
              name="keep"
              label="保留份数"
              rules={[{ required: true, message: '至少保留 1 份' }]}
            >
              <InputNumber min={1} precision={0} max={365} style={{ width: 160 }} />
            </Form.Item>
          </Space>
          <Alert
            type="warning"
            showIcon
            message="固定保存到控制面数据目录下的 instance-backups，自动校验"
            description="归档未加密。与控制面数据同盘时，磁盘故障可能导致两者同时丢失。"
            style={{ marginBottom: 12 }}
          />
          <Form.Item
            name="same_disk_ack"
            valuePropName="checked"
            rules={[{ validator: (_, checked) => checked
              ? Promise.resolve() : Promise.reject(new Error('请确认同盘风险')) }]}
          >
            <Checkbox>已知晓风险，确认允许在同盘目录保存备份</Checkbox>
          </Form.Item>
        </Form>
      </Modal>
      {restore && (
        <RestoreDialog
          backup={restore}
          initial={pendingRestores[restore.id]}
          onClose={closeRestore}
          onSuccess={(destination) => {
            closeRestore()
            if (restore.kind === 'redis_rdb') {
              messageApi.success(`恢复成功，已创建隔离实例 ${destination}。请检查数据和 AOF，确认归属后人工清理。`, 10)
            } else {
              messageApi.success(`恢复成功，已创建新库 ${destination}`)
            }
            refreshBackups()
          }}
        />
      )}
    </div>
  )
}
