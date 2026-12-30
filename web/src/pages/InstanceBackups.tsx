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
  instanceBackupError,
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
import AppRestoreModal, { appBackupError, appScope, nginxPackage } from './AppRestoreModal'

interface ScheduleFormValues {
  id: string
  deployment: string
  every_minutes: number
  keep: number
  same_disk_ack: boolean
}

const redisPackage = 'redis-7.4.2-1'

function sourceLabel(source: Pick<InstanceBackupCandidate, 'package_id' | 'database'>) {
  if (source.package_id === redisPackage) return 'Redis 全部逻辑库'
  if (source.package_id === nginxPackage) return appScope(source.database)?.label ?? '未知站点范围'
  return source.database
}

function packageEngine(id: string) {
  if (id === nginxPackage) return 'Nginx 1.27'
  if (id === redisPackage) return 'Redis 7.4'
  if (id === 'mysql-8.0.40-1') return 'MySQL 8.0'
  if (id === 'postgres-16.6.0-1') return 'PostgreSQL 16'
  return id || '未知引擎'
}

function archiveEngine(kind: InstanceBackupView['kind']) {
  if (kind === 'app_tar') return 'Nginx 站点文件'
  if (kind === 'redis_rdb') return 'Redis'
  if (kind === 'mysql_sql') return 'MySQL'
  if (kind === 'postgres_custom') return 'PostgreSQL'
}

function supportedStorage(b: InstanceBackupView) {
  if (b.kind === 'metadata') return b.storage_format === 'plain_v0'
  return !!archiveEngine(b.kind) && (b.storage_format === 'plain_v0' || b.storage_format === 'sealed_v1')
}

function archiveStats(label: string, bytes: number, sha: string) {
  return (
    <div>
      {label} {bytes > 0 ? `${bytes.toLocaleString('zh-CN')} B` : '未知'}{' '}
      {sha && <Typography.Text copyable={{ text: sha }} code style={{ fontSize: 12 }}>
        {sha.slice(0, 14)}…
      </Typography.Text>}
    </div>
  )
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

interface PendingRestore {
  target: string
  approvalId: string
  approved?: boolean
}

export interface RestoreProps {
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
  return instanceBackupError(err, fallback)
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
      setFailure(instanceBackupError(err, '恢复失败，请检查归档和目标库状态。'))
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
  const selectedDeployment = Form.useWatch('deployment', form)
  const [schedules, setSchedules] = useState<InstanceBackupScheduleView[]>([])
  const [schedulerPaused, setSchedulerPaused] = useState(false)
  const [backups, setBackups] = useState<InstanceBackupView[]>([])
  const [sources, setSources] = useState<InstanceBackupCandidate[]>([])
  const selectedSource = sources.find(source => source.deployment_id === selectedDeployment)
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
  const [activeRun, setActiveRun] = useState<{ controller: AbortController; engine: string }>()
  const [runFailure, setRunFailure] = useState('')
  useEffect(() => () => activeRun?.controller.abort(), [activeRun])
  const [verifyingID, setVerifyingID] = useState<string | null>(null)
  const [restore, setRestore] = useState<InstanceBackupView>()
  const RestoreDialog = restore?.kind === 'app_tar' ? AppRestoreModal
    : restore?.kind === 'redis_rdb' ? RedisRestoreModal : RestoreModal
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
      setSchedulerPaused(res.data.scheduler_paused)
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
      messageApi.error(instanceBackupError(err, '保存备份计划失败'))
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

  const handleRunNow = async (schedule: InstanceBackupScheduleView) => {
    const { id, package_id } = schedule
    if (runningID) return
    const redis = package_id === redisPackage
    const app = package_id === nginxPackage
    const controller = redis || app ? new AbortController() : undefined
    if (controller) {
      setActiveRun({ controller, engine: app ? 'Nginx 站点文件' : 'Redis' })
      setRunFailure('')
    }
    setRunningID(id)
    try {
      const res = await runInstanceBackupSchedule(id, { redis, app, signal: controller?.signal })
      const backup = res.data?.backup
      if (app && (!backup?.id || backup.kind !== 'app_tar' || backup.schedule_id !== id ||
        backup.package_id !== package_id || backup.database !== schedule.database || !appScope(backup.database) ||
        backup.node_id !== schedule.node_id || backup.deployment_id !== schedule.deployment_id)) {
        setRunFailure('未确认 Nginx 备份结果，请核对任务、审计和归档来源。')
        return
      }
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
      if (app) setRunFailure(appBackupError(err, 'Nginx 站点文件备份失败'))
      else if (redis) setRunFailure(redisError(err, 'Redis 备份失败'))
      else messageApi.error(instanceBackupError(err, '立即备份失败'))
    } finally {
      setRunningID(null)
      setActiveRun(undefined)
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
      messageApi.error(instanceBackupError(err, '备份校验失败，请检查归档文件'))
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
      title: '关联部署 / 备份范围',
      key: 'source',
      width: 280,
      render: (_, sch) => sch.deployment_id ? (
        <div>
          <Tag>{packageEngine(sch.package_id)}</Tag>
          <strong>{sourceLabel(sch)}</strong> · {sch.node_id}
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
        if (kind === 'app_tar') return <Tag color="green">Nginx 站点文件</Tag>
        if (kind === 'redis_rdb') return <Tag color="volcano">Redis RDB</Tag>
        const engine = archiveEngine(kind)
        return engine
          ? <Tag color={kind === 'mysql_sql' ? 'cyan' : 'blue'}>{engine} 数据</Tag>
          : <Tag>{kind === 'metadata' ? '部署元数据' : '未知类型'}</Tag>
      },
    },
    {
      title: '保护状态',
      key: 'storage',
      width: 100,
      render: (_, b) => {
        if (!supportedStorage(b)) return <Tag color="error">未知格式</Tag>
        if (b.kind === 'metadata') return <Tag>仅校验</Tag>
        return b.storage_format === 'sealed_v1'
          ? <Tag color="success">已加密</Tag> : <Tag color="warning">历史明文</Tag>
      },
    },
    {
      title: '备份范围 / 节点 / 部署',
      key: 'source',
      width: 210,
      render: (_, b) => b.deployment_id ? (
        <Tooltip title={`包 ID　${b.package_id}`}>
          <div>
            <strong>{b.kind === 'app_tar' || b.kind === 'redis_rdb' ? sourceLabel(b) : b.database}</strong> · {b.node_id}
            <div>{b.deployment_id}</div>
          </div>
        </Tooltip>
      ) : '未知',
    },
    {
      title: '大小 / SHA-256',
      key: 'stats',
      width: 300,
      render: (_, b) => (
        <>
          {archiveStats('原文', b.size_bytes, b.sha256)}
          {b.storage_format === 'sealed_v1' && archiveStats('密文', b.stored_bytes, b.stored_sha256)}
        </>
      ),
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
            disabled={!canApply || !supportedStorage(b)}
            loading={verifyingID === b.id}
            onClick={() => void handleVerify(b.id)}
          >
            校验完整性
          </Button>
          {canApply && supportedStorage(b) && archiveEngine(b.kind) &&
            (b.kind !== 'app_tar' || (b.package_id === nginxPackage && appScope(b.database))) && (
            <Button
              type="link"
              size="small"
              onClick={() => setRestore(b)}
            >
              {b.kind === 'app_tar' ? '恢复到隔离副本' : b.kind === 'redis_rdb' ? '恢复到隔离实例' : '恢复到新库'}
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

      {schedulerPaused && (
        <Alert type="info" showIcon message="已暂停自动备份和清理，仍可手动执行" style={{ marginBottom: 12 }} />
      )}
      <Alert
        type="warning"
        showIcon
        message="新业务归档在控制面本地加密保存，历史明文保持原样。仅用于合成数据演练。"
        description="同盘故障可能同时丢失台账和归档。请异盘另存对应台账和归档，离线托管主密钥。Nginx 备份和恢复期间须暂停发布和外部写入。Redis 快照会增加源节点的内存和磁盘开销，请先检查余量。部署元数据不含业务数据，仅可校验。"
        style={{ marginBottom: 16 }}
      />
      {activeRun && (
        <Alert
          type="info"
          showIcon
          message={`正在执行 ${activeRun.engine} 备份（${runningID}），最长 1 小时`}
          action={<Button size="small" onClick={() => activeRun.controller.abort()}>取消备份</Button>}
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
                  scroll={{ x: 1860, y: TABLE_SCROLL_Y }}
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
            extra="支持运行中的内置 PostgreSQL 16、MySQL 8.0、Redis 7.4 和 Nginx 1.27 单节点 Compose 实例。需托管 SSH 凭据并确认主机指纹。MySQL 仅支持 InnoDB 基表及其同库普通视图，禁止并发 DDL。Redis 需托管密码，快照覆盖全部逻辑库，请预留源节点内存和磁盘空间。"
            rules={[
              { required: true, message: '请选择部署' },
              { validator: (_, id) => !id || sources.some((d) => d.deployment_id === id)
                ? Promise.resolve() : Promise.reject(new Error('原部署不可用，请检查实例状态和权限')) },
            ]}
          >
            <Select
              showSearch
              optionFilterProp="label"
              placeholder="选择要备份的实例"
              notFoundContent="没有符合条件的实例"
              options={sources.map((d) => ({
                value: d.deployment_id,
                label: `${packageEngine(d.package_id)} · ${d.name} · ${sourceLabel(d)} · ${d.node_id} (${d.deployment_id})`,
              }))}
            />
          </Form.Item>
          {selectedSource?.package_id === nginxPackage && (
            <Alert
              type="warning"
              showIcon
              message={`备份 shared/default.conf 和 HTML 树（${sourceLabel(selectedSource)}）`}
              description="仅限已审核的公开静态合成文件。每次备份和恢复前须停写，暂停发布及外部写入。单份归档上限 256 MiB，请预留新归档、保护副本和恢复空间。"
              style={{ marginBottom: 12 }}
            />
          )}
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
            description="新业务归档加密保存。同盘故障可能同时丢失台账和归档，请异盘另存两者，离线托管主密钥并分开保管口令。"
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
            if (restore.kind === 'app_tar') {
              messageApi.success(`恢复成功，已创建隔离副本 ${destination}。未切流，请独立验证并确认归属后人工清理。`, 10)
            } else if (restore.kind === 'redis_rdb') {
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
