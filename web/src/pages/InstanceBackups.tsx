import { useCallback, useEffect, useState } from 'react'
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

function packageEngine(id: string) {
  if (id === 'mysql-8.0.40-1') return 'MySQL 8.0'
  if (id === 'postgres-16.6.0-1') return 'PostgreSQL 16'
  return id || '未知引擎'
}

function archiveEngine(kind: InstanceBackupView['kind']) {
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
}

interface RestoreProps {
  initial?: PendingRestore
  backup: InstanceBackupView
  onClose: (request?: PendingRestore) => void
  onSuccess: (database: string) => void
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
  const [loadingSchedules, setLoadingSchedules] = useState(false)
  const [loadingBackups, setLoadingBackups] = useState(false)
  const [modalOpen, setModalOpen] = useState(false)
  const [editing, setEditing] = useState(false)
  const [saving, setSaving] = useState(false)
  const [role, setRole] = useState('')
  const canApply = ['admin', 'ops', 'release', 'sysadmin'].includes(role)
  const canDelete = role === 'admin' || role === 'release'
  const [runningID, setRunningID] = useState<string | null>(null)
  const [verifyingID, setVerifyingID] = useState<string | null>(null)
  const [restore, setRestore] = useState<InstanceBackupView>()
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

  const loadBackups = useCallback(
    async (filter?: string) => {
      setLoadingBackups(true)
      try {
        const res = await listInstanceBackups(filter)
        setBackups(res.data.backups ?? [])
      } catch (err) {
        notifyError(messageApi, err, '加载实例备份记录失败')
      } finally {
        setLoadingBackups(false)
      }
    },
    [messageApi],
  )

  useEffect(() => {
    void loadSchedules()
    void loadSources()
    currentUser().then((res) => setRole(res.data.role))
      .catch((err) => notifyError(messageApi, err, '无法加载角色权限'))
  }, [loadSchedules, loadSources, messageApi])

  useEffect(() => {
    void loadBackups(scheduleFilter)
  }, [loadBackups, scheduleFilter])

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

  const handleRunNow = async (id: string) => {
    setRunningID(id)
    try {
      const res = await runInstanceBackupSchedule(id)
      const { backup } = res.data
      const engine = archiveEngine(backup.kind)
      if (engine) {
        messageApi.success(`${engine} 备份完成（${backup.id}）`)
      } else if (backup.kind === 'metadata') {
        messageApi.info('已保存部署元数据，未备份业务数据')
      } else {
        messageApi.error('未知归档类型，请核对备份记录')
      }
      void loadBackups(scheduleFilter)
    } catch (err) {
      messageApi.error(backupError(err, '立即备份失败'))
    } finally {
      setRunningID(null)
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
      width: 230,
      render: (_, sch) => sch.deployment_id ? (
        <div>
          <Tag>{packageEngine(sch.package_id)}</Tag><strong>{sch.database}</strong> · {sch.node_id}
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
            disabled={!canApply || !sch.deployment_id}
            loading={runningID === sch.id}
            onClick={() => void handleRunNow(sch.id)}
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
            <strong>{b.database}</strong> · {b.node_id}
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
      width: 206,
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
              恢复到新库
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
              void loadBackups(scheduleFilter)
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
        message="PostgreSQL 和 MySQL 归档保存在控制面本地，未加密，仅用于合成数据演练"
        description="部署元数据仅记录部署配置，不含业务数据，可校验文件完整性，无法用于业务恢复。"
        style={{ marginBottom: 16 }}
      />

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
                    onChange={setScheduleFilter}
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
            extra="仅支持运行中的内置 PostgreSQL 16 和 MySQL 8.0 单节点 Compose 实例。需托管 SSH 凭据并确认主机指纹。MySQL 仅支持 InnoDB 基表和依赖同库基表的普通视图，演练期间禁止并发 DDL。"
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
                label: `${packageEngine(d.package_id)} · ${d.name} · ${d.database} · ${d.node_id} (${d.deployment_id})`,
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
        <RestoreModal
          backup={restore}
          initial={pendingRestores[restore.id]}
          onClose={closeRestore}
          onSuccess={(database) => {
            closeRestore()
            messageApi.success(`恢复成功，已创建新库 ${database}`)
            void loadBackups(scheduleFilter)
          }}
        />
      )}
    </div>
  )
}
