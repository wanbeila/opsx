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
  Switch,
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
  approvalHold,
  approvalPending,
  deleteInstanceBackupSchedule,
  listDeployments,
  listInstanceBackups,
  listInstanceBackupSchedules,
  notifyError,
  restoreInstanceBackup,
  retryWhenApproved,
  runInstanceBackupSchedule,
  saveInstanceBackupSchedule,
  verifyInstanceBackup,
  type DeploymentView,
  type InstanceBackupScheduleView,
  type InstanceBackupView,
} from '../api/client'
import { TABLE_SCROLL_Y } from '../layout'

interface ScheduleFormValues {
  id: string
  deployment: string
  every_minutes: number
  keep: number
  dest_kind: 'local' | 's3'
  dest_path: string
  dest_endpoint?: string
  verify: boolean
  same_disk_ack: boolean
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

export default function InstanceBackups() {
  const [messageApi, contextHolder] = message.useMessage()
  const [form] = Form.useForm<ScheduleFormValues>()
  const [schedules, setSchedules] = useState<InstanceBackupScheduleView[]>([])
  const [backups, setBackups] = useState<InstanceBackupView[]>([])
  const [deployments, setDeployments] = useState<DeploymentView[]>([])
  const [scheduleFilter, setScheduleFilter] = useState<string | undefined>()
  const [loadingSchedules, setLoadingSchedules] = useState(false)
  const [loadingBackups, setLoadingBackups] = useState(false)
  const [modalOpen, setModalOpen] = useState(false)
  const [editing, setEditing] = useState(false)
  const [saving, setSaving] = useState(false)
  const [needsSameDiskAck, setNeedsSameDiskAck] = useState(false)
  const [runningID, setRunningID] = useState<string | null>(null)
  const [verifyingID, setVerifyingID] = useState<string | null>(null)
  const [restoringID, setRestoringID] = useState<string | null>(null)

  const destKind = Form.useWatch('dest_kind', form) ?? 'local'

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
    listDeployments()
      .then((res) => setDeployments(res.data.deployments ?? []))
      .catch(() => undefined)
  }, [loadSchedules])

  useEffect(() => {
    void loadBackups(scheduleFilter)
  }, [loadBackups, scheduleFilter])

  const openCreate = () => {
    setEditing(false)
    setNeedsSameDiskAck(false)
    form.setFieldsValue({
      id: '',
      deployment: deployments[0]?.name ?? '',
      every_minutes: 60,
      keep: 7,
      dest_kind: 'local',
      dest_path: '/var/backups/opsx/instances',
      dest_endpoint: '',
      verify: true,
      same_disk_ack: false,
    })
    setModalOpen(true)
  }

  const openEdit = (sch: InstanceBackupScheduleView) => {
    setEditing(true)
    setNeedsSameDiskAck(false)
    form.setFieldsValue({
      id: sch.id,
      deployment: sch.deployment,
      every_minutes: Math.max(1, Math.round(sch.every_seconds / 60)),
      keep: sch.keep,
      dest_kind: sch.dest_kind,
      dest_path: sch.dest_path,
      dest_endpoint: sch.dest_endpoint,
      verify: sch.verify,
      same_disk_ack: sch.same_disk_ack,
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
        dest_kind: values.dest_kind,
        dest_path: values.dest_path.trim(),
        dest_endpoint: values.dest_kind === 's3' ? (values.dest_endpoint ?? '').trim() : '',
        verify: Boolean(values.verify),
        same_disk_ack: Boolean(values.same_disk_ack),
      })
      messageApi.success(editing ? '备份计划已更新' : '备份计划已创建')
      setModalOpen(false)
      setNeedsSameDiskAck(false)
      void loadSchedules()
    } catch (err) {
      if (
        axios.isAxiosError(err) &&
        err.response?.status === 409 &&
        (err.response.data as { code?: string } | undefined)?.code === 'same_disk_ack_required'
      ) {
        setNeedsSameDiskAck(true)
        messageApi.warning('备份位置与业务数据同盘，请勾选确认后再保存')
      } else {
        notifyError(messageApi, err, '保存备份计划失败')
      }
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
      if (backup.kind === 'postgres_custom') {
        messageApi.success(`PostgreSQL 备份完成（${backup.id}）`)
      } else {
        messageApi.info('已保存部署元数据，未备份业务数据')
      }
      void loadBackups(scheduleFilter)
    } catch (err) {
      notifyError(messageApi, err, '立即备份失败')
    } finally {
      setRunningID(null)
    }
  }

  const handleVerify = async (id: string) => {
    setVerifyingID(id)
    try {
      await verifyInstanceBackup(id)
      messageApi.success('归档文件完整性通过')
    } catch (err) {
      notifyError(messageApi, err, '备份校验失败')
    } finally {
      setVerifyingID(null)
    }
  }

  const handleRestore = async (id: string) => {
    setRestoringID(id)
    try {
      const res = await retryWhenApproved((approvalId) => restoreInstanceBackup(id, approvalId))
      if (approvalPending(res)) {
        const hold = approvalHold(res.data)
        messageApi.info(
          `已提交两人审批（ID: ${hold?.id ?? '-'}），待另一位有权限人员在「审批」页批准后再次点击恢复`,
        )
        return
      }
      messageApi.success('恢复前自动备份已完成，实例数据已恢复')
      void loadBackups(scheduleFilter)
    } catch (err) {
      notifyError(messageApi, err, '恢复实例备份失败')
    } finally {
      setRestoringID(null)
    }
  }

  const scheduleColumns: TableProps<InstanceBackupScheduleView>['columns'] = [
    {
      title: '计划 ID',
      dataIndex: 'id',
      width: 160,
      render: (id: string) => <Typography.Text code>{id}</Typography.Text>,
    },
    { title: '关联部署', dataIndex: 'deployment', width: 160 },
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
            {sch.dest_kind === 's3' ? 'S3' : '本地/NFS'}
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
      render: (v: boolean) => (v ? <Tag color="success">开启</Tag> : <Tag>关闭</Tag>),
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
            loading={runningID === sch.id}
            onClick={() => void handleRunNow(sch.id)}
          >
            立即备份
          </Button>
          <Button type="link" size="small" onClick={() => openEdit(sch)}>
            编辑
          </Button>
          <Popconfirm
            title="删除备份计划？"
            description="已生成的历史备份记录不会被删除。"
            okText="删除"
            okButtonProps={{ danger: true }}
            cancelText="取消"
            onConfirm={() => void handleDeleteSchedule(sch.id)}
          >
            <Button type="link" size="small" danger>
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
      render: (kind: InstanceBackupView['kind']) =>
        kind === 'postgres_custom' ? <Tag color="blue">PostgreSQL 数据</Tag> : <Tag>部署元数据</Tag>,
    },
    {
      title: '来源',
      key: 'source',
      width: 175,
      render: (_, b) => (
        <Tooltip
          title={
            <div>
              <div>部署 ID　{b.deployment_id || '未知'}</div>
              <div>节点 ID　{b.node_id || '未知'}</div>
              <div>包 ID　{b.package_id || '未知'}</div>
              <div>数据库　{b.database || '未知'}</div>
            </div>
          }
        >
          <Typography.Text ellipsis style={{ maxWidth: 155 }}>
            {b.database || b.deployment_id || '未知'}
          </Typography.Text>
        </Tooltip>
      ),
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
            <Tag>{b.dest_kind === 's3' ? 'S3' : b.dest_kind === 'local' ? '本地/NFS' : '未知'}</Tag>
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
      title: '操作',
      key: 'actions',
      width: 180,
      fixed: 'right',
      render: (_, b) => (
        <Space size={4}>
          <Button
            type="link"
            size="small"
            loading={verifyingID === b.id}
            onClick={() => void handleVerify(b.id)}
          >
            校验完整性
          </Button>
          {b.kind === 'postgres_custom' && (
            <Popconfirm
              title="确认恢复此备份？"
              description="恢复前将自动再备一份当前数据，且需要 instance.restore 两人批准。"
              okText="发起恢复"
              cancelText="取消"
              onConfirm={() => void handleRestore(b.id)}
            >
              <Button type="link" size="small" danger loading={restoringID === b.id}>
                恢复
              </Button>
            </Popconfirm>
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
              void loadSchedules()
              void loadBackups(scheduleFilter)
            }}
          >
            刷新
          </Button>
          <Button type="primary" onClick={openCreate}>
            新建备份计划
          </Button>
        </Space>
      </div>

      <Alert
        type="warning"
        showIcon
        message="建议不要和业务数据放在同一块磁盘"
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
                scroll={{ y: TABLE_SCROLL_Y }}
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
                  scroll={{ x: 1510, y: TABLE_SCROLL_Y }}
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
            rules={[{ required: true, whitespace: true, message: '请输入计划 ID' }]}
          >
            <Input placeholder="例如 pg-daily" disabled={editing} />
          </Form.Item>
          <Form.Item
            name="deployment"
            label="关联部署"
            rules={[{ required: true, whitespace: true, message: '请选择或输入部署名称/ID' }]}
          >
            <Select
              showSearch
              placeholder="选择已创建的部署"
              options={deployments.map((d) => ({
                value: d.name,
                label: `${d.name} (${d.package_id})`,
              }))}
            />
          </Form.Item>
          <Space style={{ width: '100%' }} size={16}>
            <Form.Item
              name="every_minutes"
              label="备份间隔（分钟）"
              rules={[{ required: true, message: '至少 1 分钟' }]}
            >
              <InputNumber min={1} style={{ width: 180 }} />
            </Form.Item>
            <Form.Item
              name="keep"
              label="保留份数"
              rules={[{ required: true, message: '至少保留 1 份' }]}
            >
              <InputNumber min={1} max={365} style={{ width: 160 }} />
            </Form.Item>
          </Space>
          <Form.Item name="dest_kind" label="存放类型" rules={[{ required: true }]}>
            <Select
              options={[
                { value: 'local', label: '本地目录 / NFS 挂载路径' },
                { value: 's3', label: '对象存储（MinIO / S3 兼容）' },
              ]}
            />
          </Form.Item>
          {destKind === 's3' && (
            <Form.Item
              name="dest_endpoint"
              label="S3 Endpoint"
              rules={[{ required: true, whitespace: true, message: '请输入 S3 Endpoint URL' }]}
              extra="凭据通过控制面环境变量 OPSX_BACKUP_S3_KEY / OPSX_BACKUP_S3_SECRET 读取，不落审计日志。"
            >
              <Input placeholder="http://10.0.0.10:9000" />
            </Form.Item>
          )}
          <Form.Item
            name="dest_path"
            label={destKind === 's3' ? 'Bucket / 前缀' : '备份目录路径'}
            rules={[{ required: true, whitespace: true, message: '请输入备份路径' }]}
          >
            <Input
              placeholder={
                destKind === 's3' ? 'opsx-backups/postgres' : '/var/backups/opsx/instances'
              }
            />
          </Form.Item>
          <Form.Item name="verify" label="每次备份后自动校验文件完整性" valuePropName="checked">
            <Switch />
          </Form.Item>
          {needsSameDiskAck && (
            <Alert
              type="warning"
              showIcon
              message="检测到该目录与控制面/业务数据在同一磁盘目录内"
              style={{ marginBottom: 12 }}
            />
          )}
          {destKind === 'local' && (
            <Form.Item name="same_disk_ack" valuePropName="checked">
              <Checkbox>已知晓风险，确认允许在同盘目录保存备份</Checkbox>
            </Form.Item>
          )}
        </Form>
      </Modal>
    </div>
  )
}
