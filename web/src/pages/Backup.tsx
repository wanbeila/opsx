import { useCallback, useEffect, useState } from 'react'
import {
  Alert,
  Button,
  Card,
  Col,
  Empty,
  Modal,
  Row,
  Space,
  Spin,
  Statistic,
  Table,
  Tag,
  Typography,
  message,
  type TableProps,
} from 'antd'
import {
  apiErrorMessage,
  backupDownloadURL,
  createBackup,
  keyEscrowStatus,
  listBackups,
  type BackupView,
} from '../api/client'

interface EscrowStatus {
  master_key_present: boolean
  master_key_file: string
}

const STAT_VALUE_STYLE = { color: '#18181b', fontSize: 28, fontWeight: 600 }
const SUB_STYLE = { marginTop: 8, fontSize: 12, color: '#6b7280' }

function formatTime(iso: string): string {
  if (!iso) return '-'
  return new Date(iso).toLocaleString('zh-CN', { hour12: false })
}

function formatSize(bytes: number): string {
  if (!bytes || bytes <= 0) return '-'
  const mb = bytes / (1024 * 1024)
  if (mb >= 1024) return `${(mb / 1024).toFixed(2)} GB`
  return `${mb.toFixed(1)} MB`
}

export default function Backup() {
  const [messageApi, contextHolder] = message.useMessage()
  const [backups, setBackups] = useState<BackupView[]>([])
  const [escrow, setEscrow] = useState<EscrowStatus | null>(null)
  const [escrowError, setEscrowError] = useState(false)
  const [loading, setLoading] = useState(false)
  const [creating, setCreating] = useState(false)
  const [restoreTarget, setRestoreTarget] = useState<BackupView | null>(null)

  const refresh = useCallback(async () => {
    setLoading(true)
    const [backupsRes, escrowRes] = await Promise.allSettled([listBackups(), keyEscrowStatus()])
    if (backupsRes.status === 'fulfilled') {
      setBackups(backupsRes.value.data.backups ?? [])
    } else {
      messageApi.error(apiErrorMessage(backupsRes.reason, '加载备份列表失败'))
    }
    if (escrowRes.status === 'fulfilled') {
      setEscrow(escrowRes.value.data)
      setEscrowError(false)
    } else {
      setEscrow(null)
      setEscrowError(true)
      messageApi.error(apiErrorMessage(escrowRes.reason, '加载密钥托管状态失败'))
    }
    setLoading(false)
  }, [messageApi])

  useEffect(() => {
    void refresh()
  }, [refresh])

  const handleBackup = async () => {
    setCreating(true)
    try {
      const res = await createBackup()
      messageApi.success(`备份完成：${res.data.name}`)
      await refresh()
    } catch (err) {
      messageApi.error(apiErrorMessage(err, '备份失败'))
    } finally {
      setCreating(false)
    }
  }

  // The API returns newest first; pick the latest defensively anyway.
  const latest = backups.reduce<BackupView | null>(
    (acc, b) => (!acc || new Date(b.created_at) > new Date(acc.created_at) ? b : acc),
    null,
  )
  const totalBytes = backups.reduce((sum, b) => sum + (b.size || 0), 0)

  const restoreCmd = restoreTarget
    ? `opsx restore --backup-file ${restoreTarget.name} --data-dir <dir>`
    : ''

  const columns: TableProps<BackupView>['columns'] = [
    {
      title: '文件名',
      dataIndex: 'name',
      render: (name: string) => (
        <Typography.Text code style={{ fontSize: 12 }}>
          {name}
        </Typography.Text>
      ),
    },
    {
      title: '大小',
      dataIndex: 'size',
      align: 'right',
      width: 120,
      render: (size: number) => formatSize(size),
    },
    { title: '创建时间', dataIndex: 'created_at', width: 180, render: formatTime },
    {
      title: '操作',
      width: 150,
      render: (_, b) => (
        <Space size={8}>
          <a href={backupDownloadURL(b.name)}>下载</a>
          <Button size="small" onClick={() => setRestoreTarget(b)}>
            恢复
          </Button>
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
          marginBottom: 24,
          gap: 16,
          flexWrap: 'wrap',
        }}
      >
        <div>
          <h1 style={{ margin: 0, fontSize: 20, fontWeight: 600 }}>备份恢复</h1>
          <div style={{ marginTop: 4, fontSize: 12, color: '#6b7280' }}>
            备份归档存放于数据目录 backups 下 · 恢复需停止服务后通过 CLI 执行
          </div>
        </div>
        <Space wrap>
          <Button onClick={() => void refresh()} loading={loading}>
            刷新
          </Button>
          <Button type="primary" onClick={() => void handleBackup()} loading={creating}>
            立即备份
          </Button>
        </Space>
      </div>

      <Row gutter={[16, 16]}>
        <Col xs={24} sm={12} lg={6}>
          <Card>
            <Statistic title="备份总数" value={backups.length} valueStyle={STAT_VALUE_STYLE} />
            <div style={SUB_STYLE}>数据目录中的备份归档</div>
          </Card>
        </Col>
        <Col xs={24} sm={12} lg={6}>
          <Card>
            <Statistic
              title="最近备份时间"
              value={latest ? formatTime(latest.created_at) : '--'}
              valueStyle={{ ...STAT_VALUE_STYLE, fontSize: 20 }}
            />
            <div
              style={{ ...SUB_STYLE, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}
              title={latest?.name}
            >
              {latest ? latest.name : '暂无备份'}
            </div>
          </Card>
        </Col>
        <Col xs={24} sm={12} lg={6}>
          <Card>
            <Statistic title="总大小" value={formatSize(totalBytes)} valueStyle={STAT_VALUE_STYLE} />
            <div style={SUB_STYLE}>共 {backups.length} 份备份累计</div>
          </Card>
        </Col>
        <Col xs={24} sm={12} lg={6}>
          <Card>
            <Statistic
              title="密钥托管状态"
              value={escrow ? (escrow.master_key_present ? '已配置' : '缺失') : '--'}
              valueStyle={{
                ...STAT_VALUE_STYLE,
                color: escrow ? (escrow.master_key_present ? '#16a34a' : '#d97706') : '#18181b',
              }}
            />
            <div style={SUB_STYLE}>
              {escrow
                ? escrow.master_key_present
                  ? '主密钥文件就位'
                  : '请通过 CLI 导入主密钥'
                : '状态加载中'}
            </div>
          </Card>
        </Col>
      </Row>

      <Card
        title="主密钥托管"
        style={{ marginTop: 16 }}
        extra={
          escrow ? (
            <Tag color={escrow.master_key_present ? 'success' : 'warning'}>
              {escrow.master_key_present ? '已配置' : '缺失'}
            </Tag>
          ) : null
        }
      >
        {escrow ? (
          <>
            <Alert
              type={escrow.master_key_present ? 'success' : 'warning'}
              showIcon
              message={escrow.master_key_present ? '主密钥就位' : '主密钥缺失'}
              description={
                escrow.master_key_present
                  ? '主密钥文件已存在于控制面。备份中的令牌、凭据等敏感字段使用该密钥加密，恢复备份后需有对应主密钥才能解密，请离线妥善保管。'
                  : '未检测到主密钥文件。缺少主密钥将无法解密备份中的敏感字段，请先通过 CLI 导入主密钥。'
              }
              style={{ marginBottom: 16 }}
            />
            {escrow.master_key_file && (
              <div style={{ marginBottom: 16 }}>
                <Typography.Text type="secondary">密钥文件：</Typography.Text>
                <Typography.Text code copyable={{ text: escrow.master_key_file }}>
                  {escrow.master_key_file}
                </Typography.Text>
              </div>
            )}
            <Space direction="vertical" size={8} style={{ width: '100%' }}>
              <div>
                <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                  导出主密钥（口令加密的托管文件）：
                </Typography.Text>
                <Typography.Text code copyable>
                  opsx key-export
                </Typography.Text>
              </div>
              <div>
                <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                  导入主密钥：
                </Typography.Text>
                <Typography.Text code copyable>
                  opsx key-import
                </Typography.Text>
              </div>
              <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                导出 / 导入均须通过 CLI 执行，并需交互输入口令确认；密钥请离线保管，平台不留存明文。
              </Typography.Text>
            </Space>
          </>
        ) : escrowError ? (
          <Alert
            type="error"
            showIcon
            message="密钥托管状态加载失败"
            description="请检查控制面服务状态后重试。"
            action={
              <Button size="small" onClick={() => void refresh()}>
                重试
              </Button>
            }
          />
        ) : (
          <div style={{ display: 'flex', justifyContent: 'center', padding: 24 }}>
            <Spin />
          </div>
        )}
      </Card>

      <Card title="备份列表" style={{ marginTop: 16 }}>
        <Table
          rowKey="name"
          size="small"
          loading={loading}
          columns={columns}
          dataSource={backups}
          pagination={{ pageSize: 20, showSizeChanger: false }}
          locale={{
            emptyText: <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="暂无备份" />,
          }}
        />
        <div style={{ marginTop: 12, fontSize: 12, color: '#9ca3af' }}>
          备份归档不含主密钥 · 恢复须停止服务后通过 CLI 执行，平台不提供在线恢复
        </div>
      </Card>

      <Modal
        title="恢复备份"
        open={restoreTarget !== null}
        onCancel={() => setRestoreTarget(null)}
        width={640}
        footer={
          <Button onClick={() => setRestoreTarget(null)}>关闭</Button>
        }
      >
        {restoreTarget && (
          <Space direction="vertical" size={16} style={{ width: '100%' }}>
            <Alert
              type="warning"
              showIcon
              message="恢复将替换当前数据，必须先停止服务"
              description="出于安全考虑，平台不提供在线恢复：请先停止 opsx 服务，在控制面机器上执行下方恢复命令，完成后再启动服务。建议恢复前先执行一次手动备份。"
            />
            <div>
              <Typography.Text type="secondary">备份文件：</Typography.Text>
              <Typography.Text code copyable={{ text: restoreTarget.name }}>
                {restoreTarget.name}
              </Typography.Text>
              <div style={{ marginTop: 4, fontSize: 12, color: '#6b7280' }}>
                {formatSize(restoreTarget.size)} · {formatTime(restoreTarget.created_at)}
              </div>
            </div>
            <div>
              <div style={{ marginBottom: 8, fontSize: 12, color: '#6b7280' }}>
                {'恢复命令（将 <dir> 替换为实际数据目录，如 /var/lib/opsx/server）：'}
              </div>
              <Typography.Text
                code
                copyable={{ text: restoreCmd }}
                style={{ wordBreak: 'break-all' }}
              >
                {restoreCmd}
              </Typography.Text>
            </div>
          </Space>
        )}
      </Modal>
    </div>
  )
}
