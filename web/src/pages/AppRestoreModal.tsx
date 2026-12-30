import { useEffect, useState } from 'react'
import { Alert, Form, Input, Modal, Space, Typography } from 'antd'
import axios from 'axios'
import { approvalHold, instanceBackupError, restoreAppBackup } from '../api/client'
import type { RestoreProps } from './InstanceBackups'

export const nginxPackage = 'nginx-1.27.3-1'

export function appScope(database: string) {
  if (database === 'nginx_bind') return { storage: 'bind', label: '站点目录' }
  if (database === 'nginx_volume') return { storage: 'volume', label: '站点命名卷' }
}

export function appBackupError(err: unknown, fallback: string) {
  if (axios.isCancel(err) || (axios.isAxiosError(err) && !err.response)) {
    const reason = axios.isCancel(err) ? '已取消请求' : '连接中断'
    return `${reason}，执行结果未知。请暂停重试，核对任务和审计记录。`
  }
  return instanceBackupError(err, fallback)
}

export default function AppRestoreModal({ backup, initial, onClose, onSuccess }: RestoreProps) {
  const [target, setTarget] = useState(initial?.target ?? '')
  const [pending, setPending] = useState(initial)
  const [failure, setFailure] = useState('')
  const [request, setRequest] = useState<AbortController>()
  useEffect(() => () => request?.abort(), [request])

  const scope = appScope(backup.database)
  if (!scope || backup.package_id !== nginxPackage || backup.kind !== 'app_tar') return null
  const valid = /^[a-z][a-z0-9-]{0,31}$/.test(target)
  const directory = `/var/lib/opsx-app-restores/${target}`
  const volume = scope.storage === 'volume' ? `opsx-app-restore-${target}` : undefined

  const submit = async () => {
    if (!valid || request) return
    const controller = new AbortController()
    setRequest(controller)
    setFailure('')
    try {
      const { status, data } = await restoreAppBackup(backup.id, target, pending?.approvalId, controller.signal)
      const hold = approvalHold(data)
      if (!pending && status === 202 && data?.operation === 'instance.restore' &&
        hold && typeof hold.id === 'string' && hold.id.trim() && (hold.status === 'pending' || hold.status === 'approved')) {
        setPending({ target, approvalId: hold.id, approved: hold.status === 'approved' })
      } else if (pending && status === 200 && data?.restored === true && data.id === backup.id &&
        data.target_copy === target && data.storage === scope.storage && data.directory === directory && data.volume === volume) {
        onSuccess(volume ? `${directory} 和卷 ${volume}` : directory)
      } else {
        setPending(undefined)
        setFailure('未确认恢复结果，请核对审批记录和目标位置。')
      }
    } catch (err) {
      setPending(undefined)
      setFailure(appBackupError(err, pending ? '站点文件恢复失败' : '恢复申请失败'))
    } finally {
      setRequest(undefined)
    }
  }

  return (
    <Modal
      title="恢复到隔离副本"
      open
      width={580}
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
        Nginx 站点文件 <Typography.Text code>{backup.id}</Typography.Text><br />
        部署 {backup.deployment_id} · 节点 {backup.node_id} · {scope.label}
      </Typography.Paragraph>
      <Form layout="vertical">
        <Form.Item
          label="隔离副本短名"
          htmlFor="target_copy"
          validateStatus={target && !valid ? 'error' : undefined}
          extra="以小写字母开头，仅限小写字母、数字和连字符，最多 32 个字符。"
        >
          <Input
            id="target_copy"
            placeholder="例如 demo-a"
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
        {valid && (
          <div>
            配置文件 <Typography.Text code>{directory}/config/default.conf</Typography.Text><br />
            {scope.label} <Typography.Text code>{volume ?? `${directory}/html`}</Typography.Text>
          </div>
        )}
        <Alert type="warning" showIcon
          message="仅在原节点创建隔离副本，不覆盖、不启动服务、不切流"
          description="请确认源站已停写，并预留保护性备份、暂存和恢复空间。保护失败即停止。验证后请核对归属并人工清理。"
        />
        {request ? (
          <Alert type="info" showIcon message={pending ? '正在执行恢复，最长 1 小时' : '正在提交恢复申请'} />
        ) : pending && (
          <Alert type="info" showIcon
            message={pending.approved ? '审批已通过，请确认目标' : '等待审批'}
            description={`申请 ID 为 ${pending.approvalId}。请另一账号在「审批与审计 → 操作审批」核对来源和目标并批准，再由你点击「确认执行恢复」。修改短名需重新申请。`}
          />
        )}
        {failure && (
          <Alert type="error" showIcon message={failure}
            description="暂停重试并保留现场。在任务中心按部署和节点查找任务，核对恢复审计及保护副本。检查上述目录和相关卷是否残留，按归属记录和卷标签核实后再清理。"
          />
        )}
      </Space>
    </Modal>
  )
}
