import { useEffect, useState } from 'react'
import { Button, Card, Checkbox, Result, Space, Table, Typography, message } from 'antd'
import axios from 'axios'
import {
  apiErrorMessage,
  approveApproval,
  currentUser,
  getApprovalPolicy,
  listApprovals,
  putApprovalPolicy,
  rejectApproval,
  type ApprovalView,
  type CurrentUser,
} from '../api/client'

const KNOWN = [
  'deployment.delete',
  'site_secret.rotate',
  'site_secret.clear_previous',
  'package.script',
  'backup.restore',
  'terminal.open',
  'command.exec',
  'vendor.assist',
]

const STATUS: Record<string, string> = {
  pending: '待处理',
  approved: '已批准',
  rejected: '已拒绝',
  consumed: '已执行',
}

const LABELS: Record<string, string> = {
  'deployment.delete': '卸载实例',
  'site_secret.rotate': '轮换站点密钥',
  'site_secret.clear_previous': '清除旧密钥',
  'package.script': '执行带钩子的包',
  'backup.restore': '恢复备份',
  'terminal.open': '打开终端',
  'command.exec': '临时批量命令',
  'vendor.assist': '厂商远程协助',
}

function operationLabel(name: string): string {
  return LABELS[name] ?? name
}

export default function Approvals() {
  const [ready, setReady] = useState(false)
  const [failed, setFailed] = useState(false)
  const [me, setMe] = useState<CurrentUser | null>(null)
  const [rows, setRows] = useState<ApprovalView[]>([])
  const [policy, setPolicy] = useState<string[]>([])
  const [selected, setSelected] = useState<string[]>([])
  const [busy, setBusy] = useState(false)
  const [now, setNow] = useState(Date.now())

  const load = async () => {
    const [list, who, pol] = await Promise.all([listApprovals(), currentUser(), getApprovalPolicy()])
    setMe(who.data)
    setRows(list.data.approvals ?? [])
    const ops = pol.data.operations ?? []
    setPolicy(ops)
    setSelected(ops)
    setFailed(false)
  }

  useEffect(() => {
    load()
      .catch(() => setFailed(true))
      .finally(() => setReady(true))
    const timer = window.setInterval(() => setNow(Date.now()), 15000)
    return () => window.clearInterval(timer)
  }, [])

  if (!ready) return null
  if (failed) return <Result status="error" title="读取审批失败" />

  const canEditPolicy = me?.role === 'admin' || me?.role === 'secadmin'
  const choices = Array.from(new Set([...KNOWN, ...policy]))

  const remaining = (expires: string) => {
    const ms = new Date(expires).getTime() - now
    if (Number.isNaN(ms) || ms <= 0) return '已过期'
    const minutes = Math.floor(ms / 60000)
    const seconds = Math.floor((ms % 60000) / 1000)
    return `${minutes} 分 ${seconds} 秒`
  }

  const decide = async (id: string, action: 'approve' | 'reject') => {
    setBusy(true)
    try {
      if (action === 'approve') await approveApproval(id)
      else await rejectApproval(id)
      message.success(action === 'approve' ? '已批准' : '已拒绝')
      await load()
    } catch (err) {
      message.error(apiErrorMessage(err, action === 'approve' ? '批准失败' : '拒绝失败'))
    } finally {
      setBusy(false)
    }
  }

  const savePolicy = async () => {
    setBusy(true)
    try {
      await putApprovalPolicy(selected)
      message.success('策略已保存')
      await load()
    } catch (err) {
      if (axios.isAxiosError(err) && err.response?.status === 400) {
        message.error('有无法识别的操作，策略未保存')
        return
      }
      message.error(apiErrorMessage(err, '保存策略失败'))
    } finally {
      setBusy(false)
    }
  }

  return (
    <Space direction="vertical" size={16} style={{ display: 'flex' }}>
      <Table<ApprovalView>
        rowKey="id"
        dataSource={rows}
        pagination={false}
        locale={{ emptyText: '没有待处理的审批' }}
        columns={[
          {
            title: '操作',
            dataIndex: 'operation',
            render: (op: string, row) => (
              <div>
                <div>{operationLabel(op)}</div>
                <Typography.Text type="secondary">{row.payload}</Typography.Text>
              </div>
            ),
          },
          { title: '请求方', dataIndex: 'requester' },
          { title: '剩余时间', dataIndex: 'expires_at', render: (value: string) => remaining(value) },
          {
            title: '',
            key: 'actions',
            render: (_, row) => {
              if (row.status !== 'pending') return STATUS[row.status] ?? row.status
              if (row.requester === me?.username) {
                return (
                  <Button size="small" disabled={busy} onClick={() => void decide(row.id, 'reject')}>
                    撤回
                  </Button>
                )
              }
              return (
                <Space>
                  <Button size="small" type="primary" disabled={busy} onClick={() => void decide(row.id, 'approve')}>
                    批准
                  </Button>
                  <Button size="small" disabled={busy} onClick={() => void decide(row.id, 'reject')}>
                    拒绝
                  </Button>
                </Space>
              )
            },
          },
        ]}
      />
      {canEditPolicy ? (
        <Card title="需要审批的操作">
          <Checkbox.Group
            value={selected}
            onChange={(values) => setSelected(values as string[])}
            options={choices.map((name) => ({ label: operationLabel(name), value: name }))}
          />
          <div style={{ marginTop: 16 }}>
            <Button type="primary" disabled={busy} onClick={() => void savePolicy()}>
              保存
            </Button>
          </div>
        </Card>
      ) : null}
    </Space>
  )
}
