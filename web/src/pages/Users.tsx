import { useEffect, useState } from 'react'
import { Alert, App, Button, Form, Input, Modal, Result, Select, Space, Table, Tag } from 'antd'
import {
  createUser,
  createVendorAccount,
  currentUser,
  enableSeparation,
  getSeparationStatus,
  listUsers,
  notifyError,
  resetUserTotp,
  updateUser,
  type AccountUser,
  type UserScope,
} from '../api/client'
import { TABLE_SCROLL_Y } from '../layout'

const SEPARATION_ROLES = [
  { value: 'sysadmin', label: '系统管理员 (sysadmin)' },
  { value: 'secadmin', label: '安全管理员 (secadmin)' },
  { value: 'auditadmin', label: '审计管理员 (auditadmin)' },
]

const ROLE_LABEL: Record<string, string> = {
  admin: '管理员',
  ops: '运维',
  release: '发布',
  readonly: '只读',
  auditor: '审计员',
  sysadmin: '系统管理员',
  secadmin: '安全管理员',
  auditadmin: '审计管理员',
}

const ROLE_OPTIONS = Object.entries(ROLE_LABEL).map(([value, label]) => ({ value, label }))

function canManageRole(role: string): boolean {
  return role === 'admin' || role === 'secadmin'
}

function roleLabel(value: string): string {
  if (value === 'vendor') return '厂商'
  return ROLE_LABEL[value] ?? value
}

function scopeText(scope: UserScope): string {
  const groups = scope.groups ?? []
  if (groups.length === 0) return '全部'
  return groups.join(', ')
}

function emptyScope(): UserScope {
  return { groups: [], deployments: [], envs: [] }
}

export default function Users() {
  const { message, modal } = App.useApp()
  const [role, setRole] = useState<string | null>(null)
  const [meName, setMeName] = useState('')
  const [ready, setReady] = useState(false)
  const [meFailed, setMeFailed] = useState(false)
  const [users, setUsers] = useState<AccountUser[]>([])
  const [loading, setLoading] = useState(false)
  const [editing, setEditing] = useState<AccountUser | null>(null)
  const [createOpen, setCreateOpen] = useState(false)
  const [creating, setCreating] = useState(false)
  const [vendorOpen, setVendorOpen] = useState(false)
  const [vendorCreating, setVendorCreating] = useState(false)
  const [separation, setSeparation] = useState<'on' | 'off'>('off')
  const [sepOpen, setSepOpen] = useState(false)
  const [sepSaving, setSepSaving] = useState(false)
  const [sepAssignments, setSepAssignments] = useState<Record<string, string>>({})
  const [createForm] = Form.useForm()
  const [vendorForm] = Form.useForm()
  const [editForm] = Form.useForm()

  const refresh = async () => {
    setLoading(true)
    try {
      const [usersRes, sepRes] = await Promise.allSettled([listUsers(), getSeparationStatus()])
      if (usersRes.status === 'fulfilled') {
        setUsers(usersRes.value.data.users ?? [])
      } else {
        notifyError(message, usersRes.reason, '加载用户失败')
      }
      if (sepRes.status === 'fulfilled') {
        setSeparation(sepRes.value.data.separation === 'on' ? 'on' : 'off')
      }
    } finally {
      setLoading(false)
    }
  }

  const openSeparationWizard = () => {
    const init: Record<string, string> = {}
    users.forEach((u, idx) => {
      if (u.role === 'sysadmin' || u.role === 'secadmin' || u.role === 'auditadmin') {
        init[u.username] = u.role
      } else if (u.username === meName || idx === 0) {
        init[u.username] = 'secadmin'
      } else if (u.role === 'auditor') {
        init[u.username] = 'auditadmin'
      } else {
        init[u.username] = 'sysadmin'
      }
    })
    setSepAssignments(init)
    setSepOpen(true)
  }

  const handleEnableSeparation = async () => {
    const missing = users.some((u) => !sepAssignments[u.username])
    if (missing) {
      message.error('必须为每位现有用户分配一个三权角色')
      return
    }
    const hasSecAdmin = Object.values(sepAssignments).includes('secadmin')
    if (!hasSecAdmin) {
      message.error('至少需要保留一名安全管理员 (secadmin)')
      return
    }
    setSepSaving(true)
    try {
      await enableSeparation(sepAssignments)
      message.success('已开启三权分立')
      setSepOpen(false)
      await refresh()
    } catch (err) {
      notifyError(message, err, '开启三权分立失败')
    } finally {
      setSepSaving(false)
    }
  }

  useEffect(() => {
    currentUser()
      .then((res) => {
        setRole(res.data.role)
        setMeName(res.data.username)
      })
      .catch(() => setMeFailed(true))
      .finally(() => setReady(true))
  }, [])

  const canManage = role != null && canManageRole(role)

  useEffect(() => {
    if (canManage) refresh()
  }, [canManage])

  if (!ready) return null
  if (meFailed) {
    return <Result status="error" title="读取当前用户失败" subTitle="无法确认当前角色，因此不会创建用户。" />
  }
  if (!canManage) {
    return <Result status="403" title="没有用户管理权限" subTitle="当前角色不能创建或修改用户。" />
  }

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
        <Space>
          <Tag color={separation === 'on' ? 'success' : 'default'}>
            三权分立：{separation === 'on' ? '已开启' : '未开启'}
          </Tag>
        </Space>
        <Space wrap>
          {separation === 'off' ? (
            <Button onClick={openSeparationWizard}>开启三权分立</Button>
          ) : (
            <Tag color="blue">关闭三权分立需在控制面本机执行 opsx separation disable</Tag>
          )}
          <Button onClick={() => setVendorOpen(true)}>开通厂商协助</Button>
          <Button type="primary" onClick={() => setCreateOpen(true)}>
            + 新建用户
          </Button>
        </Space>
      </div>
      <Table
        rowKey="username"
        size="small"
        loading={loading}
        dataSource={users}
        pagination={false}
        scroll={{ y: TABLE_SCROLL_Y }}
        columns={[
          { title: '用户名', dataIndex: 'username' },
          { title: '邮箱', dataIndex: 'email' },
          {
            title: '角色',
            dataIndex: 'role',
            render: (value: string) => roleLabel(value),
          },
          {
            title: '范围',
            dataIndex: 'scope',
            render: (scope: UserScope) => scopeText(scope ?? emptyScope()),
          },
          {
            title: '两步验证',
            dataIndex: 'totp_enabled',
            render: (value: boolean) => (value ? '已绑定' : '未绑定'),
          },
          {
            title: '',
            render: (_: unknown, row: AccountUser) => (
              <Space>
                <Button
                  size="small"
                  onClick={() => {
                    setEditing(row)
                    editForm.setFieldsValue({
                      role: row.role,
                      groups: (row.scope?.groups ?? []).join(', '),
                      email: row.email ?? '',
                    })
                  }}
                >
                  修改
                </Button>
                {row.username !== meName ? (
                  <Button
                    size="small"
                    onClick={() => {
                      modal.confirm({
                        title: `重置 ${row.username} 的两步验证`,
                        onOk: async () => {
                          try {
                            await resetUserTotp(row.username)
                            message.success('已重置两步验证')
                            refresh()
                          } catch (err) {
                            notifyError(message, err, '重置失败')
                          }
                        },
                      })
                    }}
                  >
                    重置
                  </Button>
                ) : null}
              </Space>
            ),
          },
        ]}
      />
      <Modal
        title="新建用户"
        open={createOpen}
        width={480}
        onCancel={() => setCreateOpen(false)}
        onOk={() => createForm.submit()}
        confirmLoading={creating}
        okText="创建用户"
        destroyOnClose
      >
        <Form
          form={createForm}
          layout="vertical"
          onFinish={async (values: { username: string; password: string; role: string; groups?: string; email?: string }) => {
            const groups = (values.groups ?? '')
              .split(',')
              .map((item) => item.trim())
              .filter(Boolean)
            setCreating(true)
            try {
              await createUser({
                username: values.username,
                password: values.password,
                role: values.role,
                email: values.email?.trim() ?? '',
                scope: { ...emptyScope(), groups },
              })
              message.success('已创建用户')
              createForm.resetFields()
              setCreateOpen(false)
              refresh()
            } catch (err) {
              notifyError(message, err, '创建用户失败')
            } finally {
              setCreating(false)
            }
          }}
        >
          <Form.Item name="username" label="用户名" rules={[{ required: true, message: '请输入用户名' }]}>
            <Input placeholder="例如 ops-zhang" />
          </Form.Item>
          <Form.Item name="password" label="初始密码" rules={[{ required: true, message: '请输入密码' }]}>
            <Input.Password placeholder="符合系统密码复杂度规则" />
          </Form.Item>
          <Form.Item name="role" label="角色" rules={[{ required: true, message: '请选择角色' }]}>
            <Select placeholder="选择角色" options={ROLE_OPTIONS} />
          </Form.Item>
          <Form.Item name="email" label="邮箱（可选，用于 OIDC 匹配）">
            <Input placeholder="user@example.com" />
          </Form.Item>
          <Form.Item name="groups" label="可见主机分组（可选，逗号分隔，留空为全部）" style={{ marginBottom: 0 }}>
            <Input placeholder="例如 cloud, prod" />
          </Form.Item>
        </Form>
      </Modal>

      <Modal
        title="开通厂商临时协助账号"
        open={vendorOpen}
        width={480}
        onCancel={() => setVendorOpen(false)}
        onOk={() => vendorForm.submit()}
        confirmLoading={vendorCreating}
        okText="开通账号"
        destroyOnClose
      >
        <Form
          form={vendorForm}
          layout="vertical"
          onFinish={async (values: { username: string; password: string; expires_at: string; approval_id: string }) => {
            const expires = new Date(values.expires_at)
            if (Number.isNaN(expires.getTime())) {
              message.error('请输入有效的到期时间')
              return
            }
            setVendorCreating(true)
            try {
              await createVendorAccount({
                username: values.username,
                password: values.password,
                expires_at: expires.toISOString(),
                approval_id: values.approval_id,
              })
              message.success('已开通厂商协助账号')
              vendorForm.resetFields()
              setVendorOpen(false)
              refresh()
            } catch (err) {
              notifyError(message, err, '开通厂商协助失败')
            } finally {
              setVendorCreating(false)
            }
          }}
        >
          <Form.Item name="username" label="临时用户名" rules={[{ required: true, message: '请输入用户名' }]}>
            <Input placeholder="例如 vendor-support" />
          </Form.Item>
          <Form.Item name="password" label="临时密码" rules={[{ required: true, message: '请输入密码' }]}>
            <Input.Password />
          </Form.Item>
          <Form.Item name="expires_at" label="到期时间" rules={[{ required: true, message: '请选择到期时间' }]}>
            <Input type="datetime-local" />
          </Form.Item>
          <Form.Item name="approval_id" label="审批单号（approval_id）" rules={[{ required: true, message: '请输入批准号' }]} style={{ marginBottom: 0 }}>
            <Input placeholder="由操作审批页批准后生成" />
          </Form.Item>
        </Form>
      </Modal>

      <Modal
        title={editing ? `修改 ${editing.username}` : ''}
        open={editing != null}
        onCancel={() => setEditing(null)}
        onOk={() => editForm.submit()}
        destroyOnClose
      >
        <Form
          form={editForm}
          layout="vertical"
          onFinish={async (values: { role: string; groups?: string; email?: string }) => {
            if (!editing) return
            const groups = (values.groups ?? '')
              .split(',')
              .map((item) => item.trim())
              .filter(Boolean)
            try {
              await updateUser(editing.username, {
                role: values.role,
                email: values.email?.trim() ?? '',
                scope: {
                  groups,
                  deployments: editing.scope?.deployments ?? [],
                  envs: editing.scope?.envs ?? [],
                },
              })
              message.success('已更新用户')
              setEditing(null)
              refresh()
            } catch (err) {
              notifyError(message, err, '更新用户失败')
            }
          }}
        >
          <Form.Item name="role" label="角色" rules={[{ required: true, message: '请选择角色' }]}>
            <Select options={ROLE_OPTIONS} />
          </Form.Item>
          <Form.Item name="groups" label="服务器分组">
            <Input placeholder="留空表示这一维不限制" />
          </Form.Item>
          <Form.Item name="email" label="邮箱">
            <Input placeholder="用于 OIDC，留空表示没有外部邮箱" />
          </Form.Item>
        </Form>
      </Modal>
      <Modal
        title="开启三权分立"
        open={sepOpen}
        onCancel={() => setSepOpen(false)}
        onOk={() => void handleEnableSeparation()}
        confirmLoading={sepSaving}
        okText="确认开启"
        cancelText="取消"
        width={560}
      >
        <Alert
          type="warning"
          showIcon
          style={{ marginBottom: 16 }}
          message="开启后所有日常角色（admin/ops/release/readonly/auditor）将被替换为三权角色，且无法通过 Web/API 关闭（仅能在控制面本机通过 opsx separation disable 关闭）。"
        />
        <Table<AccountUser>
          rowKey="username"
          size="small"
          pagination={false}
          dataSource={users}
          columns={[
            { title: '用户名', dataIndex: 'username', width: 160 },
            {
              title: '当前角色',
              dataIndex: 'role',
              width: 120,
              render: (v: string) => roleLabel(v),
            },
            {
              title: '分配三权角色',
              key: 'assign',
              render: (_, u) => (
                <Select
                  style={{ width: 220 }}
                  value={sepAssignments[u.username]}
                  onChange={(val) =>
                    setSepAssignments((prev) => ({ ...prev, [u.username]: val }))
                  }
                  options={SEPARATION_ROLES}
                />
              ),
            },
          ]}
        />
      </Modal>
    </div>
  )
}
