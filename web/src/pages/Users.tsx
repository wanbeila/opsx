import { useEffect, useState } from 'react'
import { Button, Form, Input, Modal, Result, Select, Space, Table, message } from 'antd'
import {
  apiErrorMessage,
  createUser,
  createVendorAccount,
  currentUser,
  listUsers,
  resetUserTotp,
  updateUser,
  type AccountUser,
  type UserScope,
} from '../api/client'
import { TABLE_SCROLL_Y } from '../layout'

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
  const [role, setRole] = useState<string | null>(null)
  const [meName, setMeName] = useState('')
  const [ready, setReady] = useState(false)
  const [meFailed, setMeFailed] = useState(false)
  const [users, setUsers] = useState<AccountUser[]>([])
  const [loading, setLoading] = useState(false)
  const [editing, setEditing] = useState<AccountUser | null>(null)
  const [createForm] = Form.useForm()
  const [vendorForm] = Form.useForm()
  const [editForm] = Form.useForm()

  const refresh = async () => {
    setLoading(true)
    try {
      const res = await listUsers()
      setUsers(res.data.users ?? [])
    } catch (err) {
      message.error(apiErrorMessage(err, '加载用户失败'))
    } finally {
      setLoading(false)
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
      <Space style={{ marginBottom: 16 }} align="start">
        <Form
          form={createForm}
          layout="inline"
          onFinish={async (values: { username: string; password: string; role: string; groups?: string; email?: string }) => {
            const groups = (values.groups ?? '')
              .split(',')
              .map((item) => item.trim())
              .filter(Boolean)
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
              refresh()
            } catch (err) {
              message.error(apiErrorMessage(err, '创建用户失败'))
            }
          }}
        >
          <Form.Item name="username" rules={[{ required: true, message: '请输入用户名' }]}>
            <Input placeholder="用户名" />
          </Form.Item>
          <Form.Item name="email">
            <Input placeholder="邮箱，用于 OIDC" />
          </Form.Item>
          <Form.Item name="password" rules={[{ required: true, message: '请输入密码' }]}>
            <Input.Password placeholder="密码" />
          </Form.Item>
          <Form.Item name="role" rules={[{ required: true, message: '请选择角色' }]}>
            <Select placeholder="角色" style={{ width: 140 }} options={ROLE_OPTIONS} />
          </Form.Item>
          <Form.Item name="groups">
            <Input placeholder="分组，逗号分隔" />
          </Form.Item>
          <Button type="primary" htmlType="submit">
            创建用户
          </Button>
        </Form>
      </Space>
      <div style={{ marginBottom: 16 }}>
        <div style={{ marginBottom: 8 }}>厂商协助</div>
        <Form
          form={vendorForm}
          layout="inline"
          onFinish={async (values: { username: string; password: string; expires_at: string; approval_id: string }) => {
            const expires = new Date(values.expires_at)
            if (Number.isNaN(expires.getTime())) {
              message.error('请输入到期时间')
              return
            }
            try {
              await createVendorAccount({
                username: values.username,
                password: values.password,
                expires_at: expires.toISOString(),
                approval_id: values.approval_id,
              })
              message.success('已开通厂商协助账号')
              vendorForm.resetFields()
              refresh()
            } catch (err) {
              message.error(apiErrorMessage(err, '开通厂商协助失败'))
            }
          }}
        >
          <Form.Item name="username" rules={[{ required: true, message: '请输入用户名' }]}>
            <Input placeholder="用户名" />
          </Form.Item>
          <Form.Item name="password" rules={[{ required: true, message: '请输入密码' }]}>
            <Input.Password placeholder="密码" />
          </Form.Item>
          <Form.Item name="expires_at" rules={[{ required: true, message: '请输入到期时间' }]}>
            <Input type="datetime-local" />
          </Form.Item>
          <Form.Item name="approval_id" rules={[{ required: true, message: '请输入批准号' }]}>
            <Input placeholder="批准号" />
          </Form.Item>
          <Button type="primary" htmlType="submit">
            开通厂商协助
          </Button>
        </Form>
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
                      Modal.confirm({
                        title: `重置 ${row.username} 的两步验证`,
                        onOk: async () => {
                          try {
                            await resetUserTotp(row.username)
                            message.success('已重置两步验证')
                            refresh()
                          } catch (err) {
                            message.error(apiErrorMessage(err, '重置失败'))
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
              message.error(apiErrorMessage(err, '更新用户失败'))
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
    </div>
  )
}
