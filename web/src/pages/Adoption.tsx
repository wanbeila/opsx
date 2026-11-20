import { useEffect, useState } from 'react'
import { Button, Form, Input, Popconfirm, Result, Space, Table, Tag, message } from 'antd'
import { useSearchParams } from 'react-router-dom'
import {
  abortAdoption,
  advanceAdoption,
  apiErrorMessage,
  createAdoption,
  currentUser,
  listAdoptions,
  previewAdoption,
  type AdoptionPlan,
  type AdoptionStep,
} from '../api/client'

const CAN_ABORT = new Set(['draft', 'awaiting_data', 'awaiting_switch'])

function canConfirm(state: string): boolean {
  return state !== 'done' && state !== 'aborted'
}

export default function Adoption() {
  const [params] = useSearchParams()
  const [ready, setReady] = useState(false)
  const [meFailed, setMeFailed] = useState(false)
  const [plans, setPlans] = useState<AdoptionPlan[]>([])
  const [steps, setSteps] = useState<Record<string, AdoptionStep[]>>({})
  const [loading, setLoading] = useState(false)
  const [busy, setBusy] = useState('')
  const [form] = Form.useForm()

  const refresh = async () => {
    setLoading(true)
    try {
      const res = await listAdoptions()
      const rows = res.data.adoptions ?? []
      setPlans(rows)
      const next: Record<string, AdoptionStep[]> = {}
      await Promise.all(
        rows.map(async (plan) => {
          const preview = await previewAdoption(plan.external_name)
          next[plan.external_name] = preview.data.steps ?? []
        }),
      )
      setSteps(next)
    } catch (err) {
      message.error(apiErrorMessage(err, '加载迁移计划失败'))
    } finally {
      setLoading(false)
    }
  }

  const runStep = async (name: string, action: () => Promise<unknown>, fail: string) => {
    setBusy(name)
    try {
      await action()
      await refresh()
    } catch (err) {
      message.error(apiErrorMessage(err, fail))
    } finally {
      setBusy('')
    }
  }

  useEffect(() => {
    currentUser()
      .catch(() => setMeFailed(true))
      .finally(() => setReady(true))
  }, [])

  useEffect(() => {
    if (ready && !meFailed) refresh()
  }, [ready, meFailed])

  useEffect(() => {
    const external = params.get('external')
    if (external) form.setFieldValue('external_name', external)
  }, [params, form])

  if (!ready) return null
  if (meFailed) {
    return <Result status="error" title="读取当前用户失败" subTitle="无法确认当前用户，因此不会创建迁移。" />
  }

  return (
    <div>
      <Form
        form={form}
        layout="inline"
        style={{ marginBottom: 16 }}
        onFinish={async (values: {
          external_name: string
          package_id: string
          runtime?: string
          node_ids: string
        }) => {
          const nodeIDs = values.node_ids
            .split(',')
            .map((id) => id.trim())
            .filter((id) => id !== '')
          try {
            await createAdoption({
              external_name: values.external_name.trim(),
              package_id: values.package_id.trim(),
              runtime: (values.runtime ?? '').trim(),
              node_ids: nodeIDs,
            })
            message.success('迁移计划已创建')
            form.resetFields()
            await refresh()
          } catch (err) {
            message.error(apiErrorMessage(err, '创建迁移失败'))
          }
        }}
      >
        <Form.Item name="external_name" rules={[{ required: true, message: '填写外部服务名' }]}>
          <Input placeholder="外部服务名" />
        </Form.Item>
        <Form.Item name="package_id" rules={[{ required: true, message: '填写包 id' }]}>
          <Input placeholder="包 id" />
        </Form.Item>
        <Form.Item name="runtime">
          <Input placeholder="运行方式" />
        </Form.Item>
        <Form.Item name="node_ids" rules={[{ required: true, message: '填写节点 id' }]}>
          <Input placeholder="节点 id，逗号分隔" />
        </Form.Item>
        <Form.Item>
          <Button type="primary" htmlType="submit">
            创建
          </Button>
        </Form.Item>
      </Form>
      <Table
        rowKey="external_name"
        loading={loading}
        dataSource={plans}
        pagination={false}
        locale={{ emptyText: '还没有迁移计划' }}
        columns={[
          { title: '外部服务', dataIndex: 'external_name' },
          {
            title: '状态',
            dataIndex: 'state',
            render: (state: string) => <Tag>{state}</Tag>,
          },
          {
            title: '步骤',
            key: 'steps',
            render: (_: unknown, plan: AdoptionPlan) => (
              <Space size={4} wrap>
                {(steps[plan.external_name] ?? []).map((step) => (
                  <Tag key={step.name} color={step.status === 'current' ? 'processing' : step.status === 'done' ? 'success' : 'default'}>
                    {step.name}
                  </Tag>
                ))}
              </Space>
            ),
          },
          {
            title: '',
            key: 'actions',
            render: (_: unknown, plan: AdoptionPlan) => (
              <Space>
                {canConfirm(plan.state) && (
                  <Button
                    type="link"
                    disabled={busy === plan.external_name}
                    onClick={() =>
                      runStep(plan.external_name, () => advanceAdoption(plan.external_name), '确认失败')
                    }
                  >
                    确认这一步
                  </Button>
                )}
                {CAN_ABORT.has(plan.state) && (
                  <Popconfirm
                    title="放弃这次迁移？"
                    description="平台只删除迁移记录和新部署的登记。节点上已经启动的进程需要你自己停掉。"
                    okText="放弃"
                    cancelText="取消"
                    onConfirm={() =>
                      runStep(plan.external_name, () => abortAdoption(plan.external_name), '放弃失败')
                    }
                  >
                    <Button type="link" danger disabled={busy === plan.external_name}>
                      放弃
                    </Button>
                  </Popconfirm>
                )}
              </Space>
            ),
          },
        ]}
      />
    </div>
  )
}
