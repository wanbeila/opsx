import { useEffect, useState } from 'react'
import { Alert, Button, Collapse, Input, Modal, Radio, Select, Space, Table, Tag, Typography, message } from 'antd'
import { useNavigate } from 'react-router-dom'
import {
  notifyError,
  approvalPending,
  deployPackage,
  retryWhenApproved,
  deployPreview,
  listNodes,
  type DeployPreview,
  type DeployTargetResult,
  type NodeView,
} from '../api/client'

// DeployPackageModal is the package deploy dialog. initialRuntime is the
// catalog recommendation; availableRuntimes lets the user switch between
// compose and systemd when a package declares both.
export default function DeployPackageModal({
  packageID,
  initialRuntime,
  availableRuntimes,
  onClose,
}: {
  packageID: string | null
  initialRuntime?: string
  availableRuntimes?: string[]
  onClose: () => void
}) {
  const navigate = useNavigate()
  const [nodes, setNodes] = useState<NodeView[]>([])
  const [targetMode, setTargetMode] = useState<'nodes' | 'group'>('nodes')
  const [selectedNodes, setSelectedNodes] = useState<string[]>([])
  const [group, setGroup] = useState('')
  const [runtime, setRuntime] = useState<string>(initialRuntime ?? '')
  const [paramsText, setParamsText] = useState('{}')
  const [instance, setInstance] = useState('')
  const [preview, setPreview] = useState<DeployPreview | null>(null)
  const [results, setResults] = useState<DeployTargetResult[] | null>(null)
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    if (!packageID) return
    setTargetMode('nodes')
    setSelectedNodes([])
    setGroup('')
    setRuntime(initialRuntime ?? '')
    setParamsText('{}')
    setInstance('')
    setPreview(null)
    setResults(null)
    listNodes()
      .then((res) => setNodes(res.data.nodes ?? []))
      .catch(() => undefined)
  }, [packageID, initialRuntime])

  const parseParams = (): Record<string, unknown> | null => {
    try {
      const parsed = JSON.parse(paramsText)
      if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
        message.error('参数必须是 JSON 对象')
        return null
      }
      return parsed as Record<string, unknown>
    } catch {
      message.error('参数 JSON 格式错误')
      return null
    }
  }

  const doPreview = async (checkEnv: boolean) => {
    if (!packageID) return
    const params = parseParams()
    if (!params) return
    const nodeID = targetMode === 'nodes' ? selectedNodes[0] : nodes[0]?.id
    if (!nodeID) {
      message.warning('预检与预览需要至少一个目标节点（请先选择节点）')
      return
    }
    setBusy(true)
    try {
      const res = await deployPreview(packageID, nodeID, params, {
        instance: instance.trim() || undefined,
        runtime: runtime || undefined,
        checkEnv,
      })
      setPreview(res.data)
      if (checkEnv) {
        if (res.data.preflight_ok) {
          message.success('目标节点环境预检全部通过')
        } else {
          message.warning('目标节点环境预检未通过，请先处理下方提示项')
        }
      }
    } catch (err) {
      notifyError(message, err, checkEnv ? '环境预检失败' : '预览失败')
    } finally {
      setBusy(false)
    }
  }

  const doDeploy = async () => {
    if (!packageID) return
    const params = parseParams()
    if (!params) return
    if (targetMode === 'nodes' && selectedNodes.length === 0) {
      message.warning('请选择目标节点')
      return
    }
    if (targetMode === 'group' && !group.trim()) {
      message.warning('请输入分组名')
      return
    }
    setBusy(true)
    try {
      const res = await retryWhenApproved((id) =>
        deployPackage(
          {
            package_id: packageID,
            ...(targetMode === 'nodes' ? { node_ids: selectedNodes } : { group: group.trim() }),
            params,
            ...(instance ? { instance } : {}),
            ...(runtime ? { runtime } : {}),
          },
          id,
        ),
      )
      if (approvalPending(res)) {
        message.info('已提交审批，等待另一位有权限的人')
        return
      }
      setResults(res.data.tasks ?? [])
      message.success('部署请求已提交')
    } catch (err) {
      notifyError(message, err, '部署失败')
    } finally {
      setBusy(false)
    }
  }

  const runtimeChoices = (availableRuntimes ?? []).filter((r) => r === 'compose' || r === 'systemd')
  const missingDocker = Boolean(
    preview?.preflight_results?.some((r) => r.type === 'docker_ready' && !r.ok),
  )

  return (
    <Modal
      title={packageID ? `部署 ${packageID}` : '部署'}
      open={packageID !== null}
      width={760}
      onCancel={onClose}
      footer={[
        <Button key="check-env" onClick={() => void doPreview(true)} loading={busy}>
          环境预检
        </Button>,
        <Button key="preview" onClick={() => void doPreview(false)} loading={busy}>
          预览渲染
        </Button>,
        <Button key="deploy" type="primary" onClick={doDeploy} loading={busy}>
          部署
        </Button>,
        <Button key="close" onClick={onClose}>
          关闭
        </Button>,
      ]}
    >
      <Space direction="vertical" style={{ width: '100%' }} size={12}>
        {runtimeChoices.length > 1 ? (
          <Space>
            <Typography.Text>部署方式：</Typography.Text>
            <Radio.Group
              value={runtime}
              onChange={(e) => setRuntime(e.target.value)}
              optionType="button"
              size="small"
              options={runtimeChoices.map((r) => ({
                value: r,
                label: r === 'compose' ? 'Docker (Compose)' : '原生 (systemd)',
              }))}
            />
          </Space>
        ) : initialRuntime ? (
          <Typography.Text>
            部署方式：{initialRuntime === 'systemd' ? '原生 systemd' : 'Docker (Compose)'}
          </Typography.Text>
        ) : null}
        <Radio.Group
          value={targetMode}
          onChange={(e) => setTargetMode(e.target.value)}
          options={[
            { value: 'nodes', label: '指定节点' },
            { value: 'group', label: '按分组' },
          ]}
          optionType="button"
        />
        {targetMode === 'nodes' ? (
          <Select
            mode="multiple"
            placeholder="选择目标节点"
            style={{ width: '100%' }}
            value={selectedNodes}
            onChange={setSelectedNodes}
            options={nodes.map((n) => ({ value: n.id, label: `${n.hostname} (${n.id.slice(0, 8)})` }))}
          />
        ) : (
          <Input placeholder="分组名（如 prod）" value={group} onChange={(e) => setGroup(e.target.value)} />
        )}
        <Input
          addonBefore="实例名"
          placeholder="scope:instance 包必填，其余留空"
          value={instance}
          onChange={(e) => setInstance(e.target.value)}
        />
        <div>
          <Typography.Text type="secondary">部署参数（JSON 对象）</Typography.Text>
          <Input.TextArea
            rows={5}
            value={paramsText}
            onChange={(e) => setParamsText(e.target.value)}
            style={{ fontFamily: "'Courier New', monospace", fontSize: 12 }}
          />
        </div>
        {preview && preview.preflight_error && (
          <Alert type="error" showIcon message="环境预检未能完成" description={preview.preflight_error} />
        )}
        {preview && preview.preflight_results && preview.preflight_results.length > 0 && (
          <Alert
            type={preview.preflight_ok ? 'success' : 'warning'}
            showIcon
            message={preview.preflight_ok ? '环境预检全部通过，可以部署' : '环境预检存在未通过项'}
            description={
              <Space direction="vertical" size={6} style={{ width: '100%', marginTop: 4 }}>
                {preview.preflight_results.map((item) => (
                  <div key={item.id} style={{ fontSize: 12 }}>
                    <Tag color={item.ok ? 'success' : 'error'}>{item.ok ? '通过' : '未通过'}</Tag>
                    <Typography.Text code>{item.type}</Typography.Text>{' '}
                    <span>{item.message}</span>
                  </div>
                ))}
                {missingDocker && (
                  <div style={{ marginTop: 4 }}>
                    <Button
                      size="small"
                      type="primary"
                      onClick={() => {
                        onClose()
                        navigate('/catalog')
                      }}
                    >
                      前往软件目录安装 Docker 引擎
                    </Button>
                  </div>
                )}
              </Space>
            }
          />
        )}
        {preview && (
          <Collapse
            size="small"
            items={[
              {
                key: 'steps',
                label: `步骤（${preview.steps.length}）`,
                children: (
                  <ol style={{ margin: 0, paddingLeft: 20, fontSize: 12 }}>
                    {preview.steps.map((s) => (
                      <li key={s.id}>
                        <Typography.Text code>{s.module}</Typography.Text> {s.id}
                      </li>
                    ))}
                  </ol>
                ),
              },
              {
                key: 'files',
                label: `渲染文件（${preview.files.length}）`,
                children: preview.files.map((f) => (
                  <div key={f.path} style={{ marginBottom: 8 }}>
                    <Typography.Text code style={{ fontSize: 12 }}>
                      {f.path}（{f.mode}）
                    </Typography.Text>
                    <pre style={{ fontSize: 12, whiteSpace: 'pre-wrap', margin: '4px 0' }}>{f.content}</pre>
                  </div>
                )),
              },
              {
                key: 'preflight',
                label: `预检（${preview.preflight.length}）`,
                children: (
                  <ul style={{ margin: 0, paddingLeft: 20, fontSize: 12 }}>
                    {preview.preflight.map((p, i) => (
                      <li key={i}>
                        {p.type}: {JSON.stringify(p.args)}
                      </li>
                    ))}
                  </ul>
                ),
              },
            ]}
          />
        )}
        {results && (
          <>
            <Alert type="info" message="部署结果（每节点一个任务）" />
            <Table
              rowKey={(r) => r.node_id}
              size="small"
              pagination={false}
              dataSource={results}
              columns={[
                { title: '节点', dataIndex: 'node_id', render: (v: string) => v.slice(0, 13) + '…' },
                {
                  title: '任务',
                  dataIndex: 'task_id',
                  render: (v: string) =>
                    v ? (
                      <Button type="link" size="small" onClick={() => navigate('/tasks')}>
                        {v.slice(0, 13)}…
                      </Button>
                    ) : (
                      '-'
                    ),
                },
                { title: '状态', dataIndex: 'status', render: (v: string) => v || '-' },
                { title: '错误', dataIndex: 'error', render: (v: string) => v || '-' },
              ]}
            />
          </>
        )}
      </Space>
    </Modal>
  )
}
