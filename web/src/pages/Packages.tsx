import { useEffect, useState } from 'react'
import {
  Alert,
  Button,
  Collapse,
  Input,
  Modal,
  Radio,
  Select,
  Space,
  Table,
  Tag,
  Typography,
  message,
} from 'antd'
import { useNavigate } from 'react-router-dom'
import {
  apiErrorMessage,
  deployPackage,
  deployPreview,
  listNodes,
  listPackages,
  type DeployPreview,
  type DeployTargetResult,
  type NodeView,
  type PackageView,
} from '../api/client'
import { TABLE_SCROLL_Y } from '../layout'

const trustColors: Record<string, string> = {
  builtin: 'blue',
  signed: 'green',
  unsigned: 'default',
}

export default function Packages() {
  const navigate = useNavigate()
  const [packages, setPackages] = useState<PackageView[]>([])
  const [nodes, setNodes] = useState<NodeView[]>([])
  const [loading, setLoading] = useState(false)
  const [deployPkg, setDeployPkg] = useState<PackageView | null>(null)
  const [targetMode, setTargetMode] = useState<'nodes' | 'group'>('nodes')
  const [selectedNodes, setSelectedNodes] = useState<string[]>([])
  const [group, setGroup] = useState('')
  const [paramsText, setParamsText] = useState('{}')
  const [instance, setInstance] = useState('')
  const [preview, setPreview] = useState<DeployPreview | null>(null)
  const [results, setResults] = useState<DeployTargetResult[] | null>(null)
  const [busy, setBusy] = useState(false)

  const refresh = async () => {
    setLoading(true)
    try {
      const res = await listPackages()
      setPackages(res.data.packages ?? [])
    } catch (err) {
      message.error(apiErrorMessage(err, '加载安装包列表失败'))
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    refresh()
    listNodes()
      .then((res) => setNodes(res.data.nodes ?? []))
      .catch(() => undefined)
  }, [])

  const openDeploy = (pkg: PackageView) => {
    setDeployPkg(pkg)
    setTargetMode('nodes')
    setSelectedNodes([])
    setGroup('')
    setParamsText('{}')
    setInstance('')
    setPreview(null)
    setResults(null)
  }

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

  const doPreview = async () => {
    if (!deployPkg) return
    const params = parseParams()
    if (!params) return
    const nodeID = targetMode === 'nodes' ? selectedNodes[0] : nodes[0]?.id
    if (!nodeID) {
      message.warning('预览需要至少一个节点（选择节点或确保存在节点）')
      return
    }
    setBusy(true)
    try {
      const res = await deployPreview(deployPkg.id, nodeID, params)
      setPreview(res.data)
    } catch (err) {
      message.error(apiErrorMessage(err, '预览失败'))
    } finally {
      setBusy(false)
    }
  }

  const doDeploy = async () => {
    if (!deployPkg) return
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
      const res = await deployPackage({
        package_id: deployPkg.id,
        ...(targetMode === 'nodes' ? { node_ids: selectedNodes } : { group: group.trim() }),
        params,
        ...(instance ? { instance } : {}),
      })
      setResults(res.data.tasks ?? [])
      message.success('部署请求已提交')
    } catch (err) {
      message.error(apiErrorMessage(err, '部署失败'))
    } finally {
      setBusy(false)
    }
  }

  const columns = [
    { title: 'ID', dataIndex: 'id', render: (v: string) => <Typography.Text code>{v}</Typography.Text> },
    { title: '名称', dataIndex: 'name' },
    { title: '版本', dataIndex: 'version', render: (v: string, p: PackageView) => `${v}-${p.revision}` },
    {
      title: '信任级别',
      dataIndex: 'trust',
      render: (t: string) => <Tag color={trustColors[t] ?? 'default'}>{t}</Tag>,
    },
    {
      title: '操作',
      render: (_: unknown, p: PackageView) => (
        <Button size="small" type="primary" onClick={() => openDeploy(p)}>
          部署
        </Button>
      ),
    },
  ]

  return (
    <div>
      <Space style={{ marginBottom: 16 }}>
        <Button onClick={refresh}>刷新</Button>
      </Space>
      <Table rowKey="id" size="small" loading={loading} columns={columns} dataSource={packages} pagination={false} scroll={{ y: TABLE_SCROLL_Y }} />
      <Modal
        title={deployPkg ? `部署 ${deployPkg.id}` : '部署'}
        open={deployPkg !== null}
        width={720}
        onCancel={() => setDeployPkg(null)}
        footer={[
          <Button key="preview" onClick={doPreview} loading={busy}>
            预览
          </Button>,
          <Button key="deploy" type="primary" onClick={doDeploy} loading={busy}>
            部署
          </Button>,
          <Button key="close" onClick={() => setDeployPkg(null)}>
            关闭
          </Button>,
        ]}
      >
        <Space direction="vertical" style={{ width: '100%' }} size={12}>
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
    </div>
  )
}
