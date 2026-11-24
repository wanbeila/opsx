import { useCallback, useEffect, useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Badge, Button, Empty, Popconfirm, Select, Space, Switch, Table, Tag, message } from 'antd'
import type { TableProps } from 'antd'
import {
  notifyError,
  clearNodeMaintenance,
  deleteNode,
  listMaintenance,
  listNodes,
  setNodeMaintenance,
  type NodeView,
} from '../api/client'
import { TABLE_SCROLL_Y } from '../layout'

function nodePresence(status: string): { badge: 'success' | 'warning' | 'error'; text: string } {
  switch (status) {
    case 'online':
      return { badge: 'success', text: '在线' }
    case 'stopped':
      return { badge: 'warning', text: '已停止' }
    case 'offline':
    case 'pending':
      return { badge: 'error', text: '离线' }
    default:
      return { badge: 'error', text: '离线' }
  }
}

// relativeTime renders last_seen the way the prototype does ("2 分钟前").
function relativeTime(iso: string | null): string {
  if (!iso) return '从未连接'
  const diff = Date.now() - new Date(iso).getTime()
  if (Number.isNaN(diff)) return '-'
  if (diff < 60_000) return '刚刚'
  const minutes = Math.floor(diff / 60_000)
  if (minutes < 60) return `${minutes} 分钟前`
  const hours = Math.floor(minutes / 60)
  if (hours < 24) return `${hours} 小时前`
  return `${Math.floor(hours / 24)} 天前`
}

export default function Nodes() {
  const navigate = useNavigate()
  const [messageApi, contextHolder] = message.useMessage()
  const [nodes, setNodes] = useState<NodeView[]>([])
  const [loading, setLoading] = useState(false)
  const [statusFilter, setStatusFilter] = useState('all')
  const [groupFilter, setGroupFilter] = useState('all')
  const [maintenance, setMaintenance] = useState<Record<string, string>>({})

  const load = useCallback(async (quiet = false) => {
    if (!quiet) setLoading(true)
    try {
      const res = await listNodes()
      setNodes(res.data.nodes)
      const maint = await listMaintenance()
      const next: Record<string, string> = {}
      for (const row of maint.data.maintenance ?? []) {
        if (row.target_type === 'node') next[row.target_id] = row.until
      }
      setMaintenance(next)
    } catch (err) {
      if (!quiet) notifyError(messageApi, err, '加载服务器列表失败')
    } finally {
      if (!quiet) setLoading(false)
    }
  }, [messageApi])

  useEffect(() => {
    void load()
    const timer = window.setInterval(() => void load(true), 5000)
    return () => window.clearInterval(timer)
  }, [load])

  const groups = useMemo(
    () => Array.from(new Set(nodes.map((n) => n.group).filter(Boolean))).sort(),
    [nodes],
  )

  const filtered = useMemo(
    () =>
      nodes.filter(
        (n) =>
          (statusFilter === 'all' || n.status === statusFilter) &&
          (groupFilter === 'all' || n.group === groupFilter),
      ),
    [nodes, statusFilter, groupFilter],
  )

  const handleDelete = async (id: string) => {
    try {
      await deleteNode(id)
      messageApi.success('服务器已删除')
      void load()
    } catch (err) {
      notifyError(messageApi, err, '删除服务器失败')
    }
  }

  const toggleMaintenance = async (id: string, on: boolean) => {
    try {
      if (on) {
        const until = new Date(Date.now() + 60 * 60 * 1000).toISOString()
        await setNodeMaintenance(id, until, 'manual')
        messageApi.success('已开启 1 小时维护')
      } else {
        await clearNodeMaintenance(id)
        messageApi.success('已关闭维护')
      }
      void load()
    } catch (err) {
      notifyError(messageApi, err, '更新维护模式失败')
    }
  }

  const columns: TableProps<NodeView>['columns'] = [
    { title: 'ID', dataIndex: 'id', width: 100 },
    {
      title: '主机名',
      dataIndex: 'hostname',
      render: (hostname: string, node) => (
        <Button
          type="link"
          style={{ padding: 0, height: 'auto' }}
          onClick={() => navigate(`/nodes/${node.id}`)}
        >
          {hostname}
        </Button>
      ),
    },
    { title: '分组', dataIndex: 'group', width: 120 },
    {
      title: '状态',
      dataIndex: 'status',
      width: 100,
      render: (status: string) => {
        const presence = nodePresence(status)
        return <Badge status={presence.badge} text={presence.text} />
      },
    },
    {
      title: '最近在线',
      dataIndex: 'last_seen',
      width: 130,
      render: (lastSeen: string | null) => relativeTime(lastSeen),
    },
    { title: 'Agent 版本', dataIndex: 'agent_version', width: 110 },
    {
      title: '标记',
      key: 'flags',
      width: 180,
      render: (_, node) => {
        const flags = []
        if (node.outdated) flags.push(<Tag key="outdated" color="warning">版本过旧</Tag>)
        if (node.suspected_copy) flags.push(<Tag key="copy" color="error">疑似克隆</Tag>)
        return flags.length > 0 ? <Space size={4}>{flags}</Space> : '-'
      },
    },
    {
      title: '维护',
      key: 'maintenance',
      width: 150,
      render: (_, node) => (
        <Space size={6}>
          <Switch
            size="small"
            checked={Boolean(maintenance[node.id])}
            onChange={(on) => void toggleMaintenance(node.id, on)}
          />
          <span style={{ fontSize: 12, color: '#6b7280' }}>
            {maintenance[node.id]
              ? `至 ${new Date(maintenance[node.id]).toLocaleTimeString('zh-CN', { hour12: false })}`
              : '关闭'}
          </span>
        </Space>
      ),
    },
    {
      title: '操作',
      key: 'actions',
      width: 90,
      render: (_, node) => (
        <Popconfirm
          title="删除服务器"
          description="删除后该节点将被加入黑名单，无法重新加入。确定删除？"
          okText="删除"
          okButtonProps={{ danger: true }}
          cancelText="取消"
          onConfirm={() => handleDelete(node.id)}
        >
          <Button type="link" size="small" danger>
            删除
          </Button>
        </Popconfirm>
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
          marginBottom: 20,
          gap: 16,
          flexWrap: 'wrap',
        }}
      >
        <h1 style={{ margin: 0, fontSize: 20, fontWeight: 600 }}>服务器列表</h1>
        <Space wrap>
          <Select
            value={statusFilter}
            onChange={setStatusFilter}
            style={{ width: 120 }}
            options={[
              { value: 'all', label: '全部状态' },
              { value: 'online', label: '在线' },
              { value: 'offline', label: '离线' },
              { value: 'stopped', label: '已停止' },
            ]}
          />
          <Select
            value={groupFilter}
            onChange={setGroupFilter}
            style={{ width: 140 }}
            options={[
              { value: 'all', label: '全部分组' },
              ...groups.map((g) => ({ value: g, label: g })),
            ]}
          />
          <Button onClick={() => void load()} loading={loading}>
            刷新
          </Button>
          <Button type="primary" onClick={() => navigate('/tokens')}>
            + 创建令牌
          </Button>
        </Space>
      </div>
      {!loading && nodes.length === 0 ? (
        <Empty description="还没有服务器。先创建一个加入令牌，再到主机上安装 opsx-agent。">
          <Button type="primary" onClick={() => navigate('/tokens')}>
            创建加入令牌
          </Button>
        </Empty>
      ) : (
        <Table<NodeView>
          rowKey="id"
          columns={columns}
          dataSource={filtered}
          loading={loading}
          pagination={{ pageSize: 10, showSizeChanger: false, showTotal: (t) => `共 ${t} 台` }}
          scroll={{ x: 900, y: TABLE_SCROLL_Y }}
        />
      )}
    </div>
  )
}
