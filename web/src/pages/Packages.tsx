import { useEffect, useState } from 'react'
import { Button, Space, Table, Tag, Typography, message } from 'antd'
import { apiErrorMessage, listPackages, type PackageView } from '../api/client'
import { TABLE_SCROLL_Y } from '../layout'
import DeployPackageModal from '../components/DeployPackageModal'

const trustColors: Record<string, string> = {
  builtin: 'blue',
  signed: 'green',
  unsigned: 'default',
}

export default function Packages() {
  const [packages, setPackages] = useState<PackageView[]>([])
  const [loading, setLoading] = useState(false)
  const [deployID, setDeployID] = useState<string | null>(null)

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
  }, [])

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
        <Button size="small" type="primary" onClick={() => setDeployID(p.id)}>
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
      <DeployPackageModal packageID={deployID} onClose={() => setDeployID(null)} />
    </div>
  )
}
