import { useEffect, useState } from 'react'
import { Button, Select, Space, Table, Tag, message } from 'antd'
import { notifyError, listCatalog, type CatalogItem } from '../api/client'
import { TABLE_SCROLL_Y } from '../layout'
import DeployPackageModal from '../components/DeployPackageModal'

const runtimeLabel: Record<string, string> = {
  systemd: '原生',
  compose: 'compose',
}

export default function Catalog() {
  const [arch, setArch] = useState('amd64')
  const [items, setItems] = useState<CatalogItem[]>([])
  const [loading, setLoading] = useState(false)
  const [install, setInstall] = useState<CatalogItem | null>(null)

  const refresh = async (next = arch) => {
    setLoading(true)
    try {
      const res = await listCatalog(next)
      setItems(res.data.catalog ?? [])
    } catch (err) {
      notifyError(message, err, '加载目录失败')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    refresh('amd64')
  }, [])

  return (
    <div>
      <Space style={{ marginBottom: 16 }}>
        <Select
          value={arch}
          style={{ width: 160 }}
          onChange={(value) => {
            setArch(value)
            refresh(value)
          }}
          options={[
            { value: 'loong64', label: 'loong64' },
            { value: 'amd64', label: 'amd64' },
            { value: 'arm64', label: 'arm64' },
          ]}
        />
        <Button onClick={() => refresh()}>刷新</Button>
      </Space>
      <Table
        rowKey="package_id"
        size="small"
        loading={loading}
        dataSource={items}
        pagination={false}
        scroll={{ y: TABLE_SCROLL_Y }}
        columns={[
          { title: '名称', dataIndex: 'name' },
          { title: '版本', dataIndex: 'version' },
          {
            title: '运行方式',
            dataIndex: 'runtimes',
            render: (v: string[]) => (v ?? []).map((r) => runtimeLabel[r] ?? r).join(' / '),
          },
          {
            title: '建议',
            dataIndex: 'recommended',
            render: (v: string) => <Tag color={v === 'systemd' ? 'blue' : 'default'}>{runtimeLabel[v] ?? v}</Tag>,
          },
          {
            title: '安装',
            render: (_: unknown, row: CatalogItem) => (
              <Button size="small" type="primary" onClick={() => setInstall(row)}>
                安装
              </Button>
            ),
          },
        ]}
      />
      <DeployPackageModal
        packageID={install?.package_id ?? null}
        initialRuntime={install?.recommended}
        availableRuntimes={install?.runtimes}
        onClose={() => setInstall(null)}
      />
    </div>
  )
}
