import { useEffect, useState } from 'react'
import { Button, Table, Typography, message } from 'antd'
import { apiErrorMessage, listPackageJobs, type PackageJobView } from '../api/client'
import { TABLE_SCROLL_Y } from '../layout'

function formatTime(iso: string): string {
  if (!iso) return '-'
  return new Date(iso).toLocaleString('zh-CN', { hour12: false })
}

export default function PackageJobs() {
  const [jobs, setJobs] = useState<PackageJobView[]>([])
  const [loading, setLoading] = useState(false)

  const refresh = async () => {
    setLoading(true)
    try {
      const res = await listPackageJobs()
      setJobs(res.data.jobs ?? [])
    } catch (err) {
      message.error(apiErrorMessage(err, '加载定时任务失败'))
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    refresh()
  }, [])

  return (
    <div>
      <Typography.Paragraph>只展示安装包里声明的任务和下一次执行时间。</Typography.Paragraph>
      <Button onClick={refresh} style={{ marginBottom: 16 }}>
        刷新
      </Button>
      <Table
        rowKey="name"
        size="small"
        loading={loading}
        pagination={false}
        dataSource={jobs}
        scroll={{ y: TABLE_SCROLL_Y }}
        columns={[
          { title: '名称', dataIndex: 'name' },
          { title: '下一次', dataIndex: 'next_run', render: (v: string) => formatTime(v) },
        ]}
      />
    </div>
  )
}
