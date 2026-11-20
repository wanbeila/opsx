import { Alert, Card, Typography } from 'antd'

export default function InstanceBackups() {
  return (
    <Card title="实例备份">
      <Alert type="warning" showIcon message="建议不要和业务数据放在同一块磁盘" style={{ marginBottom: 16 }} />
      <Typography.Paragraph>保留份数在调度里设置。恢复会先自动再备一份，并需要 instance.restore 批准。</Typography.Paragraph>
    </Card>
  )
}
