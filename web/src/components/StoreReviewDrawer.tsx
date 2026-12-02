import { useEffect, useState } from 'react'
import {
  Alert,
  Button,
  Collapse,
  Descriptions,
  Drawer,
  Input,
  Select,
  Space,
  Spin,
  Tag,
  Typography,
  message,
} from 'antd'
import {
  approveStoreSubmission,
  getStoreSubmission,
  listSigningKeys,
  notifyError,
  rejectStoreSubmission,
  type SigningKeyView,
  type StoreSubmissionView,
} from '../api/client'

const STATUS_META: Record<string, { label: string; color: string }> = {
  pending_review: { label: '待审核', color: 'processing' },
  approved: { label: '已批准上架', color: 'success' },
  rejected: { label: '已驳回', color: 'error' },
}

export default function StoreReviewDrawer({
  submissionID,
  onClose,
  onReviewed,
}: {
  submissionID: string | null
  onClose: () => void
  onReviewed: () => void
}) {
  const [messageApi, contextHolder] = message.useMessage()
  const [loading, setLoading] = useState(false)
  const [sub, setSub] = useState<StoreSubmissionView | null>(null)
  const [signingKeys, setSigningKeys] = useState<SigningKeyView[]>([])
  const [signingKeyId, setSigningKeyId] = useState<string>('')
  const [comment, setComment] = useState('')
  const [acting, setActing] = useState(false)

  useEffect(() => {
    if (!submissionID) {
      setSub(null)
      return
    }
    setLoading(true)
    setComment('')
    setSigningKeyId('')
    Promise.allSettled([getStoreSubmission(submissionID), listSigningKeys()])
      .then(([subRes, keyRes]) => {
        if (subRes.status === 'fulfilled') {
          setSub(subRes.value.data.submission)
        } else {
          notifyError(messageApi, subRes.reason, '加载提交详情失败')
        }
        if (keyRes.status === 'fulfilled') {
          setSigningKeys(keyRes.value.data.keys ?? [])
        }
      })
      .finally(() => setLoading(false))
  }, [submissionID, messageApi])

  const handleApprove = async () => {
    if (!sub) return
    setActing(true)
    try {
      const res = await approveStoreSubmission(sub.id, {
        comment: comment.trim() || undefined,
        signing_key_id: signingKeyId || undefined,
      })
      messageApi.success(
        `已批准并上架 ${res.data.package_id}（${res.data.trust === 'signed' ? '已自动签名' : '未签名'}）`,
      )
      onReviewed()
      onClose()
    } catch (err) {
      notifyError(messageApi, err, '批准上架失败')
    } finally {
      setActing(false)
    }
  }

  const handleReject = async () => {
    if (!sub) return
    if (!comment.trim()) {
      messageApi.warning('驳回时请填写审核意见，方便提交团队修改后重新提交')
      return
    }
    setActing(true)
    try {
      await rejectStoreSubmission(sub.id, comment.trim())
      messageApi.success('已驳回该提交单')
      onReviewed()
      onClose()
    } catch (err) {
      notifyError(messageApi, err, '驳回提交失败')
    } finally {
      setActing(false)
    }
  }

  const statusMeta = sub ? STATUS_META[sub.status] ?? { label: sub.status, color: 'default' } : null
  const warnCount = (sub?.lint_report ?? []).filter((f) => f.level === 'warn').length

  return (
    <Drawer
      title={sub ? `应用审核：${sub.title || sub.name} v${sub.version}` : '应用审核详情'}
      open={submissionID !== null}
      width={720}
      onClose={onClose}
      extra={
        sub && statusMeta ? <Tag color={statusMeta.color}>{statusMeta.label}</Tag> : null
      }
    >
      {contextHolder}
      {loading || !sub ? (
        <div style={{ textAlign: 'center', padding: '64px 0' }}>
          <Spin />
        </div>
      ) : (
        <Space direction="vertical" size={16} style={{ width: '100%' }}>
          <Descriptions bordered size="small" column={2}>
            <Descriptions.Item label="包 ID">
              <Typography.Text code>{sub.package_id}</Typography.Text>
            </Descriptions.Item>
            <Descriptions.Item label="分类">{sub.category}</Descriptions.Item>
            <Descriptions.Item label="提交人">{sub.submitted_by}</Descriptions.Item>
            <Descriptions.Item label="来源">
              <Tag color={sub.source === 'mcp' ? 'purple' : sub.source === 'cli' ? 'blue' : 'default'}>
                {sub.source.toUpperCase()}
              </Tag>
            </Descriptions.Item>
            <Descriptions.Item label="提交时间" span={2}>
              {new Date(sub.created_at).toLocaleString('zh-CN', { hour12: false })}
            </Descriptions.Item>
            {sub.description && (
              <Descriptions.Item label="简介" span={2}>
                {sub.description}
              </Descriptions.Item>
            )}
            {sub.release_notes && (
              <Descriptions.Item label="更新说明" span={2}>
                <pre style={{ margin: 0, whiteSpace: 'pre-wrap', fontFamily: 'inherit' }}>
                  {sub.release_notes}
                </pre>
              </Descriptions.Item>
            )}
          </Descriptions>

          <Alert
            type={warnCount > 0 ? 'warning' : 'success'}
            showIcon
            message={
              warnCount > 0
                ? `自动机审通过，但发现 ${warnCount} 条安全风险提醒，请人工重点核查`
                : '自动机审与编排预检全部通过，未发现高危安全项'
            }
            description={
              <Space direction="vertical" size={4} style={{ width: '100%', marginTop: 4 }}>
                {(sub.lint_report ?? []).map((f, i) => (
                  <div key={i} style={{ fontSize: 12 }}>
                    <Tag color={f.level === 'error' ? 'error' : f.level === 'warn' ? 'warning' : 'success'}>
                      {f.level.toUpperCase()}
                    </Tag>
                    <Typography.Text code>{f.code}</Typography.Text> <span>{f.message}</span>
                  </div>
                ))}
              </Space>
            }
          />

          <Collapse
            size="small"
            defaultActiveKey={['templates']}
            items={[
              {
                key: 'templates',
                label: `编排与配置模板（${Object.keys(sub.templates ?? {}).length}）`,
                children: Object.entries(sub.templates ?? {}).map(([path, content]) => (
                  <div key={path} style={{ marginBottom: 12 }}>
                    <Typography.Text code>{path}</Typography.Text>
                    <pre
                      style={{
                        margin: '6px 0 0',
                        padding: 10,
                        background: '#f8fafc',
                        border: '1px solid #e5e7eb',
                        borderRadius: 6,
                        fontSize: 12,
                        whiteSpace: 'pre-wrap',
                        overflowX: 'auto',
                      }}
                    >
                      {content}
                    </pre>
                  </div>
                )),
              },
              {
                key: 'manifest',
                label: '完整包清单（package.yaml）',
                children: (
                  <pre
                    style={{
                      margin: 0,
                      padding: 10,
                      background: '#f8fafc',
                      border: '1px solid #e5e7eb',
                      borderRadius: 6,
                      fontSize: 12,
                      whiteSpace: 'pre-wrap',
                      overflowX: 'auto',
                    }}
                  >
                    {sub.manifest_yaml}
                  </pre>
                ),
              },
              ...(sub.readme
                ? [
                    {
                      key: 'readme',
                      label: '使用说明（README）',
                      children: (
                        <pre style={{ margin: 0, whiteSpace: 'pre-wrap', fontFamily: 'inherit', fontSize: 13 }}>
                          {sub.readme}
                        </pre>
                      ),
                    },
                  ]
                : []),
            ]}
          />

          {sub.status === 'pending_review' ? (
            <div
              style={{
                padding: 14,
                borderRadius: 8,
                border: '1px solid #e5e7eb',
                background: '#fafafa',
              }}
            >
              <Space direction="vertical" size={10} style={{ width: '100%' }}>
                <Typography.Text strong>人工审核结论</Typography.Text>
                {signingKeys.length > 0 && (
                  <Select
                    allowClear
                    style={{ width: '100%' }}
                    placeholder="可选：批准上架时使用平台 Ed25519 密钥自动签名"
                    value={signingKeyId || undefined}
                    onChange={(v) => setSigningKeyId(v ?? '')}
                    options={signingKeys.map((k) => ({
                      value: k.key_id,
                      label: `签名密钥: ${k.name} (${k.key_id.slice(0, 12)}…)`,
                    }))}
                  />
                )}
                <Input.TextArea
                  rows={3}
                  placeholder="填写审核意见（批准时可选；驳回时必填，将返回给提交团队或 AI Agent）"
                  value={comment}
                  onChange={(e) => setComment(e.target.value)}
                />
                <Space>
                  <Button type="primary" loading={acting} onClick={() => void handleApprove()}>
                    批准并上架到应用商店
                  </Button>
                  <Button danger loading={acting} onClick={() => void handleReject()}>
                    驳回提交
                  </Button>
                </Space>
              </Space>
            </div>
          ) : (
            <Alert
              type={sub.status === 'approved' ? 'success' : 'error'}
              showIcon
              message={`${sub.status === 'approved' ? '已批准' : '已驳回'} · 审核人：${sub.reviewed_by || '-'}`}
              description={sub.review_comment || '无附加审核意见'}
            />
          )}
        </Space>
      )}
    </Drawer>
  )
}
