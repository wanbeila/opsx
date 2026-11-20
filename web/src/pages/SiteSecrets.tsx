import { useCallback, useEffect, useMemo, useState } from 'react'
import { Alert, Button, Card, Popconfirm, Space, Table, Tag, Tooltip, Typography, message } from 'antd'
import type { TableProps } from 'antd'
import { useNavigate } from 'react-router-dom'
import { EyeOff, Lock, RefreshCw, RotateCw, ShieldCheck, Unlock } from 'lucide-react'
import {
  apiErrorMessage,
  approvalPending,
  clearSiteSecretPrevious,
  listSiteSecrets,
  retryWhenApproved,
  rotateSiteSecret,
  type SiteSecretMeta,
} from '../api/client'
import { TABLE_SCROLL_Y } from '../layout'

// Generation-method Tag colors follow the site-secrets.html design.
const genColors: Record<string, string> = {
  pkcs12: 'purple',
  'tls-cert': 'purple',
  random32: 'blue',
  random64: 'blue',
  hex64: 'blue',
}

function formatTime(iso: string | null): string {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return '—'
  return d.toLocaleString('zh-CN', { hour12: false })
}

export default function SiteSecrets() {
  const navigate = useNavigate()
  const [secrets, setSecrets] = useState<SiteSecretMeta[]>([])
  const [loading, setLoading] = useState(false)
  const [busy, setBusy] = useState(false)

  const refresh = useCallback(async () => {
    setLoading(true)
    try {
      const res = await listSiteSecrets()
      setSecrets(res.data.secrets ?? [])
    } catch (err) {
      message.error(apiErrorMessage(err, '加载站点密钥元数据失败'))
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    void refresh()
  }, [refresh])

  const stats = useMemo(() => {
    const immutable = secrets.filter((s) => s.immutable).length
    const dual = secrets.filter((s) => s.dual).length
    return { immutable, dual }
  }, [secrets])

  const doRotate = async (key: string) => {
    setBusy(true)
    try {
      const rotated = await retryWhenApproved((id) => rotateSiteSecret(key, id))
      if (approvalPending(rotated)) {
        message.info('已提交审批，等待另一位有权限的人')
        return
      }
      message.success('已轮换：current 已更新，previous 保留。确认引用方更新后再清除 previous。')
      void refresh()
    } catch (err) {
      message.error(apiErrorMessage(err, '轮换失败'))
    } finally {
      setBusy(false)
    }
  }

  const doClearPrevious = async (key: string) => {
    setBusy(true)
    try {
      const cleared = await retryWhenApproved((id) => clearSiteSecretPrevious(key, id))
      if (approvalPending(cleared)) {
        message.info('已提交审批，等待另一位有权限的人')
        return
      }
      message.info('previous 已清除，旧密钥不可恢复。')
      void refresh()
    } catch (err) {
      message.error(apiErrorMessage(err, '清除 previous 失败'))
    } finally {
      setBusy(false)
    }
  }

  const columns: TableProps<SiteSecretMeta>['columns'] = [
    {
      title: '名称（siteKey）',
      dataIndex: 'name',
      render: (name: string) => (
        <Typography.Text strong style={{ fontFamily: 'var(--mono)' }}>
          {name}
        </Typography.Text>
      ),
    },
    {
      title: '生成方式',
      dataIndex: 'generate',
      width: 110,
      render: (g: string) =>
        g ? <Tag color={genColors[g] ?? 'default'}>{g}</Tag> : <Tag>用户提供</Tag>,
    },
    {
      title: 'immutable',
      dataIndex: 'immutable',
      width: 120,
      render: (immutable: boolean) =>
        immutable ? (
          <Tooltip title="生成后禁止修改或重新生成">
            <Space size={6}>
              <Lock size={15} style={{ color: '#d97706' }} />
              <Tag>不可变</Tag>
            </Space>
          </Tooltip>
        ) : (
          <Tooltip title="可轮换">
            <Space size={6}>
              <Unlock size={15} style={{ color: '#9ca3af' }} />
              <Tag color="blue">可轮换</Tag>
            </Space>
          </Tooltip>
        ),
    },
    {
      title: '轮换状态',
      key: 'rotation',
      width: 170,
      render: (_: unknown, s) => (
        <Space size={6} wrap>
          <Tag color="success">current</Tag>
          {s.has_previous && <Tag color="warning">previous</Tag>}
        </Space>
      ),
    },
    {
      title: '值',
      key: 'value',
      width: 100,
      render: () => (
        <Tooltip title="密钥值永不显示">
          <Space size={7} style={{ color: '#9ca3af', fontFamily: 'var(--mono)', fontSize: 12.5, cursor: 'not-allowed' }}>
            <EyeOff size={14} />
            ******
          </Space>
        </Tooltip>
      ),
    },
    { title: '创建时间', dataIndex: 'created_at', width: 160, render: formatTime },
    { title: '最近轮换', dataIndex: 'rotated_at', width: 160, render: formatTime },
    {
      title: '操作',
      key: 'actions',
      width: 190,
      render: (_: unknown, s) => {
        const canRotate = s.dual && !s.immutable
        const rotateHint = s.immutable ? 'immutable：禁止重新生成' : '非 rotate:dual 密钥'
        return (
          <Space size={0}>
            <Popconfirm
              title={`轮换 ${s.name}？`}
              description={
                <div style={{ maxWidth: 280, fontSize: 12 }}>
                  两步轮换：
                  <br />
                  ① 生成新密钥作为 <strong>current</strong>，旧密钥保留为 <strong>previous</strong>，下发所有引用方；
                  <br />
                  ② 确认引用方全部更新后，再「清除 previous」。
                </div>
              }
              okText="确认轮换"
              cancelText="取消"
              onConfirm={() => doRotate(s.name)}
              disabled={!canRotate || busy}
            >
              <Button
                type="link"
                size="small"
                disabled={!canRotate || busy}
                title={canRotate ? undefined : rotateHint}
              >
                轮换
              </Button>
            </Popconfirm>
            <Popconfirm
              title={`清除 ${s.name} 的 previous？`}
              description={
                <div style={{ maxWidth: 280, fontSize: 12 }}>
                  清除后旧密钥<strong>不可恢复</strong>。请确认所有引用方均已使用新密钥（current），否则仍依赖旧密钥的实例将无法解密。
                </div>
              }
              okText="清除 previous"
              okButtonProps={{ danger: true }}
              cancelText="取消"
              onConfirm={() => doClearPrevious(s.name)}
              disabled={!s.has_previous || busy}
            >
              <Button
                type="link"
                size="small"
                danger
                disabled={!s.has_previous || busy}
                title={s.has_previous ? undefined : '无 previous 可清除'}
              >
                清除 previous
              </Button>
            </Popconfirm>
          </Space>
        )
      },
    },
  ]

  return (
    <div>
      {/* Page head: summary line + refresh (design: site-secrets.html). */}
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: 16,
          flexWrap: 'wrap',
          marginBottom: 16,
        }}
      >
        <Typography.Text type="secondary" style={{ fontSize: 13 }}>
          共 {secrets.length} 把站点密钥 · 不可变 {stats.immutable} · 双钥轮换 {stats.dual} · 值永不显示
        </Typography.Text>
        <Button onClick={() => refresh()}>
          <RefreshCw size={15} />
          刷新
        </Button>
      </div>

      <Alert
        type="info"
        showIcon
        icon={<ShieldCheck size={16} />}
        style={{ marginBottom: 16 }}
        message={
          <span>
            <strong>密钥由主密钥加密，纳入站点备份与托管。</strong>
            页面与 API 永不显示密钥值；首次安装在控制面生成，重装 / 迁移复用原值，绝不重新生成。主密钥不进数据库、不进常规备份；密钥永不进离线包与导出诊断。
          </span>
        }
      />

      <Table
        rowKey="name"
        size="small"
        loading={loading}
        columns={columns}
        dataSource={secrets}
        scroll={{ y: TABLE_SCROLL_Y }}
        pagination={{ pageSize: 20, showSizeChanger: false }}
      />

      {/* Legend card (design: site-secrets.html). */}
      <Card size="small" style={{ marginTop: 16 }} styles={{ body: { padding: 16 } }}>
        <div style={{ display: 'flex', gap: 22, flexWrap: 'wrap', fontSize: 12, color: '#6b7280', lineHeight: 1.7 }}>
          <div style={{ display: 'flex', gap: 7, alignItems: 'flex-start', maxWidth: 360 }}>
            <Lock size={15} style={{ color: '#d97706', marginTop: 2, flex: 'none' }} />
            <div>
              <strong>immutable</strong>：生成后禁止修改或重新生成。如数据库字段加密密钥，重新生成会导致历史加密数据无法解开。
            </div>
          </div>
          <div style={{ display: 'flex', gap: 7, alignItems: 'flex-start', maxWidth: 360 }}>
            <RotateCw size={15} style={{ color: '#5e6ad2', marginTop: 2, flex: 'none' }} />
            <div>
              <strong>rotate:dual</strong>：轮换分两步——先下发 current + previous，确认所有引用方更新后再「清除 previous」。模板可同时取{' '}
              <Typography.Text code style={{ fontSize: 12 }}>.current</Typography.Text> /{' '}
              <Typography.Text code style={{ fontSize: 12 }}>.previous</Typography.Text>。
            </div>
          </div>
          <div style={{ display: 'flex', gap: 7, alignItems: 'flex-start', maxWidth: 360 }}>
            <EyeOff size={15} style={{ marginTop: 2, flex: 'none' }} />
            <div>
              <strong>只写不读</strong>：secret 值保存后不可读出，预览与任务日志自动掩码{' '}
              <Typography.Text code style={{ fontSize: 12 }}>******</Typography.Text>
              ，仅在渲染那一刻解密经 mTLS 下发，agent 落盘 0600。
            </div>
          </div>
        </div>
      </Card>

      <div
        style={{
          marginTop: 12,
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
        }}
      >
        <Typography.Text type="secondary" style={{ fontSize: 12 }}>
          密钥元数据来自 secrets 表 site: 前缀 · 不含任何明文值
        </Typography.Text>
        <Button type="link" size="small" style={{ padding: 0 }} onClick={() => navigate('/backup')}>
          查看站点备份 →
        </Button>
      </div>
    </div>
  )
}
