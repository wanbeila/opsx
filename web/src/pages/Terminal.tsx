import { useEffect, useRef, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { Button, Input, Select, Space, Tag, message } from 'antd'
import { Terminal } from '@xterm/xterm'
import { FitAddon } from '@xterm/addon-fit'
import '@xterm/xterm/css/xterm.css'
import {
  canOpenTerminal,
  currentUser,
  getApprovalPolicy,
  listNodes,
  requestTerminalApproval,
  terminalSocketURL,
  type NodeView,
} from '../api/client'

export default function TerminalPage() {
  const [params] = useSearchParams()
  const [allowed, setAllowed] = useState<boolean | null>(null)
  const [needsApproval, setNeedsApproval] = useState(true)
  const [nodes, setNodes] = useState<NodeView[]>([])
  const [nodeID, setNodeID] = useState<string>()
  const [approvalID, setApprovalID] = useState('')
  const [connected, setConnected] = useState(false)
  const [hint, setHint] = useState('')
  const wsRef = useRef<WebSocket | null>(null)
  const termRef = useRef<Terminal | null>(null)
  const fitRef = useRef<FitAddon | null>(null)
  const viewRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    currentUser()
      .then((res) => setAllowed(canOpenTerminal(res.data.role)))
      .catch(() => setAllowed(false))
    getApprovalPolicy()
      .then((res) => setNeedsApproval((res.data.operations ?? []).includes('terminal.open')))
      .catch(() => setNeedsApproval(true))
  }, [])

  useEffect(() => {
    if (!allowed) return
    listNodes()
      .then((res) => {
        const list = res.data.nodes ?? []
        setNodes(list)
        const fromQuery = params.get('node_id')
        setNodeID((cur) => cur ?? (fromQuery && list.some((node) => node.id === fromQuery) ? fromQuery : list[0]?.id))
      })
      .catch(() => message.error('加载节点列表失败'))
  }, [allowed, params])

  useEffect(() => {
    const el = viewRef.current
    if (!el || allowed === false) return
    const term = new Terminal({
      cursorBlink: true,
      fontFamily: 'JetBrains Mono Variable, ui-monospace, monospace',
      fontSize: 13,
      theme: { background: '#0f172a', foreground: '#e2e8f0' },
    })
    const fit = new FitAddon()
    term.loadAddon(fit)
    term.open(el)
    fit.fit()
    termRef.current = term
    fitRef.current = fit
    const sendResize = () => {
      const ws = wsRef.current
      if (!ws || ws.readyState !== WebSocket.OPEN) return
      ws.send(JSON.stringify({ type: 'resize', cols: term.cols, rows: term.rows }))
    }
    const observer = new ResizeObserver(() => {
      fit.fit()
      sendResize()
    })
    observer.observe(el)
    term.onData((data) => {
      const ws = wsRef.current
      if (!ws || ws.readyState !== WebSocket.OPEN) return
      ws.send(new TextEncoder().encode(data))
    })
    return () => {
      observer.disconnect()
      wsRef.current?.close()
      wsRef.current = null
      term.dispose()
      termRef.current = null
      fitRef.current = null
    }
  }, [allowed])

  if (allowed === null) return null
  if (!allowed) return null

  const disconnect = () => {
    wsRef.current?.close()
    wsRef.current = null
    setConnected(false)
  }

  const requestApproval = async () => {
    if (!nodeID) {
      message.warning('请先选择节点')
      return
    }
    try {
      const res = await requestTerminalApproval(nodeID)
      if (res.data.id) setApprovalID(res.data.id)
      message.info('已提交打开终端的批准，通过后再连接')
    } catch {
      message.error('申请批准失败')
    }
  }

  const connect = () => {
    if (!nodeID) {
      message.warning('请先选择节点')
      return
    }
    if (needsApproval && !approvalID.trim()) {
      message.warning('请先取得 terminal.open 批准')
      return
    }
    disconnect()
    setHint('')
    const ws = new WebSocket(terminalSocketURL(nodeID, needsApproval ? approvalID.trim() : ''))
    wsRef.current = ws
    ws.binaryType = 'arraybuffer'
    ws.onopen = () => {
      setConnected(true)
      fitRef.current?.fit()
      const term = termRef.current
      if (term) ws.send(JSON.stringify({ type: 'resize', cols: term.cols, rows: term.rows }))
    }
    ws.onmessage = (evt) => {
      const term = termRef.current
      if (!term) return
      if (typeof evt.data === 'string') term.write(evt.data)
      else term.write(new Uint8Array(evt.data as ArrayBuffer))
    }
    ws.onerror = () => {
      setHint('连接失败。若节点在线，请到目标机把 /etc/opsx/policy.yaml 的 terminal 设为 true，并重启 opsx-agent。')
      message.error('终端连接失败')
    }
    ws.onclose = () => {
      setConnected(false)
      if (wsRef.current === ws) wsRef.current = null
    }
  }

  return (
    <div>
      <div style={{ marginBottom: 12, color: '#6b7280', fontSize: 13, lineHeight: 1.6 }}>
        浏览器里的交互式命令行，经 opsx-agent 开在目标主机上。会话会录像并写入审计。
        {needsApproval ? ' 当前策略要求 terminal.open 批准。' : ' 当前策略允许直接连接。'}
      </div>
      <Space style={{ marginBottom: 16 }} wrap>
        <Select
          placeholder="选择节点"
          style={{ width: 260 }}
          value={nodeID}
          onChange={setNodeID}
          options={nodes.map((n) => ({ value: n.id, label: n.hostname ? `${n.hostname} (${n.id})` : n.id }))}
        />
        {needsApproval && (
          <Input
            style={{ width: 280 }}
            placeholder="terminal.open 批准号"
            value={approvalID}
            onChange={(e) => setApprovalID(e.target.value)}
          />
        )}
        {needsApproval && (
          <Button onClick={() => void requestApproval()} disabled={connected}>
            申请批准
          </Button>
        )}
        {needsApproval && <Link to="/approvals">去审批</Link>}
        {connected ? (
          <Button danger onClick={disconnect}>
            断开
          </Button>
        ) : (
          <Button type="primary" onClick={connect}>
            连接
          </Button>
        )}
        {connected && <Tag color="processing">已连接</Tag>}
      </Space>
      {hint && (
        <div style={{ marginBottom: 12, color: '#b45309', fontSize: 13 }}>{hint}</div>
      )}
      <div
        ref={viewRef}
        style={{
          height: 'calc(100vh - 240px)',
          minHeight: 360,
          borderRadius: 8,
          overflow: 'hidden',
          background: '#0f172a',
          padding: 8,
        }}
      />
    </div>
  )
}
