import { useEffect, useRef, useState } from 'react'
import { Button, Input, Select, Space, message } from 'antd'
import {
  canOpenTerminal,
  currentUser,
  listNodes,
  requestTerminalApproval,
  terminalSocketURL,
  type NodeView,
} from '../api/client'

// Terminal is the web shell. The menu and this page stay hidden unless
// the signed-in role has terminal.open. Connecting always needs a
// consumed terminal.open approval; the UI does not offer an environment
// exemption.
export default function Terminal() {
  const [allowed, setAllowed] = useState<boolean | null>(null)
  const [nodes, setNodes] = useState<NodeView[]>([])
  const [nodeID, setNodeID] = useState<string>()
  const [approvalID, setApprovalID] = useState('')
  const [connected, setConnected] = useState(false)
  const [output, setOutput] = useState('')
  const [line, setLine] = useState('')
  const wsRef = useRef<WebSocket | null>(null)
  const viewRef = useRef<HTMLPreElement>(null)

  useEffect(() => {
    currentUser()
      .then((res) => setAllowed(canOpenTerminal(res.data.role)))
      .catch(() => setAllowed(false))
  }, [])

  useEffect(() => {
    if (!allowed) return
    listNodes()
      .then((res) => {
        const list = res.data.nodes ?? []
        setNodes(list)
        if (list.length > 0) setNodeID((cur) => cur ?? list[0].id)
      })
      .catch(() => message.error('加载节点列表失败'))
  }, [allowed])

  useEffect(() => {
    if (viewRef.current) viewRef.current.scrollTop = viewRef.current.scrollHeight
  }, [output])

  useEffect(() => {
    return () => wsRef.current?.close()
  }, [])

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
    if (!approvalID.trim()) {
      message.warning('请先取得 terminal.open 批准')
      return
    }
    disconnect()
    const ws = new WebSocket(terminalSocketURL(nodeID, approvalID.trim()))
    wsRef.current = ws
    ws.binaryType = 'arraybuffer'
    ws.onopen = () => setConnected(true)
    ws.onmessage = (evt) => {
      const text =
        typeof evt.data === 'string' ? evt.data : new TextDecoder().decode(evt.data as ArrayBuffer)
      setOutput((prev) => (prev + text).slice(-20000))
    }
    ws.onerror = () => message.error('终端连接失败')
    ws.onclose = () => {
      setConnected(false)
      if (wsRef.current === ws) wsRef.current = null
    }
  }

  const send = () => {
    const ws = wsRef.current
    if (!ws || ws.readyState !== WebSocket.OPEN || line === '') return
    ws.send(line.endsWith('\n') ? line : `${line}\n`)
    setLine('')
  }

  return (
    <div>
      <Space style={{ marginBottom: 16 }} wrap>
        <Select
          placeholder="选择节点"
          style={{ width: 260 }}
          value={nodeID}
          onChange={setNodeID}
          options={nodes.map((n) => ({ value: n.id, label: n.hostname ? `${n.hostname} (${n.id})` : n.id }))}
        />
        <Input
          style={{ width: 280 }}
          placeholder="terminal.open 批准号"
          value={approvalID}
          onChange={(e) => setApprovalID(e.target.value)}
        />
        <Button onClick={requestApproval} disabled={connected}>
          申请批准
        </Button>
        {connected ? (
          <Button danger onClick={disconnect}>
            断开
          </Button>
        ) : (
          <Button type="primary" onClick={connect}>
            连接
          </Button>
        )}
      </Space>
      <pre
        ref={viewRef}
        style={{
          margin: 0,
          minHeight: 360,
          maxHeight: 520,
          overflow: 'auto',
          padding: 16,
          background: '#0f172a',
          color: '#e2e8f0',
          borderRadius: 8,
          fontFamily: 'JetBrains Mono Variable, ui-monospace, monospace',
          fontSize: 13,
          whiteSpace: 'pre-wrap',
        }}
      >
        {output || '连接后显示会话输出。每次打开都会消耗一次 terminal.open 批准。'}
      </pre>
      <Space.Compact style={{ marginTop: 12, width: '100%' }}>
        <Input
          value={line}
          disabled={!connected}
          placeholder="输入并回车发送"
          onChange={(e) => setLine(e.target.value)}
          onPressEnter={send}
        />
        <Button type="primary" disabled={!connected} onClick={send}>
          发送
        </Button>
      </Space.Compact>
    </div>
  )
}
