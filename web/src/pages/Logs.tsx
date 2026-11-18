import { useEffect, useRef, useState } from 'react'
import { Button, Input, InputNumber, Radio, Select, Space, Switch, Tag, message } from 'antd'
import { listNodes, logStreamURL, type LogLine, type NodeView } from '../api/client'

interface BufferedLine extends LogLine {
  id: number
}

export default function Logs() {
  const [nodes, setNodes] = useState<NodeView[]>([])
  const [nodeID, setNodeID] = useState<string>()
  const [source, setSource] = useState<'journald' | 'container'>('journald')
  const [target, setTarget] = useState('opsx-docker')
  const [tail, setTail] = useState(100)
  const [connected, setConnected] = useState(false)
  const [paused, setPaused] = useState(false)
  const [autoScroll, setAutoScroll] = useState(true)
  const [lines, setLines] = useState<BufferedLine[]>([])
  const [error, setError] = useState<string>()
  const esRef = useRef<EventSource | null>(null)
  const viewRef = useRef<HTMLDivElement>(null)
  const seqRef = useRef(0)
  const pausedRef = useRef(paused)
  const bufferRef = useRef<BufferedLine[]>([])
  pausedRef.current = paused

  useEffect(() => {
    listNodes()
      .then((res) => {
        const list = res.data.nodes ?? []
        setNodes(list)
        if (list.length > 0) setNodeID((cur) => cur ?? list[0].id)
      })
      .catch(() => message.error('加载节点列表失败'))
  }, [])

  useEffect(() => {
    if (autoScroll && viewRef.current) {
      viewRef.current.scrollTop = viewRef.current.scrollHeight
    }
  }, [lines, autoScroll])

  const disconnect = () => {
    esRef.current?.close()
    esRef.current = null
    setConnected(false)
  }

  useEffect(() => disconnect, [])

  const connect = () => {
    if (!nodeID) {
      message.warning('请先选择节点')
      return
    }
    if (!target.trim()) {
      message.warning(source === 'journald' ? '请输入 unit 名' : '请输入容器名')
      return
    }
    disconnect()
    setError(undefined)
    const es = new EventSource(logStreamURL(nodeID, source, target.trim(), tail))
    esRef.current = es
    setConnected(true)
    es.onmessage = (evt) => {
      try {
        const line = JSON.parse(evt.data) as LogLine
        const buffered: BufferedLine = { ...line, id: seqRef.current++ }
        if (pausedRef.current) {
          bufferRef.current.push(buffered)
        } else {
          setLines((prev) => [...prev.slice(-1999), buffered])
        }
      } catch {
        // ignore malformed events
      }
    }
    es.addEventListener('error', (evt) => {
      const data = (evt as MessageEvent).data
      if (data) {
        try {
          setError((JSON.parse(data) as { error?: string }).error ?? '日志流错误')
        } catch {
          setError('日志流错误')
        }
      }
      disconnect()
    })
    es.onerror = () => {
      // EventSource fires onerror on normal stream end too; only report
      // when the connection never opened or dropped unexpectedly.
      if (es.readyState === EventSource.CLOSED) {
        setConnected(false)
      }
    }
  }

  const resume = () => {
    setPaused(false)
    const buffered = bufferRef.current
    bufferRef.current = []
    if (buffered.length > 0) {
      setLines((prev) => [...prev, ...buffered].slice(-2000))
    }
  }

  return (
    <div>
      <Space style={{ marginBottom: 16 }} wrap>
        <Select
          placeholder="选择节点"
          style={{ width: 220 }}
          value={nodeID}
          onChange={setNodeID}
          options={nodes.map((n) => ({ value: n.id, label: `${n.hostname} (${n.id.slice(0, 8)})` }))}
        />
        <Radio.Group
          value={source}
          onChange={(e) => {
            setSource(e.target.value)
            setTarget(e.target.value === 'journald' ? 'opsx-docker' : '')
          }}
          options={[
            { value: 'journald', label: 'journald' },
            { value: 'container', label: '容器' },
          ]}
          optionType="button"
        />
        <Input
          style={{ width: 200 }}
          placeholder={source === 'journald' ? 'unit 名（opsx- 前缀）' : '容器名或 ID'}
          value={target}
          onChange={(e) => setTarget(e.target.value)}
        />
        <InputNumber min={1} max={10000} value={tail} onChange={(v) => setTail(v ?? 100)} />
        {connected ? (
          <Button danger onClick={disconnect}>
            断开
          </Button>
        ) : (
          <Button type="primary" onClick={connect}>
            连接
          </Button>
        )}
        {connected && (
          <Button onClick={() => (paused ? resume() : setPaused(true))}>
            {paused ? `继续（${bufferRef.current.length} 条缓冲）` : '暂停'}
          </Button>
        )}
        <Button onClick={() => setLines([])}>清空</Button>
        <span>
          自动滚动 <Switch size="small" checked={autoScroll} onChange={setAutoScroll} />
        </span>
        {connected && <Tag color="processing">已连接</Tag>}
      </Space>
      {error && <Tag color="error" style={{ marginBottom: 8 }}>{error}</Tag>}
      <div
        ref={viewRef}
        style={{
          background: '#0d1117',
          border: '1px solid #30363d',
          borderRadius: 8,
          padding: 12,
          height: 'calc(100vh - 240px)',
          overflowY: 'auto',
          fontFamily: "'Courier New', monospace",
          fontSize: 12,
          lineHeight: 1.6,
        }}
      >
        {lines.length === 0 && <span style={{ color: '#7d8590' }}>（无日志，点击「连接」开始实时查看）</span>}
        {lines.map((l) => (
          <div key={l.id} style={{ color: l.stream === 'stderr' ? '#ff7b72' : '#e6edf3', whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>
            <span style={{ color: '#7d8590' }}>
              {new Date(l.timestamp).toLocaleTimeString('zh-CN', { hour12: false })}{' '}
            </span>
            {l.message}
          </div>
        ))}
      </div>
    </div>
  )
}
