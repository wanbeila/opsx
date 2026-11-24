import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { Alert, AutoComplete, Button, Input, InputNumber, Radio, Select, Space, Switch, Tag, message } from 'antd'
import { listDeployments, listNodes, logStreamURL, type LogLine, type NodeView } from '../api/client'

interface BufferedLine extends LogLine {
  id: number
}

const builtinUnits = ['opsx-agent', 'opsx-mysql', 'opsx-redis', 'opsx-docker']

function logErrorText(status: number, serverMsg: string): string {
  if (serverMsg === 'node is offline') return '节点当前离线，无法读取日志'
  if (serverMsg.includes('opsx-')) return 'unit 必须以 opsx- 开头'
  if (serverMsg === 'unit is required for source=journald') return '请填写 journald unit'
  if (serverMsg === 'container is required for source=container') return '请填写容器名'
  if (status === 503) return serverMsg || '节点暂时不可用'
  if (status === 400) return serverMsg || '日志参数不正确'
  return serverMsg || '日志流连接失败'
}

export default function Logs() {
  const [params] = useSearchParams()
  const [nodes, setNodes] = useState<NodeView[]>([])
  const [nodeID, setNodeID] = useState<string>()
  const [source, setSource] = useState<'journald' | 'container'>('journald')
  const [target, setTarget] = useState(params.get('unit') || 'opsx-agent')
  const [unitOptions, setUnitOptions] = useState<string[]>(builtinUnits)
  const [tail, setTail] = useState(100)
  const [connected, setConnected] = useState(false)
  const [paused, setPaused] = useState(false)
  const [autoScroll, setAutoScroll] = useState(true)
  const [lines, setLines] = useState<BufferedLine[]>([])
  const [error, setError] = useState<string>()
  const [status, setStatus] = useState<'idle' | 'live' | 'empty' | 'closed'>('idle')
  const viewRef = useRef<HTMLDivElement>(null)
  const seqRef = useRef(0)
  const pausedRef = useRef(paused)
  const bufferRef = useRef<BufferedLine[]>([])
  const abortRef = useRef<AbortController | null>(null)
  const autoRef = useRef(false)
  pausedRef.current = paused

  useEffect(() => {
    listNodes()
      .then((res) => {
        const list = res.data.nodes ?? []
        setNodes(list)
        const fromQuery = params.get('node_id')
        setNodeID((cur) => cur ?? (fromQuery && list.some((node) => node.id === fromQuery) ? fromQuery : list[0]?.id))
      })
      .catch(() => message.error('加载节点列表失败'))
  }, [params])

  useEffect(() => {
    listDeployments()
      .then((res) => {
        const names = (res.data.deployments ?? [])
          .map((item) => item.name?.trim() ?? '')
          .filter((name) => /^[A-Za-z0-9_.@-]+$/.test(name))
          .map((name) => (name.startsWith('opsx-') ? name : `opsx-${name}`))
        setUnitOptions(Array.from(new Set([...builtinUnits, ...names])))
      })
      .catch(() => {
        setUnitOptions(builtinUnits)
      })
  }, [])

  useEffect(() => {
    if (autoScroll && viewRef.current) {
      viewRef.current.scrollTop = viewRef.current.scrollHeight
    }
  }, [lines, autoScroll])

  const disconnect = useCallback(() => {
    abortRef.current?.abort()
    abortRef.current = null
    setConnected(false)
  }, [])

  useEffect(() => disconnect, [disconnect])

  const connect = useCallback(async () => {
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
    setLines([])
    setStatus('live')
    const controller = new AbortController()
    abortRef.current = controller
    setConnected(true)
    try {
      const res = await fetch(logStreamURL(nodeID, source, target.trim(), tail), {
        credentials: 'include',
        signal: controller.signal,
        headers: { Accept: 'text/event-stream' },
      })
      if (!res.ok) {
        let serverMsg = ''
        try {
          serverMsg = ((await res.json()) as { error?: string }).error ?? ''
        } catch {
          serverMsg = ''
        }
        if (res.status === 401 && serverMsg === 'unauthorized') return
        setError(logErrorText(res.status, serverMsg))
        setStatus('closed')
        setConnected(false)
        return
      }
      const reader = res.body?.getReader()
      if (!reader) {
        setError('浏览器不支持读取日志流')
        setStatus('closed')
        setConnected(false)
        return
      }
      const decoder = new TextDecoder()
      let buf = ''
      let sawLine = false
      for (;;) {
        const chunk = await reader.read()
        if (chunk.done) break
        buf += decoder.decode(chunk.value, { stream: true })
        let split = buf.indexOf('\n\n')
        while (split >= 0) {
          const raw = buf.slice(0, split)
          buf = buf.slice(split + 2)
          let event = 'message'
          const dataLines: string[] = []
          for (const line of raw.split('\n')) {
            if (line.startsWith('event:')) event = line.slice(6).trim()
            else if (line.startsWith('data:')) dataLines.push(line.slice(5).replace(/^ /, ''))
          }
          const data = dataLines.join('\n')
          if (event === 'error') {
            let msg = '日志流错误'
            try {
              msg = (JSON.parse(data) as { error?: string }).error || msg
            } catch {
              if (data) msg = data
            }
            setError(msg)
            setStatus('closed')
            setConnected(false)
            return
          }
          if (!data) {
            split = buf.indexOf('\n\n')
            continue
          }
          try {
            const line = JSON.parse(data) as LogLine
            sawLine = true
            const buffered: BufferedLine = { ...line, id: seqRef.current++ }
            if (pausedRef.current) bufferRef.current.push(buffered)
            else setLines((prev) => [...prev.slice(-1999), buffered])
          } catch {
            // Ignore a malformed event and keep the stream.
          }
          split = buf.indexOf('\n\n')
        }
      }
      setConnected(false)
      setStatus(sawLine ? 'closed' : 'empty')
    } catch (err) {
      if (controller.signal.aborted) {
        setStatus('closed')
        return
      }
      setError(err instanceof Error ? err.message : '日志流连接失败')
      setStatus('closed')
      setConnected(false)
    }
  }, [disconnect, nodeID, source, tail, target])

  useEffect(() => {
    if (autoRef.current || !nodeID || !params.get('node_id')) return
    const wanted = params.get('node_id')
    const node = nodes.find((item) => item.id === nodeID)
    if (!wanted || nodeID !== wanted || !node || node.status !== 'online') return
    autoRef.current = true
    void connect()
  }, [connect, nodeID, nodes, params])

  const resume = () => {
    setPaused(false)
    const buffered = bufferRef.current
    bufferRef.current = []
    if (buffered.length > 0) {
      setLines((prev) => [...prev, ...buffered].slice(-2000))
    }
  }

  const options = useMemo(() => unitOptions.map((value) => ({ value })), [unitOptions])
  const idleText =
    status === 'live'
      ? '已连接，等待日志。'
      : status === 'empty'
        ? '已连接，这段时间没有新日志。'
        : status === 'closed'
          ? '连接已结束。'
          : '尚未连接。选择节点后点击「连接」。'

  return (
    <div>
      <Alert
        type="info"
        showIcon
        style={{ marginBottom: 16 }}
        message="这里是节点上的 journald 或容器实时日志，不是控制面自己的输出。"
        action={
          <Space>
            <Link to="/tasks">任务日志</Link>
            <Link to="/audit">操作审计</Link>
          </Space>
        }
      />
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
            const next = e.target.value as 'journald' | 'container'
            setSource(next)
            setTarget(next === 'journald' ? 'opsx-agent' : '')
          }}
          options={[
            { value: 'journald', label: 'journald' },
            { value: 'container', label: '容器' },
          ]}
          optionType="button"
        />
        {source === 'journald' ? (
          <AutoComplete
            style={{ width: 220 }}
            options={options}
            value={target}
            onChange={setTarget}
            placeholder="unit 名（opsx- 前缀）"
            filterOption={(input, option) =>
              (option?.value ?? '').toLowerCase().includes(input.toLowerCase())
            }
          />
        ) : (
          <Input
            style={{ width: 220 }}
            placeholder="容器名或 ID"
            value={target}
            onChange={(e) => setTarget(e.target.value)}
          />
        )}
        <InputNumber min={1} max={10000} value={tail} onChange={(v) => setTail(v ?? 100)} />
        {connected ? (
          <Button danger onClick={disconnect}>
            断开
          </Button>
        ) : (
          <Button type="primary" onClick={() => void connect()}>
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
        {!connected && status === 'empty' && <Tag>暂无新日志</Tag>}
      </Space>
      {error && (
        <Tag color="error" style={{ marginBottom: 8 }}>
          {error}
        </Tag>
      )}
      <div
        ref={viewRef}
        style={{
          background: '#0d1117',
          border: '1px solid #30363d',
          borderRadius: 8,
          padding: 12,
          height: 'calc(100vh - 300px)',
          overflowY: 'auto',
          fontFamily: "'Courier New', monospace",
          fontSize: 12,
          lineHeight: 1.6,
        }}
      >
        {lines.length === 0 && <span style={{ color: '#7d8590' }}>{idleText}</span>}
        {lines.map((l) => (
          <div
            key={l.id}
            style={{ color: l.stream === 'stderr' ? '#ff7b72' : '#e6edf3', whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}
          >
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
