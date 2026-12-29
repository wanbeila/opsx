import { test } from '@playwright/test'
import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process'
import fs from 'node:fs'
import net from 'node:net'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const repoRoot = path.resolve(__dirname, '..', '..')

function pickFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer()
    srv.unref()
    srv.on('error', reject)
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address()
      const port = typeof addr === 'object' && addr ? addr.port : 0
      srv.close(() => resolve(port))
    })
  })
}

function resolveOpsxBinary(): string {
  if (process.env.OPSX_BIN) return process.env.OPSX_BIN
  const candidates =
    process.platform === 'win32'
      ? [path.join(repoRoot, 'bin', 'opsx.exe')]
      : process.platform === 'darwin'
        ? [path.join(repoRoot, 'bin', 'opsx'), path.join(repoRoot, 'bin', 'opsx-darwin-arm64')]
        : [path.join(repoRoot, 'bin', 'opsx'), path.join(repoRoot, 'bin', 'opsx-linux-amd64')]
  for (const p of candidates) {
    if (fs.existsSync(p)) return p
  }
  throw new Error(`opsx binary not found; checked: ${candidates.join(', ')}`)
}

export function useOpsxServer() {
  const server = { baseURL: '', initToken: '' }
  let serverProc: ChildProcessWithoutNullStreams | null = null
  let tmpDir = ''

  test.beforeAll(async () => {
    const binPath = resolveOpsxBinary()
    const port = await pickFreePort()
    const listenAddr = `127.0.0.1:${port}`
    server.baseURL = `https://${listenAddr}`
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'opsx-pw-e2e-'))

    serverProc = spawn(
      binPath,
      [
        'server',
        '--listen',
        listenAddr,
        '--advertise',
        listenAddr,
        '--data-dir',
        path.join(tmpDir, 'data'),
        '--master-key-file',
        path.join(tmpDir, 'master.key'),
      ],
      { stdio: ['pipe', 'pipe', 'pipe'] },
    )

    server.initToken = await new Promise<string>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('timed out waiting for opsx Initialization token')), 20_000)
      let stderrBuf = ''
      serverProc!.stderr.on('data', (chunk) => {
        stderrBuf += String(chunk)
      })
      serverProc!.on('exit', (code) => {
        clearTimeout(timer)
        reject(new Error(`opsx server exited early (code=${code}): ${stderrBuf}`))
      })
      let outBuf = ''
      serverProc!.stdout.on('data', (chunk) => {
        outBuf += String(chunk)
        for (const line of outBuf.split(/\r?\n/)) {
          if (line.startsWith('Initialization token: ')) {
            clearTimeout(timer)
            resolve(line.slice('Initialization token: '.length).trim())
            return
          }
        }
      })
    })
  })

  test.afterAll(async () => {
    if (serverProc && !serverProc.killed) {
      serverProc.kill()
      await new Promise<void>((resolve) => {
        serverProc!.once('exit', () => resolve())
        setTimeout(resolve, 3000)
      })
    }
    if (tmpDir) {
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })

  return server
}
