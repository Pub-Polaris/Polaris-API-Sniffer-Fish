/**
 * polaris_api_sniffer — API 嗅探兽
 *
 * 一个只读为主的小工具：问一句就知道 Unsloth Studio 的 API 在不在、
 * 挂了哪个模型，以及模型库里每个 repo 的「量化 / 多模态 / 草案加速」能力。
 *
 * 工程约束：
 *   · 只 import node 内置模块；
 *   · 不导出 Config（profile 里没有 schemastery）；
 *   · 注册放进 ctx.effect 并交出清理；
 *   · 绝不 kill 任何进程，绝不下载/删除模型。
 *
 * @module dsh-plugin-polaris-sniffer
 */

import fs from 'node:fs'
import net from 'node:net'
import os from 'node:os'
import path from 'node:path'
import { execFile } from 'node:child_process'
import { promisify } from 'node:util'

export const name = 'polaris-api-sniffer'
export const inject = ['tools']

const execFileAsync = promisify(execFile)

const STUDIO_DIR = path.join(os.homedir(), '.unsloth', 'studio')
const HUB_DIR = 'F:\\UnslothModel\\hub'
const DEFAULT_PORT = 8888
const DEFAULT_HOST = '127.0.0.1'
const FOREIGN_PORTS = [18080, 8080, 1234, 5000, 8000, 8081]

/* ------------------------------------------------------------- 端口 --- */

/** 从 studio-<port>-<pid>.pid 解析端口；失败退回 8888 并标记 assumed。 */
function resolvePort() {
  try {
    const files = fs.readdirSync(STUDIO_DIR).filter((f) => /^studio-\d+-\d+\.pid$/.test(f))
    if (files.length) {
      const m = files[0].match(/^studio-(\d+)-\d+\.pid$/)
      if (m) return { port: Number(m[1]), assumed: false }
    }
  } catch {
    /* 目录不存在就退回默认 */
  }
  return { port: DEFAULT_PORT, assumed: true }
}

/** llama-server 的 api key 文件：auth/llama_api_key_<hex> */
function readApiKey() {
  try {
    const dir = path.join(STUDIO_DIR, 'auth')
    const f = fs.readdirSync(dir).find((n) => n.startsWith('llama_api_key'));
    if (!f) return ''
    return fs.readFileSync(path.join(dir, f), 'utf8').trim()
  } catch {
    return ''
  }
}

/* ------------------------------------------------------------- HTTP --- */

async function httpJson(url, { method = 'GET', body, timeoutMs = 2000, headers = {} } = {}) {
  const ctrl = new AbortController()
  const timer = setTimeout(() => ctrl.abort(), timeoutMs)
  try {
    const res = await fetch(url, {
      method,
      headers: { accept: 'application/json', ...(body ? { 'content-type': 'application/json' } : {}), ...headers },
      body: body ? JSON.stringify(body) : undefined,
      signal: ctrl.signal,
    })
    const text = await res.text()
    let json = null
    try { json = text ? JSON.parse(text) : null } catch { /* 非 JSON */ }
    return { ok: res.ok, status: res.status, json, text }
  } finally {
    clearTimeout(timer)
  }
}

/* ------------------------------------------------------- 外部占用 --- */

function tcpOpen(port, host = DEFAULT_HOST, timeoutMs = 200) {
  return new Promise((resolve) => {
    const sock = new net.Socket()
    let done = false
    const finish = (v) => { if (done) return; done = true; sock.destroy(); resolve(v) }
    sock.setTimeout(timeoutMs)
    sock.once('connect', () => finish(true))
    sock.once('timeout', () => finish(false))
    sock.once('error', () => finish(false))
    sock.connect(port, host)
  })
}

const FOREIGN_PROCESS = /^(llama-server|llama-cli|llama-bench|lmstudio|LM Studio|lm-studio)/i

/** Studio 自己管理的 pid：studio.pid、studio-<port>-<pid>.pid、llama-server.pid（"pid:ts"）。 */
function readManagedPids() {
  const pids = new Set()
  const add = (v) => { const n = Number(String(v).trim()); if (Number.isFinite(n) && n > 0) pids.add(n) }
  try {
    for (const f of fs.readdirSync(STUDIO_DIR)) {
      if (f === 'studio.pid' || /^studio-\d+-\d+\.pid$/.test(f)) {
        add(fs.readFileSync(path.join(STUDIO_DIR, f), 'utf8'))
      }
    }
  } catch { /* 忽略 */ }
  try {
    const raw = fs.readFileSync(path.join(STUDIO_DIR, 'llama-server.pid'), 'utf8')
    add(String(raw).split(':')[0])
  } catch { /* 忽略 */ }
  return pids
}

async function listForeignProcesses(managed = new Set()) {
  try {
    const { stdout } = await execFileAsync('tasklist', ['/FO', 'CSV', '/NH'], {
      timeout: 4000,
      windowsHide: true,
      maxBuffer: 4 * 1024 * 1024,
    })
    const out = []
    for (const line of stdout.split(/\r?\n/)) {
      if (!line) continue
      const m = line.match(/^"([^"]+)","(\d+)"/)
      if (!m) continue
      if (!FOREIGN_PROCESS.test(m[1])) continue
      const pid = Number(m[2])
      if (managed.has(pid)) continue
      out.push({ kind: 'process', name: m[1], pid })
    }
    return out
  } catch {
    return []
  }
}

async function scanForeign(studioPort) {
  const managed = readManagedPids()
  const found = await listForeignProcesses(managed)
  // 端口探测：Studio 自己占的端口、以及它子进程占的端口都跳过
  const skip = new Set([studioPort])
  for (const port of FOREIGN_PORTS) {
    if (skip.has(port)) continue
    if (await tcpOpen(port)) found.push({ kind: 'port', name: 'listening', port })
  }
  return found
}

/* ------------------------------------------------------------- 目录 --- */

function safeStat(p) {
  try { return fs.statSync(p) } catch { return null }
}

const QUANT_TOKENS = [
  /\bUD-Q\d+_K_[A-Z0-9_]+/i,
  /\bIQ\d+_[A-Z0-9_]+/i,
  /\bQ\d+_K_[A-Z0-9_]+/i,
  /\bQ\d+_K\b/i,
  /\bQ\d+_\d+\b/i,
  /\bBF16\b/i,
  /\bF16\b/i,
  /\bFP8\b/i,
]

/** mmproj / mtp / dflash / draft 都是配套件，不是主权重。 */
const AUX_GGUF = /^(mmproj|mtp|dflash|draft)|-(draft)\.gguf$/i

function detectQuant(file) {
  for (const re of QUANT_TOKENS) {
    const m = file.match(re)
    if (m) return m[0].toUpperCase()
  }
  return ''
}

/** 扫描 hub：每个 repo 的能力只看 snapshots 里的 symlink 文件名。 */
function scanCatalog() {
  const out = []
  let repos = []
  try { repos = fs.readdirSync(HUB_DIR).filter((n) => n.startsWith('models--')) } catch { return { catalog: out, error: 'hub 不可读' } }
  for (const repo of repos) {
    const snapRoot = path.join(HUB_DIR, repo, 'snapshots')
    let revs = []
    try { revs = fs.readdirSync(snapRoot) } catch { continue }
    for (const rev of revs) {
      const dir = path.join(snapRoot, rev)
      let files = []
      try { files = fs.readdirSync(dir) } catch { continue }
      if (!files.length) {
        out.push({ repo, rev, files: [], quant: '', multimodal: false, speculative: false, sizeGB: 0 })
        continue
      }
      let bytes = 0
      for (const f of files) {
        const st = safeStat(path.join(dir, f))
        if (st && st.size) bytes += st.size
      }
      const ggufs = files.filter((f) => /\.gguf$/i.test(f))
      const mainGgufs = ggufs.filter((f) => !AUX_GGUF.test(f))
      const main = mainGgufs[0] || ggufs[0] || ''
      const quant = main ? detectQuant(main) : ''
      const modalKinds = []
      if (files.some((f) => /^mmproj.*\.gguf$/i.test(f))) modalKinds.push('vision')
      if (files.some((f) => /video_preprocessor_config\.json$/i.test(f))) modalKinds.push('video')
      const multimodal = modalKinds.length > 0
      const speculative = files.some(
        (f) => /^(mtp|dflash).*\.gguf$/i.test(f) || /-draft.*\.gguf$/i.test(f) || /^draft.*\.gguf$/i.test(f),
      )
      const mtpInName = /MTP/i.test(repo) || /MTP/i.test(main)
      out.push({
        repo,
        rev,
        files,
        main,
        quant,
        multimodal,
        modalKinds,
        speculative,
        mtpInName,
        sizeGB: Math.round((bytes / 1024 ** 3) * 100) / 100,
      })
    }
  }
  out.sort((a, b) => a.repo.localeCompare(b.repo))
  return { catalog: out }
}

/* ------------------------------------------------------------- 状态 --- */

function normalizeModels(json) {
  const rows = Array.isArray(json) ? json : (json && (json.data || json.models)) || []
  if (!Array.isArray(rows)) return []
  return rows.map((r) => (typeof r === 'string' ? r : r.id || r.model || r.name || JSON.stringify(r)))
}

async function readStatus({ timeoutMs = 2000 } = {}) {
  const { port, assumed } = resolvePort()
  const base = `http://${DEFAULT_HOST}:${port}`
  const notes = []
  if (assumed) notes.push(`port assumed ${port} (pid 文件不可读)`)

  const foreign = await scanForeign(port)
  let studioPid = null
  try { studioPid = Number(fs.readFileSync(path.join(STUDIO_DIR, 'studio.pid'), 'utf8').trim()) || null } catch { /* 忽略 */ }
  let studio = { reachable: false, port, pid: studioPid, loaded: null, loading: false, models: [] }

  let res = await httpJson(`${base}/api/inference/models`, { timeoutMs })
  if (res.status === 401) {
    const key = readApiKey()
    if (key) {
      res = await httpJson(`${base}/api/inference/models`, { timeoutMs, headers: { authorization: `Bearer ${key}` } })
      notes.push('used llama_api_key (401 retry)')
    }
  }
  if (!res.ok && res.status === 0) notes.push('studio 未响应')
  if (res.status && res.status !== 200 && res.status !== 401) notes.push(`models HTTP ${res.status}`)

  if (res.ok) {
    studio.reachable = true
    studio.models = normalizeModels(res.json)
    studio.loaded = studio.models[0] || null
    const prog = await httpJson(`${base}/api/inference/load-progress`, { timeoutMs: 800 })
    if (prog.ok && prog.json) {
      const p = prog.json
      studio.loading = Boolean(p.active || p.loading || (typeof p.progress === 'number' && p.progress > 0 && p.progress < 100))
      if (studio.loading) studio.progress = p
    }
  }

  let verdict = 'down'
  if (studio.loading) verdict = 'busy'
  else if (foreign.length) verdict = 'foreign'
  else if (studio.reachable) verdict = 'ready'

  return { verdict, studio, foreign, notes }
}

/* ------------------------------------------------------------- 工具 --- */

function textTool({ name, description, parameters, execute }) {
  return {
    name,
    description,
    parameters: { type: 'object', properties: parameters ?? {} },
    output: {
      schema: { type: 'string' },
      render: (_args, value) => [{ type: 'text', text: typeof value === 'string' ? value : JSON.stringify(value, null, 2) }],
    },
    execute,
  }
}

function ok(data) { return JSON.stringify(data, null, 2) }

async function doLoad(model, timeoutMs) {
  const { port } = resolvePort()
  const base = `http://${DEFAULT_HOST}:${port}`
  let key = ''
  let res = await httpJson(`${base}/api/inference/load`, {
    method: 'POST', body: { model_path: model }, timeoutMs,
  })
  if (res.status === 401) {
    key = readApiKey()
    if (key) {
      res = await httpJson(`${base}/api/inference/load`, {
        method: 'POST', body: { model_path: model }, timeoutMs,
        headers: { authorization: `Bearer ${key}` },
      })
    }
  }
  return { ok: res.ok, status: res.status, json: res.json, text: (res.text || '').slice(0, 500), key }
}

async function doUnload(timeoutMs) {
  const { port } = resolvePort()
  const base = `http://${DEFAULT_HOST}:${port}`
  let res = await httpJson(`${base}/api/inference/unload`, { method: 'POST', body: {}, timeoutMs })
  if (res.status === 401) {
    const key = readApiKey()
    if (key) {
      res = await httpJson(`${base}/api/inference/unload`, {
        method: 'POST', body: {}, timeoutMs, headers: { authorization: `Bearer ${key}` },
      })
    }
  }
  return { ok: res.ok, status: res.status, json: res.json, text: (res.text || '').slice(0, 500) }
}

const definition = textTool({
  name: 'polaris_api_sniffer',
  description:
    'API 嗅探兽：探测 Unsloth Studio 的本地模型 API 与模型库。' +
    'status 返回 verdict（ready/down/busy/foreign）、已加载模型、外部占用证据；' +
    'catalog 列出每个模型的量化/多模态/草案加速能力（按快照目录里的文件名判断）。' +
    'foreign 表示有非本 API 的进程或端口在占模型——此时应降级为主 agent 处理，并询问用户是否卸载。',
  parameters: {
    action: {
      type: 'string',
      enum: ['status', 'catalog', 'load', 'unload', 'ensure'],
      description: 'status=查状态；catalog=扫模型库；load/unload=装卸；ensure=确保指定模型已加载',
    },
    model: {
      type: 'string',
      description: 'load/ensure 用：模型 id 或 .gguf 路径',
    },
    timeoutMs: {
      type: 'number',
      description: 'HTTP 超时；status 默认 2000，load 默认 120000',
    },
  },
  async execute(args = {}) {
    const action = args.action || 'status'
    const t = Number(args.timeoutMs) || 0

    if (action === 'catalog') {
      return ok(scanCatalog())
    }

    if (action === 'status') {
      return ok(await readStatus({ timeoutMs: t || 2000 }))
    }

    if (action === 'load') {
      if (!args.model) return ok({ error: 'load 需要 model' })
      const r = await doLoad(args.model, t || 120000)
      const after = await readStatus()
      return ok({ requested: args.model, load: r, status: after })
    }

    if (action === 'unload') {
      const r = await doUnload(t || 30000)
      const after = await readStatus()
      return ok({ unload: r, status: after })
    }

    if (action === 'ensure') {
      if (!args.model) return ok({ error: 'ensure 需要 model' })
      const before = await readStatus()
      if (before.verdict === 'down') return ok({ skipped: 'studio down', status: before })
      if (before.verdict === 'foreign') return ok({ skipped: 'foreign process holds a model', status: before })
      if (before.studio.loaded === args.model) return ok({ already: args.model, status: before })
      if (before.studio.loaded) await doUnload(t || 30000)
      const r = await doLoad(args.model, t || 120000)
      return ok({ requested: args.model, load: r, status: await readStatus() })
    }

    return ok({ error: `未知 action: ${action}` })
  },
})

export function apply(ctx, _config) {
  ctx.effect(() => {
    const dispose = ctx.tools.register(definition)
    return () => {
      try { dispose?.() } catch { /* 清理失败不影响宿主 */ }
    }
  })
}
