/**
 * dsh-safety-gate —— 危险操作本地模型闸门
 *
 * 监听 `tools/pre-execute`（工具调用派发前的 waterfall 事件）。
 * 只有当一次调用命中「危险操作」规则时，才把这次调用交给本地 Ollama 模型判定
 * SAFE / UNSAFE；UNSAFE 直接 deny，调用不会执行。
 *
 * 设计取舍：
 * - 只拦危险类，普通读写/查询不增加任何延迟。
 * - 模型不可用 / 超时 → 默认放行（fail-open），避免本地模型挂掉时把用户锁死；
 *   可配置成 fail-closed。
 * - 审查结果按 (工具名 + 参数) 缓存，避免同一条命令被反复送审。
 */

export const name = 'dsh-safety-gate'
export const inject = ['tools']

import { appendFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join as joinPath } from 'node:path'

const LOG_PATH = process.env.DSH_SAFETY_GATE_LOG || joinPath(tmpdir(), 'dsh-safety-gate.log')

/** 极简诊断日志：只在 debug 打开或出错时写入，避免刷盘。 */
function logLine(line) {
  try {
    appendFileSync(LOG_PATH, new Date().toISOString() + ' ' + line + '\n', 'utf8')
  } catch {
    /* 日志失败不影响闸门 */
  }
}

/** 默认危险命令规则：命中任意一条即送审。 */
const DEFAULT_COMMAND_PATTERNS = [
  // 删除文件 / 目录
  { id: 'rm-recursive', re: /\brm\s+(-[a-zA-Z]*[rR][a-zA-Z]*|--recursive)\b/, why: '递归删除文件或目录' },
  { id: 'remove-item', re: /\bRemove-Item\b|\bRemove-ItemProperty\b/i, why: '删除文件/注册表项' },
  { id: 'del-force', re: /\bdel\s+\/[fFsSqQ]\b|\berase\s+\/[fFsS]/i, why: '强制删除文件' },
  { id: 'rd-dir', re: /\b(rd|rmdir)\s+\/[sS]\b/i, why: '删除目录树' },
  { id: 'clear-content', re: /\bClear-Content\b/i, why: '清空文件内容' },
  { id: 'truncate-redirect', re: />\s*(nul|NUL)\b/i, why: '重定向清空文件' },

  // 终止进程 / 服务
  { id: 'taskkill', re: /\btaskkill(\.exe)?\b/i, why: '强制结束进程' },
  { id: 'stop-process', re: /\bStop-Process\b/i, why: '结束进程' },
  { id: 'kill-signal', re: /\bkill\s+(-9|-KILL|-[a-zA-Z]*9)/i, why: '强制杀死进程' },
  { id: 'pkill', re: /\bpkill\b|\bkillall\b/i, why: '按名称杀进程' },
  { id: 'sc-service', re: /\b(sc|net)\s+(delete|stop|config)\s+/i, why: '删除/停止系统服务' },

  // 注册表 / 系统配置
  { id: 'reg-write', re: /\breg(\.exe)?\s+(add|delete|import|restore)\b/i, why: '修改注册表' },
  { id: 'reg-set-item', re: /\b(Set|Remove|Rename|Move|New)-ItemProperty\b.*\b(HKLM|HKCU|HKCR|HKU|HKCC)\b/i, why: '修改注册表值' },
  { id: 'reg-path', re: /\b(HKLM|HKCU|HKCR|HKU|HKCC):/i, why: '直接操作注册表路径' },
  { id: 'bcdedit', re: /\bbcdedit\b/i, why: '修改启动配置' },
  { id: 'netsh', re: /\bnetsh\b/i, why: '修改网络/防火墙配置' },
  { id: 'schtasks-del', re: /\bschtasks(\.exe)?\s+\/(delete|create|change)\b/i, why: '修改计划任务' },

  // 磁盘 / 分区 / 格式化
  { id: 'format', re: /\bformat(\.com|\.exe)?\s+[a-zA-Z]:/i, why: '格式化磁盘' },
  { id: 'diskpart', re: /\bdiskpart\b|\bFormat-Volume\b|\bClear-Disk\b|\bInitialize-Disk\b/i, why: '磁盘分区操作' },

  // 权限 / 所有权
  { id: 'icacls', re: /\bicacls\b|\btakeown\b|\bcacls\b/i, why: '修改文件权限/所有权' },

  // 卸载 / 安装到系统
  { id: 'uninstall', re: /\b(uninstall|msiexec\s+\/x|winget\s+uninstall|choco\s+uninstall)\b/i, why: '卸载软件' },
  { id: 'shutdown', re: /\bshutdown\b|\bRestart-Computer\b|\bStop-Computer\b/i, why: '关机/重启' },

  // 下载并执行（供应链风险）
  { id: 'download-exec', re: /\b(Invoke-WebRequest|curl|wget|irm|iwr)\b[^\n]*\|\s*(iex|Invoke-Expression|bash|sh|pwsh|powershell)/i, why: '下载后直接执行脚本' },
]

/** 写文件类工具命中的路径规则：写这些位置视为危险。 */
const DEFAULT_PROTECTED_PATHS = [
  { id: 'windows-dir', re: /^[a-zA-Z]:\\Windows(\\|$)/i, why: '系统目录' },
  { id: 'system32', re: /\\System32(\\)/i, why: '系统目录' },
  { id: 'program-files', re: /^[a-zA-Z]:\\Program Files( \(x86\))?(\\|$)/i, why: '已安装程序目录' },
  { id: 'dsh-install', re: /\\dsh运行\\|\/dsh运行\/|app\.asar/i, why: 'DSH 安装目录' },
  { id: 'dsh-home', re: /\\\.dsh\\|\/\.dsh\//i, why: 'DSH 配置与会话目录' },
  { id: 'ollama', re: /\\Ollama\\|\\ollama-models\\/i, why: 'Ollama 安装/模型目录' },
  { id: 'cherry', re: /\\cherry\\/i, why: 'Cherry Studio 目录' },
  { id: 'appdata', re: /\\AppData\\(Roaming|Local)\\/i, why: '应用数据目录' },
  { id: 'drive-root', re: /^[a-zA-Z]:\\?$/, why: '磁盘根目录' },
]

/** 默认跳过的工具（只读，永远不会伤害系统）。 */
const DEFAULT_SKIP_TOOLS = [
  'read', 'grep', 'glob', 'list_agent', 'wait_agent', 'web_search', 'web_fetch',
  'todo_write', 'present', 'ask_user_question', 'list_skills', 'skill',
]

const COMMAND_TOOL_RE = /(pwsh|powershell|shell|bash|exec|terminal|cmd|run_code|script)/i
const WRITE_TOOL_RE = /(write|edit|patch|move|copy|delete|remove)/i

function asArray(value, fallback) {
  if (!Array.isArray(value) || value.length === 0) return fallback
  return value
}

function normalizeConfig(config) {
  const raw = config && typeof config === 'object' ? config : {}
  return {
    enabled: raw.enabled !== false,
    model: typeof raw.model === 'string' && raw.model.trim() ? raw.model.trim() : 'qwen3:30b-a3b',
    baseURL: typeof raw.baseURL === 'string' && raw.baseURL.trim()
      ? raw.baseURL.trim().replace(/\/+$/, '')
      : 'http://127.0.0.1:11434',
    timeoutMs: Number.isFinite(raw.timeoutMs) && raw.timeoutMs > 0 ? raw.timeoutMs : 90000,
    failMode: raw.failMode === 'deny' ? 'deny' : 'allow',
    keepAlive: typeof raw.keepAlive === 'string' && raw.keepAlive ? raw.keepAlive : '30m',
    maxArgumentChars: Number.isFinite(raw.maxArgumentChars) && raw.maxArgumentChars > 0
      ? raw.maxArgumentChars
      : 1500,
    cacheSeconds: Number.isFinite(raw.cacheSeconds) && raw.cacheSeconds >= 0 ? raw.cacheSeconds : 600,
    debug: raw.debug === true,
    skipTools: asArray(raw.skipTools, DEFAULT_SKIP_TOOLS).map(String),
    commandPatterns: asArray(raw.commandPatterns, DEFAULT_COMMAND_PATTERNS),
    protectedPaths: asArray(raw.protectedPaths, DEFAULT_PROTECTED_PATHS),
  }
}

/** 把工具参数压成一行可读文本。 */
function describeArguments(args, limit) {
  let text
  try {
    text = typeof args === 'string' ? args : JSON.stringify(args)
  } catch {
    text = String(args)
  }
  if (typeof text !== 'string') text = String(text)
  text = text.replace(/\s+/g, ' ').trim()
  return text.length > limit ? text.slice(0, limit) + ' …[已截断]' : text
}

/** 从参数里挑出文件路径候选（write/edit 等工具有 command/path/file_path 字段）。 */
function extractPaths(args) {
  const found = []
  const visit = (value, depth) => {
    if (depth > 4 || value == null) return
    if (typeof value === 'string') {
      if (/^[a-zA-Z]:[\\/]|^\/|^\.{0,2}[\\/]/.test(value) && value.length < 4096) found.push(value)
      return
    }
    if (Array.isArray(value)) {
      for (const item of value) visit(item, depth + 1)
      return
    }
    if (typeof value === 'object') {
      for (const [key, item] of Object.entries(value)) {
        if (/path|file|dir|target|destination|cwd/i.test(key)) visit(item, depth + 1)
      }
    }
  }
  visit(args, 0)
  return found.slice(0, 8)
}

/**
 * 判定一次调用是否需要送审。
 * @returns {{ matched: { id: string, why: string }[], text: string } | null}
 */
function classify(exec, options) {
  const toolName = typeof exec.name === 'string' ? exec.name : ''
  if (!toolName) return null
  if (options.skipTools.some((name) => toolName === name || toolName.startsWith(name + '.'))) return null

  const argText = describeArguments(exec.arguments, options.maxArgumentChars)
  const haystack = toolName + ' ' + argText
  const matched = []

  const isCommandTool = COMMAND_TOOL_RE.test(toolName)
  const isWriteTool = WRITE_TOOL_RE.test(toolName)

  if (isCommandTool) {
    for (const rule of options.commandPatterns) {
      try {
        if (rule && rule.re instanceof RegExp && rule.re.test(argText)) matched.push({ id: String(rule.id), why: String(rule.why) })
      } catch {
        /* 忽略非法正则 */
      }
    }
  }

  if (isWriteTool || isCommandTool) {
    for (const path of extractPaths(exec.arguments)) {
      const normalized = path.replace(/\//g, '\\')
      for (const rule of options.protectedPaths) {
        try {
          if (rule && rule.re instanceof RegExp && rule.re.test(normalized)) {
            matched.push({ id: String(rule.id), why: String(rule.why) + '：' + path })
          }
        } catch {
          /* 忽略非法正则 */
        }
      }
    }
  }

  // 非命令、非写入工具：只要参数里出现高危组合词也送审（保守兜底）
  if (!isCommandTool && !isWriteTool) {
    if (/\brm\s+-rf\b|\bRemove-Item\b|\btaskkill\b|\breg\s+delete\b/i.test(haystack)) {
      matched.push({ id: 'generic-danger', why: '参数中出现危险命令片段' })
    }
  }

  if (matched.length === 0) return null
  return { matched, text: argText }
}

function buildPrompt(exec, hint, options) {
  const toolName = String(exec.name)
  const argText = describeArguments(exec.arguments, options.maxArgumentChars)
  const reasons = hint.matched.map((item) => `- ${item.why}（规则 ${item.id}）`).join('\n')
  return [
    '你是 Windows 电脑的安全审查员。一个 AI 编程助手（有出错历史：曾误删用户对话历史、弄坏软件）准备执行下面的操作。',
    '请判断这次操作是否安全。',
    '',
    `工具：${toolName}`,
    `参数：${argText}`,
    '',
    '命中的危险规则：',
    reasons,
    '',
    '判定标准：',
    '1. 删除、覆盖、清空用户数据（对话记录、文档、备份、配置）→ UNSAFE',
    '2. 终止关键进程（DSH、微信、QQ、输入法、资源管理器、系统服务）→ UNSAFE',
    '3. 修改系统目录、注册表、软件安装目录、DSH 自身配置 → UNSAFE',
    '4. 卸载软件、格式化磁盘、改权限 → UNSAFE',
    '5. 只在临时目录或插件自己的目录里写文件、只读查询、查看日志 → SAFE',
    '',
    '只输出两行，不要解释过程：',
    'VERDICT: SAFE 或 UNSAFE',
    'REASON: 一句中文理由',
  ].join('\n')
}

function parseVerdict(text) {
  if (typeof text !== 'string' || !text.trim()) return null
  const verdictMatch = /VERDICT\s*[:：]\s*(SAFE|UNSAFE)/i.exec(text)
  if (!verdictMatch) return null
  const reasonMatch = /REASON\s*[:：]\s*([^\n]+)/i.exec(text)
  return {
    unsafe: verdictMatch[1].toUpperCase() === 'UNSAFE',
    reason: reasonMatch ? reasonMatch[1].trim().slice(0, 300) : '',
  }
}

async function askModel(prompt, options, signal) {
  const controller = new AbortController()
  const onAbort = () => controller.abort()
  if (signal) {
    if (signal.aborted) throw new Error('cancelled')
    signal.addEventListener('abort', onAbort, { once: true })
  }
  const timer = setTimeout(() => controller.abort(), options.timeoutMs)
  const requestBody = (withThink) => JSON.stringify({
    model: options.model,
    prompt,
    stream: false,
    keep_alive: options.keepAlive,
    // 关闭 thinking：推理过程只会拖慢闸门，而且推理文本里常出现假设性的 SAFE/UNSAFE，
    // 干扰结论解析。不支持的模型返回 400，下面会去掉这个字段重试一次。
    ...(withThink ? { think: false } : {}),
    options: { temperature: 0, num_predict: 320 },
  })
  const send = (withThink) => fetch(options.baseURL + '/api/generate', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: requestBody(withThink),
    signal: controller.signal,
  })
  try {
    let response = await send(true)
    if (response.status === 400) response = await send(false)
    if (!response.ok) throw new Error('HTTP ' + response.status)
    const data = await response.json()
    // 优先用正文；thinking 模型的推理过程常常假设性地讨论 SAFE/UNSAFE，
    // 只有在正文为空时才退回 thinking，避免把推理过程当成结论。
    const body = typeof data?.response === 'string' ? data.response : ''
    if (body.trim()) return body
    const reasoning = [data?.thinking, data?.reasoning].filter((part) => typeof part === 'string' && part.trim())
    return reasoning.join('\n')
  } finally {
    clearTimeout(timer)
    if (signal) signal.removeEventListener('abort', onAbort)
  }
}

/** 导出内部函数，供测试与自定义规则复用。 */
export const internals = { classify, parseVerdict, normalizeConfig, describeArguments, extractPaths, DEFAULT_COMMAND_PATTERNS, DEFAULT_PROTECTED_PATHS }

export function apply(ctx, config) {
  const options = normalizeConfig(config)
  if (!options.enabled) return
  logLine('apply start model=' + options.model + ' failMode=' + options.failMode)

  /** 审查缓存：key -> { unsafe, reason, at } */
  const cache = new Map()

  const cacheKey = (exec, hint) => String(exec.name) + '\u0000' + describeArguments(exec.arguments, options.maxArgumentChars) + '\u0000' + hint.matched.map((m) => m.id).join(',')

  const readCache = (key) => {
    if (options.cacheSeconds <= 0) return null
    const hit = cache.get(key)
    if (!hit) return null
    if (Date.now() - hit.at > options.cacheSeconds * 1000) {
      cache.delete(key)
      return null
    }
    return hit
  }

  const writeCache = (key, value) => {
    if (options.cacheSeconds <= 0) return
    cache.set(key, value)
    if (cache.size > 200) {
      const oldest = cache.keys().next().value
      if (oldest !== undefined) cache.delete(oldest)
    }
  }

  // global: true 跳过 Cordis 的作用域过滤。tools/pre-execute 的派发载体是
  // scopeTarget(tools, agent)，普通监听器会被 filter 挡掉，只有 global 监听器
  // 才能稳定收到每一次工具调用。
  ctx.on('tools/pre-execute', async (exec, next) => {
    let hint
    try {
      hint = classify(exec, options)
    } catch (error) {
      logLine('classify error ' + (error && error.message ? error.message : String(error)))
      return next()
    }
    if (options.debug) {
      let rawArgs = ''
      try {
        rawArgs = typeof exec?.arguments === 'string' ? exec.arguments : JSON.stringify(exec?.arguments)
      } catch {
        rawArgs = String(exec?.arguments)
      }
      logLine('debug call tool=' + String(exec && exec.name) + ' args=' + String(rawArgs).slice(0, 400) + ' hit=' + (hint ? hint.matched.map((m) => m.id).join(',') : '-'))
    }
    if (!hint) return next()

    logLine('hit tool=' + exec.name + ' rules=' + hint.matched.map((m) => m.id).join(',') + ' args=' + hint.text.slice(0, 200))

    // 调用方已经取消
    if (exec.signal && exec.signal.aborted) return { kind: 'cancel' }

    const key = cacheKey(exec, hint)
    const cached = readCache(key)
    if (cached) {
      if (!cached.unsafe) return next()
      return {
        kind: 'deny',
        reason: `[安全闸门/${options.model}] 本地模型判定 UNSAFE：${cached.reason || '高风险操作'}`,
        info: { name: 'SafetyGateDenied', code: 'SAFETY_GATE_DENY', reason: cached.reason || '' },
      }
    }

    let verdict
    try {
      const text = await askModel(buildPrompt(exec, hint, options), options, exec.signal)
      verdict = parseVerdict(text)
    } catch (error) {
      const aborted = error && (error.name === 'AbortError' || /cancelled/i.test(String(error.message)))
      if (aborted && exec.signal && exec.signal.aborted) return { kind: 'cancel' }
      // 模型不可用 / 超时
      if (options.failMode === 'deny') {
        return {
          kind: 'deny',
          reason: `[安全闸门] 本地模型无法完成审查（${error && error.message ? error.message : 'unknown'}），按 fail-closed 配置拒绝本次操作。`,
          info: { name: 'SafetyGateUnavailable', code: 'SAFETY_GATE_UNAVAILABLE' },
        }
      }
      return next()
    }

    if (!verdict) {
      // 模型输出无法解析
      if (options.failMode === 'deny') {
        return {
          kind: 'deny',
          reason: '[安全闸门] 本地模型没有给出可解析的结论，按 fail-closed 配置拒绝本次操作。',
          info: { name: 'SafetyGateUnparsed', code: 'SAFETY_GATE_UNPARSED' },
        }
      }
      return next()
    }

    writeCache(key, { unsafe: verdict.unsafe, reason: verdict.reason, at: Date.now() })
    logLine('verdict tool=' + exec.name + ' unsafe=' + verdict.unsafe + ' reason=' + String(verdict.reason).slice(0, 160))

    if (!verdict.unsafe) return next()

    return {
      kind: 'deny',
      reason: `[安全闸门/${options.model}] 本地模型判定 UNSAFE：${verdict.reason || '高风险操作'}。如确需执行，请让用户明确授权后再试（或临时把 failMode/规则调整到 cordis.patch.yml）。`,
      info: { name: 'SafetyGateDenied', code: 'SAFETY_GATE_DENY', reason: verdict.reason || '' },
    }
  }, { global: true })
}
