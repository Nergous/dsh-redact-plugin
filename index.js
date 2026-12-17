/**
 * Sensitive-data guard for DeepSeek Harness.
 *
 * Every model request passes the `llm/stream` waterfall. This plugin masks
 * passwords, logins, tokens, API keys, private keys and IP addresses in the
 * request messages before they reach the provider, replacing each with a stable
 * placeholder like `[[API_KEY_a3f9c2]]`. The session log keeps the originals.
 * When the model puts a placeholder into a tool call, `tools/execute` swaps the
 * real value back in just before the tool runs, so the model can work with a
 * secret without ever seeing it.
 */
import { randomBytes } from 'node:crypto'
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, isAbsolute, join, resolve } from 'node:path'

import { Redactor, Vault, isTypeName } from './lib/engine.js'

export const name = 'redact'
export const inject = ['llm']

export const DEFAULTS = Object.freeze({
  enabled: true,
  onError: 'block',
  detectors: Object.freeze({ apiKeys: true, credentials: true, ip: true, privateKeys: true }),
  ip: Object.freeze({ allow: Object.freeze([]), ipv6: true, skipPrivate: false }),
  allow: Object.freeze([]),
  extraPatterns: Object.freeze([]),
  restore: true,
  restoreDeny: Object.freeze(['web_*', '*web_fetch*', '*web_search*']),
  notice: true,
  keyFile: '',
})

export const NOTICE =
  'Note: some values in this conversation were replaced with placeholders such as [[API_KEY_a1b2c3]] to protect sensitive data. ' +
  'A placeholder stands for the real value: copy it exactly as written when you need it (in commands, files or code); ' +
  'it is substituted automatically when a tool runs. Never try to guess, decode or reveal the real values.'

const strings = (value) => (Array.isArray(value) ? value.filter((item) => typeof item === 'string' && item !== '') : undefined)
const bool = (value, fallback) => (typeof value === 'boolean' ? value : fallback)

/** Expand `~` and make the path absolute. */
function expandPath(path) {
  const expanded = path === '~' || path.startsWith('~/') || path.startsWith('~\\') ? join(homedir(), path.slice(1)) : path
  return isAbsolute(expanded) ? expanded : resolve(expanded)
}

/**
 * Fill defaults and reject unusable values.
 * @returns {{ config: typeof DEFAULTS & object, warnings: string[] }}
 */
export function normalizeConfig(raw) {
  const input = raw !== null && typeof raw === 'object' ? raw : {}
  const warnings = []

  let onError = input.onError ?? DEFAULTS.onError
  if (onError !== 'block' && onError !== 'passthrough') {
    warnings.push(`onError "${String(onError)}" is not "block" or "passthrough"; using "${DEFAULTS.onError}"`)
    onError = DEFAULTS.onError
  }

  const det = input.detectors !== null && typeof input.detectors === 'object' ? input.detectors : {}
  const ip = input.ip !== null && typeof input.ip === 'object' ? input.ip : {}

  const extraPatterns = []
  for (const item of Array.isArray(input.extraPatterns) ? input.extraPatterns : []) {
    const type = typeof item?.type === 'string' ? item.type.trim().toUpperCase() : 'SECRET'
    if (!isTypeName(type) || typeof item?.pattern !== 'string' || item.pattern === '') {
      warnings.push('extraPatterns entry needs a "pattern" string and an UPPER_SNAKE "type"; skipped')
      continue
    }
    const flags = typeof item.flags === 'string' ? item.flags.replace(/[^imsu]/g, '') : ''
    extraPatterns.push({ type, pattern: item.pattern, flags })
  }

  const config = {
    enabled: bool(input.enabled, DEFAULTS.enabled),
    onError,
    detectors: {
      apiKeys: bool(det.apiKeys, true),
      credentials: bool(det.credentials, true),
      ip: bool(det.ip, true),
      privateKeys: bool(det.privateKeys, true),
    },
    ip: {
      allow: strings(ip.allow) ?? [],
      ipv6: bool(ip.ipv6, true),
      skipPrivate: bool(ip.skipPrivate, false),
    },
    allow: strings(input.allow) ?? [],
    extraPatterns,
    restore: bool(input.restore, DEFAULTS.restore),
    restoreDeny: strings(input.restoreDeny) ?? [...DEFAULTS.restoreDeny],
    notice: bool(input.notice, DEFAULTS.notice),
    keyFile: typeof input.keyFile === 'string' && input.keyFile.trim() !== '' ? expandPath(input.keyFile.trim()) : '',
  }
  return { config, warnings }
}

/** Compile `*` globs to one case-insensitive matcher. */
export function globMatcher(patterns) {
  if (patterns.length === 0) return () => false
  const source = patterns.map((p) => p.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*')).join('|')
  const re = new RegExp(`^(?:${source})$`, 'i')
  return (value) => re.test(value)
}

/** Load the HMAC key, creating it on first run; fall back to a process-local one. */
export function loadKey(path, logger) {
  const file = path || join(homedir(), '.dsh', 'redact', 'hmac.key')
  try {
    const existing = readFileSync(file, 'utf8').trim()
    if (/^[0-9a-f]{64}$/.test(existing)) return Buffer.from(existing, 'hex')
  } catch {
    // Missing key file: create it below.
  }
  const key = randomBytes(32)
  try {
    mkdirSync(dirname(file), { recursive: true })
    writeFileSync(file, key.toString('hex'), { mode: 0o600 })
  } catch (error) {
    logger?.warn?.('redact: cannot persist the key file %s (%s); placeholders will change after a restart', file, error?.message ?? error)
  }
  return key
}

/** Append the placeholder notice to the first system message of a request. */
export function withNotice(options) {
  const index = options.messages.findIndex((message) => message.role === 'system')
  if (index < 0) return options
  const system = options.messages[index]
  const messages = [...options.messages]
  messages[index] = Object.freeze({ ...system, content: Object.freeze([...system.content, { type: 'text', text: NOTICE }]) })
  return Object.freeze({ ...options, messages: Object.freeze(messages) })
}

function summarize(counts) {
  return Object.entries(counts)
    .map(([type, n]) => `${type}×${n}`)
    .join(', ')
}

/**
 * Build the request guard. Exposed separately from `apply` so tests can drive
 * it without a Cordis context.
 */
export function createGuard(config, { key, logger } = {}) {
  const vault = new Vault(key ?? randomBytes(32))
  const redactor = new Redactor(config, vault)
  const denied = globMatcher(config.restoreDeny)
  const noticed = new Set()
  const reentry = new WeakSet()

  return {
    vault,
    redactor,
    warnings: redactor.warnings,

    /** True for options the guard itself produced and already masked. */
    isOwn: (options) => reentry.has(options),

    /** Masked copy of a request, or the same object when nothing was found. */
    protect(options) {
      const before = vault.size
      const counts = {}
      let result = redactor.redactOptions(options, counts)
      const sessionKey = options.sessionId ?? ''
      if (result !== options) noticed.add(sessionKey)
      if (config.notice && noticed.has(sessionKey)) {
        const noted = withNotice(result)
        if (noted !== result) result = noted
      }
      if (vault.size > before) logger?.info?.('redact: masked %s in a model request', summarize(counts))
      if (result !== options) reentry.add(result)
      return result
    },

    /** Restore placeholders in a tool execution's arguments; returns the original when nothing changed. */
    restoreArguments(toolName, args) {
      if (!config.restore || args === undefined || denied(String(toolName))) return args
      return vault.restoreDeep(args)
    },
  }
}

export function apply(ctx, rawConfig) {
  const { config, warnings } = normalizeConfig(rawConfig)
  for (const warning of warnings) ctx.logger.warn('redact: %s', warning)
  if (!config.enabled) {
    ctx.logger.info('redact: disabled by config')
    return
  }

  const guard = createGuard(config, { key: loadKey(config.keyFile, ctx.logger), logger: ctx.logger })
  for (const warning of guard.warnings) ctx.logger.warn('redact: %s', warning)

  ctx.on(
    'llm/stream',
    function (options, next) {
      if (guard.isOwn(options)) return next()
      let protectedOptions
      try {
        protectedOptions = guard.protect(options)
      } catch (error) {
        ctx.logger.error('redact: masking failed: %s', error?.stack ?? error)
        if (config.onError === 'block') throw new Error(`redact: request blocked because masking failed: ${error?.message ?? error}`)
        return next()
      }
      if (protectedOptions === options) return next()
      // The waterfall's terminal step is bound to the original options, so the masked request
      // is dispatched by a nested call; `isOwn` lets it pass through this listener untouched.
      return (ctx.llm ?? this).stream(protectedOptions)
    },
    { prepend: true },
  )

  if (config.restore) {
    let warnedFrozen = false
    ctx.on('tools/execute', async (exec, next) => {
      const original = exec.arguments
      let restored
      try {
        restored = guard.restoreArguments(exec.name, original)
      } catch (error) {
        ctx.logger.warn('redact: cannot restore tool arguments: %s', error?.message ?? error)
        return next()
      }
      if (restored === original) return next()
      try {
        exec.arguments = restored
      } catch (error) {
        if (!warnedFrozen) ctx.logger.warn('redact: tool arguments are read-only, placeholders stay in place: %s', error?.message ?? error)
        warnedFrozen = true
        return next()
      }
      try {
        return await next()
      } finally {
        exec.arguments = original
      }
    })
  }
}
