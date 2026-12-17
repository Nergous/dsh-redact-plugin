/**
 * Detection and reversible masking of sensitive values.
 *
 * `Redactor.redactText()` replaces every detected value with a stable
 * placeholder such as `[[API_KEY_a3f9c2]]`; `Vault.restore()` swaps placeholders
 * back to the real values. The placeholder id is an HMAC of the value under a
 * private key, so it is deterministic (the request prefix stays cache-friendly
 * across steps and restarts) and cannot be brute-forced from the placeholder.
 */
import { createHmac } from 'node:crypto'
import { isIPv4, isIPv6 } from 'node:net'

/** Matches a placeholder produced by {@link Vault}. */
export const PLACEHOLDER_RE = /\[\[[A-Z][A-Z0-9_]*_[0-9a-f]{6,32}\]\]/g

const TYPE_NAME = /^[A-Z][A-Z0-9_]*$/

/** Values that are never secrets: types, literals, variable-ish words, masks. */
const SKIP_VALUES = new Set([
  'true', 'false', 'null', 'none', 'nil', 'undefined', 'nan', 'string', 'str', 'number', 'int', 'integer', 'float',
  'bool', 'boolean', 'any', 'object', 'void', 'unknown', 'required', 'optional', 'password', 'passwd', 'token',
  'secret', 'username', 'login', 'user', 'redacted', 'masked', 'hidden', 'empty', 'example', 'placeholder', 'todo',
  'tbd', 'env', 'file', 'input', 'stdin', 'prompt', 'ask', 'vault', 'secrets', 'bearer', 'basic', 'credentials',
  'async', 'function', 'def', 'class', 'fn', 'lambda', 'await', 'new', 'import', 'from', 'require', 'page',
  'route', 'view', 'form', 'пароль', 'логин', 'токен', 'секрет',
])

const BT = '`'

const PASSWORD_KEYS = 'password|passwd|passphrase|pwd|pass'
const KEY_KEYS = 'secret|client[_-]?secret|api[_-]?key|apikey|api[_-]?secret|access[_-]?key|secret[_-]?key|private[_-]?key'
const TOKEN_KEYS = 'token|access[_-]?token|refresh[_-]?token|auth[_-]?token|id[_-]?token|authorization|credentials?'
const LOGIN_KEYS = 'username|user[_-]?name|login|logon|user[_-]?id|user\\s?id'

const SEP = String.raw`(?:\\?["'${BT}])?\s*(?::=|=>|[:=]{1,3})\s*`
const VALUE = String.raw`(?:"(?<dq>(?:[^"\\\r\n]|\\.){1,512})"|'(?<sq>(?:[^'\\\r\n]|\\.){1,512})'|${BT}(?<bt>[^${BT}\r\n]{1,512})${BT}|(?<raw>[^\s"'${BT},;&<>(){}\[\]]{3,512}))`

/** Build a global, index-tracking regex. */
const rx = (source, flags = '') => new RegExp(source, `gd${flags}`)

/** Normalize a key or value for the "value merely repeats the key" test. */
const squash = (s) => s.toLowerCase().replace(/[\s_-]/g, '')

/** First defined named value group of a key=value match. */
function valueGroup(m) {
  for (const name of ['dq', 'sq', 'bt', 'raw']) {
    if (m.groups?.[name] !== undefined) return { name, text: m.groups[name], range: m.indices.groups[name] }
  }
  return undefined
}

/**
 * Decide whether the value after a secret-looking key is plausibly real.
 * @param {string} value
 * @param {{ quoted: boolean, next: string, key: string, type?: string }} info
 */
function plausible(value, { quoted, next, key, type }) {
  if (value.startsWith('[[')) return false
  // `max_token: 4096`, `token=100`: short numbers are limits, not credentials.
  if ((type === 'TOKEN' || type === 'API_KEY') && /^\d{1,11}$/.test(value)) return false
  if (/^[$%{<@*#(\\[]/.test(value)) return false
  const lower = value.toLowerCase()
  if (SKIP_VALUES.has(lower)) return false
  if (squash(value) === squash(key)) return false
  if (value.length >= 3 && /^(.)\1*$/.test(value)) return false
  if (/^(?:your|my|the)[-_ ]/i.test(value)) return false
  if (!quoted) {
    if (next === '(') return false
    if (/^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+$/.test(value)) return false
  }
  return true
}

/** One key=value detector for a family of keys. */
function keyValue(type, keys, { camel = false, cyrillic = false } = {}) {
  const lead = camel ? String.raw`(?<=[a-z\d])` : String.raw`(?<![\p{L}\d])`
  const sep = cyrillic ? String.raw`\s*(?::|=|\s[-—–])\s*` : SEP
  const flags = camel ? 'u' : 'iu'
  return {
    type,
    re: rx(`${lead}(?<key>${keys})${sep}${VALUE}`, flags),
    extract(m, text) {
      const value = valueGroup(m)
      if (!value) return []
      const quoted = value.name !== 'raw'
      const next = text[value.range[1]] ?? ''
      if (!plausible(value.text, { quoted, next, key: m.groups.key, type })) return []
      return [{ start: value.range[0], end: value.range[1], type }]
    },
  }
}

/** A detector whose whole match (or one named group) is the secret. */
function simple(type, source, { flags = '', group, accept } = {}) {
  return {
    type,
    re: rx(source, flags),
    extract(m) {
      const range = group === undefined ? m.indices[0] : m.indices.groups[group]
      if (!range) return []
      const text = m.input.slice(range[0], range[1])
      if (accept && !accept(text)) return []
      return [{ start: range[0], end: range[1], type }]
    },
  }
}

function apiKeyDetectors() {
  return [
    simple('API_KEY', String.raw`(?<![\w-])sk-(?:ant-|proj-|or-v1-|svcacct-)?(?=[\w-]*\d)[A-Za-z0-9_-]{20,}`),
    simple('API_KEY', String.raw`(?<![A-Z0-9])(?:AKIA|ASIA|AGPA|AIDA|AROA)[0-9A-Z]{16}(?![A-Z0-9])`),
    simple('API_KEY', String.raw`(?<![\w-])AIza[0-9A-Za-z_-]{35}`),
    simple('API_KEY', String.raw`(?<!\w)(?:sk|rk|pk)_(?:live|test)_[0-9A-Za-z]{16,}`),
    simple('API_KEY', String.raw`(?<!\w)SG\.[\w-]{16,}\.[\w-]{16,}`),
    simple('TOKEN', String.raw`(?<!\w)(?:gh[pousr]_[A-Za-z0-9]{30,255}|github_pat_[A-Za-z0-9_]{22,255})`),
    simple('TOKEN', String.raw`(?<![\w-])glpat-[\w-]{20,}`),
    simple('TOKEN', String.raw`(?<![\w-])xox[abprs]-[A-Za-z0-9-]{10,}`),
    simple('TOKEN', String.raw`https://hooks\.slack\.com/services/[A-Za-z0-9/_-]+`),
    simple('TOKEN', String.raw`(?<!\w)npm_[A-Za-z0-9]{36}`),
    simple('TOKEN', String.raw`(?<![\w:])\d{8,10}:[A-Za-z0-9_-]{35}(?![\w-])`),
    simple('TOKEN', String.raw`(?<![\w-])eyJ[\w-]{8,}\.eyJ[\w-]{8,}\.[\w-]{8,}`),
    simple('TOKEN', String.raw`\bBearer\s+(?<v>[A-Za-z0-9._~+/=-]{16,})`, {
      flags: 'i',
      group: 'v',
      accept: (v) => /\d/.test(v) && !v.startsWith('[['),
    }),
    simple('TOKEN', String.raw`\bBasic\s+(?<v>[A-Za-z0-9+/]{12,}={0,2})`, {
      flags: 'i',
      group: 'v',
      accept: (v) => /[\d+/=]/.test(v),
    }),
  ]
}

function privateKeyDetectors() {
  return [
    simple(
      'PRIVATE_KEY',
      String.raw`-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----|$)`,
    ),
  ]
}

function credentialDetectors() {
  return [
    {
      type: 'PASSWORD',
      re: rx(String.raw`(?<![\p{L}\d+.-])[a-z][a-z\d+.-]*://(?<user>[^\s:@/?#"'<>]+):(?<pass>[^\s@/?#"'<>]+)@`, 'iu'),
      extract(m) {
        const out = []
        const user = m.groups.user
        const pass = m.groups.pass
        if (plausible(user, { quoted: true, next: '', key: '' })) {
          out.push({ start: m.indices.groups.user[0], end: m.indices.groups.user[1], type: 'LOGIN' })
        }
        if (plausible(pass, { quoted: true, next: '', key: '' })) {
          out.push({ start: m.indices.groups.pass[0], end: m.indices.groups.pass[1], type: 'PASSWORD' })
        }
        return out
      },
    },
    keyValue('PASSWORD', PASSWORD_KEYS),
    keyValue('API_KEY', KEY_KEYS),
    keyValue('TOKEN', TOKEN_KEYS),
    keyValue('LOGIN', LOGIN_KEYS),
    keyValue('PASSWORD', 'Password|Passwd|Passphrase', { camel: true }),
    keyValue('API_KEY', 'ClientSecret|Secret|ApiKey|ApiSecret|AccessKey|SecretKey|PrivateKey', { camel: true }),
    keyValue('TOKEN', 'AccessToken|RefreshToken|AuthToken|Token|Credentials?', { camel: true }),
    keyValue('LOGIN', 'Username|UserName|Login', { camel: true }),
    keyValue('PASSWORD', 'пароль|парол[ьяю]', { cyrillic: true }),
    keyValue('LOGIN', 'логин', { cyrillic: true }),
    keyValue('TOKEN', 'токен', { cyrillic: true }),
    keyValue('API_KEY', 'секрет|апи[-\\s]?ключ', { cyrillic: true }),
    {
      type: 'PASSWORD',
      re: rx(String.raw`(?<![\w-])--?(?<key>password|passwd|pass|token|api-key|secret|access-key|auth-token)\s+(?<raw>[^\s"'${BT},;&<>(){}\[\]-][^\s"'${BT},;&<>(){}\[\]]{2,511})`, 'i'),
      extract(m, text) {
        const value = valueGroup(m)
        if (!value) return []
        const type = /^(?:token|auth-token)$/i.test(m.groups.key) ? 'TOKEN' : /^(?:api-key|secret|access-key)$/i.test(m.groups.key) ? 'API_KEY' : 'PASSWORD'
        if (!plausible(value.text, { quoted: false, next: text[value.range[1]] ?? '', key: m.groups.key, type })) return []
        return [{ start: value.range[0], end: value.range[1], type }]
      },
    },
  ]
}

const IPV4 = String.raw`(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?!\w|\.\d)`
const IPV6 = String.raw`(?<![\w:.])[0-9A-Fa-f:]*:[0-9A-Fa-f:.]*(?![\w:.])`

/** Parse `a.b.c.d/len` into `[base, mask]` or return undefined. */
function parseCidr(entry) {
  const [addr, len] = entry.split('/')
  if (!isIPv4(addr)) return undefined
  const bits = len === undefined ? 32 : Number(len)
  if (!Number.isInteger(bits) || bits < 0 || bits > 32) return undefined
  const base = addr.split('.').reduce((acc, part) => (acc << 8) + Number(part), 0) >>> 0
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0
  return [(base & mask) >>> 0, mask]
}

function ipv4Number(ip) {
  return ip.split('.').reduce((acc, part) => (acc << 8) + Number(part), 0) >>> 0
}

const BUILTIN_IPV4_SKIP = ['127.0.0.0/8', '0.0.0.0/32', '255.255.255.255/32']
const PRIVATE_IPV4 = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16']

function ipDetectors({ allow, ipv6, skipPrivate }) {
  const cidrs = [...BUILTIN_IPV4_SKIP, ...(skipPrivate ? PRIVATE_IPV4 : []), ...allow].map(parseCidr).filter(Boolean)
  const literals = new Set(allow.filter((entry) => !parseCidr(entry)))
  const skipped = (ip) => {
    if (literals.has(ip)) return true
    if (!isIPv4(ip)) return false
    const n = ipv4Number(ip)
    return cidrs.some(([base, mask]) => (n & mask) >>> 0 === base)
  }
  const detectors = [simple('IP', IPV4, { accept: (ip) => isIPv4(ip) && !skipped(ip) })]
  if (ipv6) {
    detectors.push(
      simple('IP', IPV6, {
        accept: (ip) => isIPv6(ip) && ip !== '::' && ip !== '::1' && !skipped(ip),
      }),
    )
  }
  return detectors
}

/**
 * Compile the enabled detectors.
 * @param {object} config normalized plugin config
 * @returns {{ detectors: object[], warnings: string[] }}
 */
export function buildDetectors(config) {
  const detectors = []
  const warnings = []
  // Private keys first: their multi-line body must win over any inner match.
  if (config.detectors.privateKeys) detectors.push(...privateKeyDetectors())
  if (config.detectors.apiKeys) detectors.push(...apiKeyDetectors())
  if (config.detectors.credentials) detectors.push(...credentialDetectors())
  if (config.detectors.ip) detectors.push(...ipDetectors(config.ip))
  for (const extra of config.extraPatterns) {
    try {
      detectors.push(simple(extra.type, extra.pattern, { flags: extra.flags }))
    } catch (error) {
      warnings.push(`extraPatterns "${extra.pattern}" is invalid: ${error.message}`)
    }
  }
  return { detectors, warnings }
}

/** Placeholder <-> value registry for one process. */
export class Vault {
  #key
  #byPlaceholder = new Map()
  #byValue = new Map()

  /** @param {Buffer | string} key HMAC key; keep it private and stable. */
  constructor(key) {
    this.#key = key
  }

  get size() {
    return this.#byPlaceholder.size
  }

  /** Stable placeholder for a value, registering it on first sight. */
  placeholder(type, value) {
    const id = `${type}\0${value}`
    const known = this.#byValue.get(id)
    if (known !== undefined) return known
    const digest = createHmac('sha256', this.#key).update(id).digest('hex')
    let placeholder
    for (let length = 6; length <= 32; length += 2) {
      placeholder = `[[${type}_${digest.slice(0, length)}]]`
      const owner = this.#byPlaceholder.get(placeholder)
      if (owner === undefined || owner === value) break
    }
    this.#byPlaceholder.set(placeholder, value)
    this.#byValue.set(id, placeholder)
    return placeholder
  }

  /** Replace every known placeholder in a string with its real value. */
  restore(text) {
    if (!text.includes('[[')) return text
    return text.replace(PLACEHOLDER_RE, (match) => this.#byPlaceholder.get(match) ?? match)
  }

  /** Deep-restore every string of a JSON-like value; returns the same reference when nothing changed. */
  restoreDeep(value) {
    if (typeof value === 'string') return this.restore(value)
    if (Array.isArray(value)) {
      let changed = false
      const out = value.map((item) => {
        const restored = this.restoreDeep(item)
        if (restored !== item) changed = true
        return restored
      })
      return changed ? out : value
    }
    if (value !== null && typeof value === 'object') {
      let changed = false
      const out = {}
      for (const [key, item] of Object.entries(value)) {
        const restored = this.restoreDeep(item)
        if (restored !== item) changed = true
        out[key] = restored
      }
      return changed ? out : value
    }
    return value
  }
}

/** Find non-overlapping secret spans; earlier start wins, then longer, then detector order. */
function resolve(spans) {
  const sorted = spans
    .map((span, order) => ({ ...span, order }))
    .sort((a, b) => a.start - b.start || b.end - a.end || a.order - b.order)
  const out = []
  let end = -1
  for (const span of sorted) {
    if (span.start < end) continue
    out.push(span)
    end = span.end
  }
  return out
}

export class Redactor {
  #detectors
  #vault
  #allow
  #cache = new WeakMap()

  /**
   * @param {object} config normalized plugin config
   * @param {Vault} vault
   */
  constructor(config, vault) {
    const { detectors, warnings } = buildDetectors(config)
    this.#detectors = detectors
    this.#vault = vault
    this.#allow = new Set(config.allow)
    this.warnings = warnings
  }

  /** Mask sensitive values in one string; `counts` accumulates hits by type. */
  redactText(text, counts) {
    if (typeof text !== 'string' || text.length < 4) return text
    const spans = []
    for (const detector of this.#detectors) {
      for (const match of text.matchAll(detector.re)) {
        for (const span of detector.extract(match, text)) {
          if (span.end > span.start && !this.#allow.has(text.slice(span.start, span.end))) spans.push(span)
        }
      }
    }
    if (spans.length === 0) return text
    let out = ''
    let pos = 0
    for (const span of resolve(spans)) {
      out += text.slice(pos, span.start) + this.#vault.placeholder(span.type, text.slice(span.start, span.end))
      pos = span.end
      if (counts) counts[span.type] = (counts[span.type] ?? 0) + 1
    }
    return out + text.slice(pos)
  }

  /** Mask the text blocks of one message; unchanged messages are returned as is. */
  redactMessage(message, counts) {
    const cached = this.#cache.get(message)
    if (cached !== undefined) return cached
    let changed = false
    const content = message.content.map((block) => {
      if (block?.type !== 'text' || typeof block.text !== 'string') return block
      const text = this.redactText(block.text, counts)
      if (text === block.text) return block
      changed = true
      return { ...block, text }
    })
    const result = changed ? Object.freeze({ ...message, content: Object.freeze(content) }) : message
    this.#cache.set(message, result)
    return result
  }

  /**
   * Mask a whole model request.
   * @returns the same `options` when nothing was found, otherwise a frozen copy
   */
  redactOptions(options, counts) {
    const { messages } = options
    if (!Array.isArray(messages)) return options
    let changed = false
    const out = messages.map((message) => {
      if (!Array.isArray(message?.content)) return message
      const redacted = this.redactMessage(message, counts)
      if (redacted !== message) changed = true
      return redacted
    })
    return changed ? Object.freeze({ ...options, messages: Object.freeze(out) }) : options
  }
}

/** Validate a placeholder type chosen by the user. */
export const isTypeName = (type) => typeof type === 'string' && TYPE_NAME.test(type)
