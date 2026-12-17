import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'

import { Redactor, Vault, PLACEHOLDER_RE } from '../lib/engine.js'
import { NOTICE, apply, createGuard, globMatcher, loadKey, normalizeConfig, withNotice } from '../index.js'

const KEY = Buffer.alloc(32, 7)
const { config: DEFAULT } = normalizeConfig({})

function redactor(raw = {}) {
  const { config } = normalizeConfig(raw)
  const vault = new Vault(KEY)
  return { vault, redactor: new Redactor(config, vault) }
}

function mask(text, raw) {
  const { vault, redactor: r } = redactor(raw)
  return { out: r.redactText(text), vault }
}

const text = (t) => ({ type: 'text', text: t })
const message = (role, ...blocks) => Object.freeze({ id: `m-${role}`, role, content: Object.freeze(blocks), source: { kind: 'x' } })

test('known token formats are masked and restorable', () => {
  const cases = [
    'sk-1234567890abcdef1234567890abcdef',
    'ghp_abcdefghijklmnopqrstuvwxyz0123456789',
    'AKIAIOSFODNN7EXAMPLE',
    'xoxb-1234567890-abcdefghij',
    'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop',
    '123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw0',
  ]
  for (const secret of cases) {
    const { out, vault } = mask(`use ${secret} here`)
    assert.ok(!out.includes(secret), `leaked: ${secret}`)
    assert.match(out, /^use \[\[(API_KEY|TOKEN)_[0-9a-f]{6}\]\] here$/)
    assert.equal(vault.restore(out), `use ${secret} here`)
  }
})

test('bearer and basic headers mask only the credential', () => {
  const { out } = mask('Authorization: Bearer abc123def456ghi789jkl\nAuthorization: Basic dXNlcjpwYXNzd29yZDEy')
  assert.match(out, /^Authorization: Bearer \[\[TOKEN_[0-9a-f]{6}\]\]\nAuthorization: Basic \[\[TOKEN_[0-9a-f]{6}\]\]$/)
  assert.equal(mask('Bearer authentication is described below').out, 'Bearer authentication is described below')
})

test('key=value credentials in env, json, yaml and code', () => {
  const { out, vault } = mask([
    'DB_PASSWORD=hunter2',
    '{"password": "s3cr3t!", "username": "admin"}',
    'api_key: abcDEF123456',
    "const token = 'tok_live_value_12345'",
    'client_secret = "xyz789xyz"',
  ].join('\n'))
  for (const leaked of ['hunter2', 's3cr3t!', 'admin', 'abcDEF123456', 'tok_live_value_12345', 'xyz789xyz']) {
    assert.ok(!out.includes(leaked), `leaked: ${leaked}`)
  }
  assert.ok(out.includes('DB_PASSWORD=[[PASSWORD_'))
  assert.ok(out.includes('"username": "[[LOGIN_'))
  assert.ok(vault.restore(out).includes('hunter2'))
})

test('camelCase keys and cli flags', () => {
  const { out } = mask('dbPassword = "p@ss1234"\nmysql --password hunter22 --host db')
  assert.ok(!out.includes('p@ss1234'))
  assert.ok(!out.includes('hunter22'))
  assert.ok(out.includes('--host db'))
})

test('russian keys', () => {
  const { out } = mask('логин: ivanov пароль: Qwerty123')
  assert.ok(!out.includes('ivanov'))
  assert.ok(!out.includes('Qwerty123'))
})

test('url credentials are split into login and password', () => {
  const { out } = mask('postgres://app:pa55w0rd@db.internal:5432/main')
  assert.match(out, /^postgres:\/\/\[\[LOGIN_[0-9a-f]{6}\]\]:\[\[PASSWORD_[0-9a-f]{6}\]\]@db\.internal:5432\/main$/)
})

test('code that only references a secret is left alone', () => {
  const safe = [
    'password: string',
    'token = getToken()',
    'password = os.environ["PASSWORD"]',
    'password=$DB_PASSWORD',
    'const { password } = config',
    'token: ${{ secrets.GITHUB_TOKEN }}',
    'password = config.password',
    'max_token: 4096',
    'password=None',
    'password=password',
    'api_key: <your-key>',
    'password: ********',
  ]
  for (const line of safe) assert.equal(mask(line).out, line, line)
})

test('private keys are masked as one block, even when truncated', () => {
  const pem = '-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\nline2\n-----END OPENSSH PRIVATE KEY-----'
  const { out } = mask(`key:\n${pem}\nend`)
  assert.match(out, /^key:\n\[\[PRIVATE_KEY_[0-9a-f]{6}\]\]\nend$/)
  const truncated = mask('-----BEGIN RSA PRIVATE KEY-----\nMIIEow').out
  assert.match(truncated, /^\[\[PRIVATE_KEY_[0-9a-f]{6}\]\]$/)
})

test('ip addresses: masks real ones, keeps loopback, versions and allow-listed', () => {
  assert.match(mask('ssh root@203.0.113.7').out, /^ssh root@\[\[IP_[0-9a-f]{6}\]\]$/)
  assert.match(mask('listen 192.168.1.20:8080').out, /^listen \[\[IP_[0-9a-f]{6}\]\]:8080$/)
  for (const keep of ['127.0.0.1', '0.0.0.0', 'v1.2.3.4', 'version 1.2.3.4.5', '999.1.1.1']) assert.equal(mask(keep).out, keep, keep)
  assert.equal(mask('10.1.2.3', { ip: { skipPrivate: true } }).out, '10.1.2.3')
  assert.equal(mask('198.51.100.9', { ip: { allow: ['198.51.100.0/24'] } }).out, '198.51.100.9')
  assert.match(mask('host 2001:db8::1 up').out, /^host \[\[IP_[0-9a-f]{6}\]\] up$/)
  for (const keep of ['std::vector', 'at 12:30:45', 'C:\\Windows', '::1']) assert.equal(mask(keep).out, keep, keep)
})

test('detector switches, allow list and extra patterns', () => {
  assert.equal(mask('203.0.113.7', { detectors: { ip: false } }).out, '203.0.113.7')
  assert.equal(mask('password=hunter2', { allow: ['hunter2'] }).out, 'password=hunter2')
  assert.match(mask('see db42.corp.example', { extraPatterns: [{ type: 'host', pattern: 'db\\d+\\.corp\\.example', flags: 'i' }] }).out, /^see \[\[HOST_[0-9a-f]{6}\]\]$/)
})

test('placeholders are deterministic, typed and never re-masked', () => {
  const a = mask('password=hunter2 and token=abc12345def').out
  const b = mask('password=hunter2 and token=abc12345def').out
  assert.equal(a, b)
  assert.equal(mask(a).out, a)
  assert.equal(new Vault(Buffer.alloc(32, 9)).placeholder('PASSWORD', 'x') === new Vault(KEY).placeholder('PASSWORD', 'x'), false)
  const vault = new Vault(KEY)
  assert.equal(vault.placeholder('PASSWORD', 'x'), vault.placeholder('PASSWORD', 'x'))
  assert.notEqual(vault.placeholder('PASSWORD', 'x'), vault.placeholder('TOKEN', 'x'))
})

test('vault restores deep structures and keeps unknown placeholders', () => {
  const vault = new Vault(KEY)
  const p = vault.placeholder('PASSWORD', 'hunter2')
  const args = { command: `login --pw ${p}`, nested: [{ v: p }, 1, null], untouched: 'plain' }
  const restored = vault.restoreDeep(args)
  assert.equal(restored.command, 'login --pw hunter2')
  assert.equal(restored.nested[0].v, 'hunter2')
  assert.equal(restored.untouched, 'plain')
  const plain = { a: 'b' }
  assert.equal(vault.restoreDeep(plain), plain)
  assert.equal(vault.restore('[[PASSWORD_ffffff]]'), '[[PASSWORD_ffffff]]')
})

test('redactOptions masks only text blocks and keeps identity otherwise', () => {
  const { redactor: r } = redactor()
  const reasoning = { type: 'reasoning', text: 'password=hunter2 stays: it is the model\'s own thinking' }
  const call = { type: 'tool-call', id: 'c1', name: 'bash', arguments: '{"command":"echo password=hunter2"}' }
  const messages = [
    message('system', text('You are an agent')),
    message('user', text('my password=hunter2')),
    message('assistant', reasoning, call),
    message('tool', text('connected to 203.0.113.7')),
  ]
  const options = Object.freeze({ provider: 'p', model: 'm', messages })
  const out = r.redactOptions(options)
  assert.notEqual(out, options)
  assert.equal(out.messages[0], messages[0])
  assert.equal(out.messages[2], messages[2])
  assert.ok(!out.messages[1].content[0].text.includes('hunter2'))
  assert.ok(!out.messages[3].content[0].text.includes('203.0.113.7'))
  assert.equal(out.messages[1].id, messages[1].id)
  assert.ok(Object.isFrozen(out))
  const clean = Object.freeze({ provider: 'p', model: 'm', messages: [messages[0]] })
  assert.equal(r.redactOptions(clean), clean)
})

test('guard: masks, adds the notice once a secret was seen, and flags its own output', () => {
  const guard = createGuard(DEFAULT, { key: KEY })
  const first = Object.freeze({
    sessionId: 's1',
    messages: [message('system', text('base')), message('user', text('token=abc12345def'))],
  })
  const protectedFirst = guard.protect(first)
  assert.notEqual(protectedFirst, first)
  assert.ok(guard.isOwn(protectedFirst))
  assert.ok(!guard.isOwn(first))
  assert.equal(protectedFirst.messages[0].content.at(-1).text, NOTICE)
  assert.equal(protectedFirst.messages[0].content.length, 2)

  const later = Object.freeze({ sessionId: 's1', messages: [first.messages[0]] })
  assert.equal(guard.protect(later).messages[0].content.at(-1).text, NOTICE)
  const other = Object.freeze({ sessionId: 's2', messages: [first.messages[0]] })
  assert.equal(guard.protect(other), other)

  const quiet = createGuard(normalizeConfig({ notice: false }).config, { key: KEY })
  assert.equal(quiet.protect(first).messages[0].content.length, 1)
  assert.equal(withNotice(Object.freeze({ messages: [message('user', text('x'))] })).messages.length, 1)
})

test('guard: restores placeholders for ordinary tools, never for web tools', () => {
  const guard = createGuard(DEFAULT, { key: KEY })
  const p = guard.vault.placeholder('PASSWORD', 'hunter2')
  assert.deepEqual(guard.restoreArguments('bash', { command: `echo ${p}` }), { command: 'echo hunter2' })
  const webArgs = { url: `https://x.test/?k=${p}` }
  assert.equal(guard.restoreArguments('web_fetch', webArgs), webArgs)
  assert.equal(guard.restoreArguments('mcp__brave__web_search', webArgs), webArgs)
  const off = createGuard(normalizeConfig({ restore: false }).config, { key: KEY })
  const args = { command: p }
  assert.equal(off.restoreArguments('bash', args), args)
  assert.equal(guard.restoreArguments('bash', undefined), undefined)
})

test('normalizeConfig defaults and invalid input fallbacks', () => {
  const { config, warnings } = normalizeConfig(undefined)
  assert.equal(config.enabled, true)
  assert.equal(config.onError, 'block')
  assert.deepEqual(config.detectors, { apiKeys: true, credentials: true, ip: true, privateKeys: true })
  assert.deepEqual(warnings, [])

  const bad = normalizeConfig({ onError: 'ignore', detectors: { ip: 'no' }, allow: 'x', extraPatterns: [{ pattern: '' }, { type: 'lower case', pattern: 'a' }] })
  assert.equal(bad.config.onError, 'block')
  assert.equal(bad.config.detectors.ip, true)
  assert.deepEqual(bad.config.allow, [])
  assert.deepEqual(bad.config.extraPatterns, [])
  assert.equal(bad.warnings.length, 3)
})

test('invalid extra pattern is reported, not thrown', () => {
  const { config } = normalizeConfig({ extraPatterns: [{ type: 'X', pattern: '(' }] })
  const guard = createGuard(config, { key: KEY })
  assert.equal(guard.warnings.length, 1)
})

test('globMatcher', () => {
  const match = globMatcher(['web_*', '*fetch*'])
  assert.ok(match('web_search'))
  assert.ok(match('mcp__x__Fetch'))
  assert.ok(!match('bash'))
  assert.ok(!globMatcher([])('anything'))
})

test('loadKey persists and reuses the key', () => {
  const dir = mkdtempSync(join(tmpdir(), 'dsh-redact-'))
  try {
    const file = join(dir, 'nested', 'hmac.key')
    const first = loadKey(file)
    assert.equal(first.length, 32)
    assert.equal(readFileSync(file, 'utf8'), first.toString('hex'))
    assert.deepEqual(loadKey(file), first)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('apply wires llm/stream and tools/execute against a fake context', async () => {
  const listeners = {}
  const streamed = []
  const ctx = {
    logger: { warn() {}, info() {}, error() {} },
    llm: {
      stream(options) {
        streamed.push(options)
        // The real service runs the waterfall again; the guard must let its own output through.
        return listeners['llm/stream'].call(this, options, () => 'terminal')
      },
    },
    on(name, listener) {
      listeners[name] = listener
    },
  }
  const dir = mkdtempSync(join(tmpdir(), 'dsh-redact-'))
  try {
    apply(ctx, { keyFile: join(dir, 'k') })
    const options = Object.freeze({ messages: [message('user', text('password=hunter2'))] })
    const result = listeners['llm/stream'].call(ctx.llm, options, () => 'original')
    assert.equal(result, 'terminal')
    assert.equal(streamed.length, 1)
    assert.ok(!JSON.stringify(streamed[0]).includes('hunter2'))
    const clean = Object.freeze({ messages: [message('user', text('hello there'))] })
    assert.equal(listeners['llm/stream'].call(ctx.llm, clean, () => 'original'), 'original')

    const [placeholder] = JSON.stringify(streamed[0]).match(PLACEHOLDER_RE)
    const exec = Object.seal({ name: 'bash', arguments: { command: `echo ${placeholder}` } })
    let seen
    await listeners['tools/execute'](exec, () => {
      seen = exec.arguments.command
      return 'ok'
    })
    assert.equal(seen, 'echo hunter2')
    assert.equal(exec.arguments.command, `echo ${placeholder}`)

    const frozen = Object.freeze({ name: 'bash', arguments: { command: `echo ${placeholder}` } })
    assert.equal(await listeners['tools/execute'](frozen, () => 'ran'), 'ran')
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('apply fails closed when masking throws, and open with passthrough', () => {
  for (const [onError, expectThrow] of [['block', true], ['passthrough', false]]) {
    const listeners = {}
    const ctx = {
      logger: { warn() {}, info() {}, error() {} },
      llm: { stream: () => 'nested' },
      on: (name, listener) => (listeners[name] = listener),
    }
    const dir = mkdtempSync(join(tmpdir(), 'dsh-redact-'))
    try {
      apply(ctx, { onError, keyFile: join(dir, 'k') })
      const broken = { messages: [{ role: 'user', get content() { throw new Error('boom') } }] }
      const run = () => listeners['llm/stream'].call(ctx.llm, broken, () => 'original')
      if (expectThrow) assert.throws(run, /request blocked/)
      else assert.equal(run(), 'original')
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  }
})
