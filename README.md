# @nergous/dsh-redact

English | [Русский](README.ru.md)

Masks sensitive data in every model request of [DeepSeek Harness](https://github.com/deepseek-ai/deepseek-harness) before it leaves your machine: passwords, logins, tokens, API keys, private keys and IP addresses.

## How it works

- The plugin listens to the `llm/stream` waterfall, so it sees everything that goes to the provider: your messages, tool output, file contents, `AGENTS.md`, sub-agent and compaction requests.
- Each detected value becomes a stable placeholder such as `[[PASSWORD_a3f9c2]]`. The id is an HMAC of the value under a private key stored in `~/.dsh/redact/hmac.key`, so it is deterministic (request prefixes stay cache-friendly, also after a restart) and cannot be reversed from the placeholder.
- The session history on disk and the chat UI keep the original text. Only the request copy is masked.
- When the model puts a placeholder into a tool call, `tools/execute` substitutes the real value just before the tool runs, then puts the placeholder back. The model can use a secret without seeing it.
- Once a value was masked, a short note explaining the placeholders is appended to the system prompt.

## What it detects

| Detector | Examples |
|---|---|
| `apiKeys` | `sk-…`, `ghp_…`, `github_pat_…`, `AKIA…`, `AIza…`, Stripe, SendGrid, Slack, npm, Telegram bot tokens, JWT, `Bearer …`, `Basic …` |
| `credentials` | `password=…`, `"token": "…"`, `DB_PASSWORD=…`, `dbPassword = "…"`, `--password x`, `user:pass@host`, `пароль: …`, `логин: …` |
| `privateKeys` | `-----BEGIN … PRIVATE KEY-----` blocks (also truncated) |
| `ip` | IPv4 and IPv6; loopback, `0.0.0.0` and `255.255.255.255` are kept |

Code that merely references a secret (`password: string`, `os.environ[...]`, `$PASSWORD`, `getToken()`) is left alone.

## Limits

- Pattern based: an unlabelled password in prose is not found. Add `extraPatterns` or `allow` for your own cases.
- Only text is checked. Images and attachments are not.
- The chat shows what the model wrote, so you will see placeholders there.
- Restoring is skipped for tools matching `restoreDeny` (default: web tools), so a prompt-injected page cannot exfiltrate a real value by asking the model to put a placeholder in a URL. Other tools, including MCP servers, do receive real values.
- With `onError: block` (default) a masking failure stops the request instead of sending it unmasked.

## Install

```text
plugin manager → install bundle → github:Nergous/dsh-redact-plugin
```

For local development install from a checkout with `file:D:/path/to/dsh-redact-plugin`; pnpm copies the directory, so reinstall after every change.

## Configuration

See [`cordis.patch.yml`](cordis.patch.yml): every key is documented there.

## Development

```sh
node --test test/
```

## License

MIT
