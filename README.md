<div align="center">

# unleak

**Your AI coding agent remembers every API key it has ever seen. In plaintext. On your disk.**

`unleak` finds them in 3 seconds and scrubs them in one command.

[![CI](https://github.com/julescules/unleak/actions/workflows/ci.yml/badge.svg)](https://github.com/julescules/unleak/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
![Zero dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)

**English** · [简体中文](README.zh-CN.md)

<img src="docs/demo.svg" alt="unleak finding API keys in Claude Code, Codex, Gemini CLI and Cursor history" width="860">

</div>

## The problem nobody talks about

Every time your agent runs `cat .env`, reads `config.yaml`, prints `env` to debug a deploy, or you
paste a key into the chat "just for now", that secret is written to a transcript file in your home
folder, and it stays there:

| Agent | Where your secrets end up |
| --- | --- |
| Claude Code | `~/.claude/projects/**/*.jsonl`, `history.jsonl`, `file-history/`, `shell-snapshots/` |
| Codex CLI | `~/.codex/sessions/**/*.jsonl`, `history.jsonl` |
| Gemini CLI / Qwen Code | `~/.gemini/tmp/`, `~/.qwen/tmp/` |
| Cursor | `state.vscdb` SQLite databases |
| Copilot Chat, Cline, Roo Code, Kilo Code | VS Code / Cursor / Windsurf / Trae `globalStorage` |
| OpenCode, Continue, Aider | their session folders and `.aider.chat.history.md` |

These files are never rotated, rarely encrypted, and get swept into backups, dotfile repos,
Time Machine, cloud sync folders and the occasional `tar czf home.tgz ~`. Any malware or
supply-chain package that reads your home folder gets them all, neatly organised by project.

## Quick start

```bash
uvx --from git+https://github.com/julescules/unleak unleak
# or: pipx run --spec git+https://github.com/julescules/unleak unleak
```

No install, no config, no network access. It only reads files; nothing changes until you ask.

Found something? Scrub it:

```bash
unleak --fix
```

Every secret is replaced with `[REDACTED:<type>]` right inside the transcript. JSON and JSONL
files stay valid and Cursor's SQLite databases are updated in place, so your agents keep working
and your history stays readable.

> **Then rotate the key.** It was already sent to the model provider. Scrubbing your disk removes
> the copy that malware, backups and git can grab; it can't un-send anything.

Want to see it first without touching your own files?

```bash
uvx --from git+https://github.com/julescules/unleak unleak --demo   # scans a fake home folder full of fake secrets
```

## What it detects

24 rules, tuned for what actually shows up in agent transcripts:

- **LLM keys:** Anthropic, OpenAI, OpenRouter, and `sk-` style keys used by DeepSeek, Qwen, Kimi and others
- **Cloud:** AWS access key + secret, Google API key, Alibaba Cloud AccessKey, Tencent Cloud SecretId
- **Code hosting & packages:** GitHub, GitLab, npm, PyPI, Hugging Face tokens
- **Services:** Stripe live keys, Slack tokens and webhooks, Discord webhooks, SendGrid, Telegram bot tokens
- **Infrastructure:** private keys (RSA, OpenSSH, EC, PGP), database URLs with passwords
- **Generic:** `PASSWORD=`, `API_KEY:`, `client_secret=` assignments with high-entropy values, JWTs

Placeholder values (`your_api_key_here`, `sk-xxxx...`, `postgres:postgres@`, `${TOKEN}`,
`os.environ[...]`) are ignored. Scanning 9,000 files of real-world source code and docs
produced only a handful of hits, almost all of them example tokens in library docstrings.

## Safe by design

- **Read-only by default.** `--fix` asks for confirmation (or `--yes` in scripts).
- **Never prints a full secret.** Output shows `sk-ant-api03-Pt••••••FYAA`; `--json` adds a
  SHA-256 fingerprint so you can match findings without exposing them.
- **Leaves your logins alone.** The files an agent uses to sign you in (`.credentials.json`,
  `auth.json`, `oauth_creds.json`, `cursorAuth/*` rows) are skipped on purpose. They are
  supposed to hold a token.
- **Atomic rewrites.** Files are written to a temp file and swapped in, keeping permissions.
- **Zero dependencies, no network.** Pure Python standard library. Read the code in 10 minutes.

## Usage

```text
unleak                      scan every supported agent
unleak --fix                redact everything found (asks first)
unleak --fix --yes          ... without asking
unleak -a claude-code       only one agent (repeatable)
unleak -p ~/notes           also scan any file or folder
unleak -v                   show every location, not just the first
unleak --json               machine-readable, secrets masked
unleak --list               show supported agents and the paths checked
unleak --lang zh            中文输出 (auto-detected from your locale)
```

Exit codes: `0` clean, `1` secrets found, `2` some files could not be fixed. Handy for a cron
job or a shell hook:

```bash
# ~/.zshrc: warn when you open a terminal and something leaked since last time
unleak -a claude-code -a codex > /dev/null || echo "⚠️  unleak found secrets in your agent history"
```

## FAQ

**Doesn't the agent need its history?** It needs the conversation, not your Stripe key.
Redacted transcripts resume and read just fine.

**Is this a replacement for gitleaks / trufflehog?** No. Those scan repos and CI. `unleak`
scans the places they never look: the private memory of your AI tools.

**My agent isn't listed.** Use `-p <its data folder>` today, and open an issue or PR with the path
so everyone gets it. Adding an agent is a few lines in
[`sources.py`](src/unleak/sources.py).

## Contributing

```bash
git clone https://github.com/julescules/unleak && cd unleak
pip install -e . pytest ruff
pytest && ruff check .
```

New detection rules go in [`rules.py`](src/unleak/rules.py) with a test in `tests/test_rules.py`.
Test secrets are generated at runtime ([`demo.py`](src/unleak/demo.py)), so please don't commit
real-looking tokens.

If `unleak` found something on your machine, a ⭐ helps other people find it too.

## License

[MIT](LICENSE)
