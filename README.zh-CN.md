<div align="center">

# unleak

**你的 AI 编程助手，记住了它见过的每一个 API Key。明文。就存在你的硬盘上。**

`unleak` 3 秒把它们找出来，一条命令把它们抹掉。

[![CI](https://github.com/julescules/unleak/actions/workflows/ci.yml/badge.svg)](https://github.com/julescules/unleak/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
![Zero dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)

[English](README.md) · **简体中文**

<img src="docs/demo-zh.svg" alt="unleak 在 Claude Code、Codex、Gemini CLI 和 Cursor 的记录里找到的密钥" width="860">

</div>

## 一个没人提起的问题

每当 AI 助手执行 `cat .env`、读取 `config.yaml`、为了排查部署问题打印 `env`，或者你随手把一个 Key
粘贴进对话框说“先用这个”，这个密钥就会被写进你用户目录下的对话记录文件，并且一直留在那里：

| AI 助手 | 密钥会落在哪里 |
| --- | --- |
| Claude Code | `~/.claude/projects/**/*.jsonl`、`history.jsonl`、`file-history/`、`shell-snapshots/` |
| Codex CLI | `~/.codex/sessions/**/*.jsonl`、`history.jsonl` |
| Gemini CLI / 通义 Qwen Code | `~/.gemini/tmp/`、`~/.qwen/tmp/` |
| Cursor | `state.vscdb` SQLite 数据库 |
| Copilot Chat、Cline、Roo Code、Kilo Code | VS Code / Cursor / Windsurf / Trae 的 `globalStorage` |
| OpenCode、Continue、Aider | 各自的会话目录和 `.aider.chat.history.md` |

这些文件从不轮换，几乎不加密，还会被同步进备份、dotfiles 仓库、网盘同步目录。任何能读你用户目录的恶意软件或投毒的
npm / pip 包，都能一次性拿走全部密钥，而且还按项目分好了类。

## 快速开始

```bash
uvx --from git+https://github.com/julescules/unleak unleak
# 或者：pipx run --spec git+https://github.com/julescules/unleak unleak
```

无需安装、无需配置、不联网。默认只读，你不发话就不改任何东西。

发现了泄露？一键清理：

```bash
unleak --fix
```

每个密钥会在对话记录里被原地替换成 `[REDACTED:<类型>]`。JSON / JSONL 文件依旧合法，Cursor 的 SQLite
数据库也会原地更新，所以你的 AI 助手照常工作，历史记录照样能看。

> **然后务必轮换密钥。** 它早已被发送给模型服务商。清理硬盘只能去掉恶意软件、备份和 git 能拿到的那份副本，
> 撤回不了已经发出去的内容。

想先看看效果、不碰自己的文件？

```bash
uvx --from git+https://github.com/julescules/unleak unleak --demo   # 扫描一个装满假密钥的虚拟目录
```

## 能检测什么

24 条规则，专门针对 AI 对话记录里真正会出现的东西：

- **大模型 Key：** Anthropic、OpenAI、OpenRouter，以及 DeepSeek、通义千问、Kimi 等使用的 `sk-` 格式 Key
- **云服务：** AWS AccessKey + Secret、Google API Key、阿里云 AccessKey、腾讯云 SecretId
- **代码托管与包仓库：** GitHub、GitLab、npm、PyPI、Hugging Face Token
- **第三方服务：** Stripe 正式环境 Key、Slack Token 和 Webhook、Discord Webhook、SendGrid、Telegram 机器人 Token
- **基础设施：** 私钥（RSA、OpenSSH、EC、PGP）、带密码的数据库连接串
- **通用：** 高熵值的 `PASSWORD=`、`API_KEY:`、`client_secret=` 赋值，以及 JWT

占位符（`your_api_key_here`、`sk-xxxx...`、`postgres:postgres@`、`${TOKEN}`、`os.environ[...]`）会被自动忽略。
在 9000 个真实开源代码和文档文件上测试，只命中了寥寥几处，几乎都是库文档里的示例 Token。

## 安全设计

- **默认只读。** `--fix` 会先确认（脚本里可用 `--yes`）。
- **绝不打印完整密钥。** 输出形如 `sk-ant-api03-Pt••••••FYAA`；`--json` 额外给出 SHA-256 指纹，方便比对又不暴露。
- **不碰你的登录凭证。** AI 助手自己用来登录的文件（`.credentials.json`、`auth.json`、`oauth_creds.json`、Cursor 的
  `cursorAuth/*`）会被刻意跳过，它们本来就该存 Token。
- **原子写入。** 先写临时文件再替换，保留原文件权限。
- **零依赖、不联网。** 纯 Python 标准库，10 分钟就能读完全部代码。

## 用法

```text
unleak                      扫描所有支持的 AI 助手
unleak --fix                脱敏所有发现的密钥（会先询问）
unleak --fix --yes          不询问直接脱敏
unleak -a claude-code       只扫描某个助手（可重复）
unleak -p ~/notes           额外扫描任意文件或目录
unleak -v                   列出每一处出现位置
unleak --json               机器可读输出，密钥已打码
unleak --list               查看支持的助手和扫描路径
unleak --lang en            English output（默认按系统语言自动选择）
```

退出码：`0` 干净，`1` 发现密钥，`2` 部分文件无法修复。可以放进定时任务或 shell 启动脚本：

```bash
# ~/.zshrc：每次打开终端时提醒你
unleak -a claude-code -a codex > /dev/null || echo "⚠️  unleak 在 AI 助手记录里发现了密钥"
```

## 常见问题

**AI 助手不需要这些历史记录吗？** 它需要的是对话内容，不是你的 Stripe Key。脱敏后的记录照样可以继续会话、照样能读。

**能替代 gitleaks / trufflehog 吗？** 不能。它们扫描代码仓库和 CI；`unleak` 扫描的是它们从不看的地方：AI 工具的私人记忆。

**我用的 AI 助手不在列表里？** 现在可以先用 `-p <它的数据目录>`，也欢迎提 issue 或 PR 告诉我们路径。
新增一个助手只需在 [`sources.py`](src/unleak/sources.py) 里加几行。

## 参与贡献

```bash
git clone https://github.com/julescules/unleak && cd unleak
pip install -e . pytest ruff
pytest && ruff check .
```

新的检测规则写在 [`rules.py`](src/unleak/rules.py)，并在 `tests/test_rules.py` 里加测试。测试用的密钥都在运行时随机生成
（见 [`demo.py`](src/unleak/demo.py)），请不要提交看起来像真的 Token。

如果 `unleak` 在你电脑上真的找到了东西，点个 ⭐ 能让更多人发现它。

## 许可证

[MIT](LICENSE)
