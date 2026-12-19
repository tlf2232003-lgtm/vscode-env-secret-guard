# Env & API Key Secret Guard

Real-time, **100% offline** detection of leaked API keys, tokens and private keys in VS Code, Cursor, Windsurf and VSCodium. Nothing leaves your machine.

## Features

- **Live diagnostics** while you type: highlights leaked secrets in every open file (Problems panel + squiggles).
- **29 detection rules**: OpenAI, Anthropic, AWS, GitHub/GitLab tokens, Stripe, Slack, Google, Hugging Face, npm, PyPI, SendGrid, Twilio, JWTs, PEM private keys, Solana keypair JSON & base58 private keys, EVM private keys, Binance API credentials, and generic high-entropy secret assignments.
- **Masked output**: diagnostics show only a masked preview (e.g. `sk-p****************Xy4z`), never the full secret.
- **Status bar indicator**: `shield clean` or `shield N secrets`; click to list findings and jump to them.
- Commands:
  - `Env Secret Guard: Scan Current File`
  - `Env Secret Guard: Check .env Drift` — compares `.env`, `.env.local`, `.env.production`… with `.env.example` (missing & undocumented keys).

## Install

- Open VSX: https://open-vsx.org/extension/soldevtools/env-secret-guard
- Or download the `.vsix` from [Releases](https://github.com/tlf2232003-lgtm/vscode-env-secret-guard/releases) and use *Extensions: Install from VSIX…*.

## Companion tools

- CLI for CI / pre-commit: `pip install env-secret-guard` — https://github.com/tlf2232003-lgtm/env-secret-guard
- Free browser checker: https://tlf2232003-lgtm.github.io/dev-finance-tools/env-secret-checker.html

## Pro: Git History & Env Secret Auditor Pro

Audit your **full git history** for secrets committed in the past, export HTML / CSV / SARIF reports, compare multi-environment `.env` matrices, and drop in pre-commit + GitHub Actions guards.

➡️ **[Get the Pro toolkit](https://soldevtools.sell.app/product/env-git-secret-auditor-pro-v10)** · [soldevtools.sell.app](https://soldevtools.sell.app)

## License

MIT
