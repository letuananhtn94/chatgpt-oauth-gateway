# G11.1 — Device authorization research

Status: BLOCKED for independent OSS client; no live authorization performed.

Sources:
- https://github.com/openai/codex/blob/main/codex-rs/login/src/device_code_auth.rs
- https://github.com/Alishahryar1/free-claude-code/blob/c75de5aef096828c8f7bf93b3155c9942cb279a0/src/free_claude_code/providers/openai_codex/login.py
- https://developers.openai.com/siwc/token-sharing-open-source
- https://developers.openai.com/siwc/token-sharing-open-source/token-reference

Codex implements a dedicated device authorization flow with a user code, bounded polling and PKCE-backed code exchange. FCC uses the Codex client identity and flow. This does not establish that an independent OSS dynamic client can use the same grant. The gateway's metadata check is not a definitive test of Codex support. Do not substitute Codex client identity for an independently authorized gateway client.

Keep existing local OSS OAuth and no-paid-API-fallback behavior. Enable device login only after independent client grant support is confirmed. Acceptance: actual device authorization, verified identity and plan scope, encrypted persistence, refresh, cancellation, expiry, and successful authorized inference. No personal domain or credentials are included.
