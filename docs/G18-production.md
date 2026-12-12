# G18 production gates

Native Codex remains an experimental administrator-only feature. Container capability removal, no-new-privileges and PID limits are defense in depth, not isolation from same-UID files. Do not enable experimental chat on deployments containing sensitive data accessible to Codex. Existing session volume is unchanged.

Downstream clients may use GET /api/operations/status with a Bearer status:read key generated in Admin. This is monitoring only. Do not configure this key as an inference provider.

External inference remains blocked pending verified application authorization. Official SIWC plan inference requires its own grant and supported Responses API contract:
- https://developers.openai.com/siwc/quickstart
- https://developers.openai.com/siwc/token-sharing-open-source/models-and-inference

Do not reuse native Codex credentials as downstream API credentials. No paid API fallback.

Acceptance: verify container startup and existing login, status key creation/revocation, saved chats, model preference, and preflight refusal on exhausted or unknown usage. Full isolation and downstream inference are not PASS. Disable experimental chat for production until isolated execution is verified.
