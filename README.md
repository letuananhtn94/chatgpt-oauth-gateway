# ChatGPT OAuth Gateway

An open-source, self-hosted OAuth gateway based on the documented OpenAI **Sign in with ChatGPT** flow for open-source apps. No FCC dependency, no conventional OpenAI API key, and **no automatic paid API fallback**.

> Important: A public repository does **not** bypass OpenAI's permission rules. The user and workspace must grant the ChatGPT plan scope chatgpt.tokens.use.direct. Use of a separate private remotely hosted application through this gateway may require different approval. The code does not imply that any organization, account or deployment is eligible.

Official docs: [OSS overview](https://developers.openai.com/siwc/token-sharing-open-source), [Registration](https://developers.openai.com/siwc/token-sharing-open-source/sign-in), [Self-hosted VM](https://developers.openai.com/siwc/token-sharing-open-source/self-hosted-vms), [Models & inference](https://developers.openai.com/siwc/token-sharing-open-source/models-and-inference).

## Features

Local loopback OAuth with PKCE and OpenAI dynamic registration, signed ID-token verification, Fernet-encrypted credentials, refresh, logout/revocation, account model discovery, and streamed public Responses API requests. The backend requires store=false, stream=true and response.completed. Admin has an HttpOnly session, exact Origin checks on writes and an activity log without prompts or access tokens. Docker image runs as a non-root user; no host ports are published.

## 1. Sign in on your computer

Install Python 3.12 or later, clone this repository and run:

~~~bash
python -m venv .venv
# Activate your virtual environment first
pip install -r requirements.txt
python -m app.cli login
~~~

A browser is opened for consent; the callback is an ephemeral local 127.0.0.1 port, not a Coolify URL. The local configuration directory is ~/.config/chatgpt-oauth-gateway. It contains credentials.enc, secret.key and host-id. Never commit these files, paste their contents into chat, or place OAuth tokens in Docker environment variables.

~~~bash
python -m app.cli status
~~~

## 2. Deploy with Coolify

Choose this repository as a Docker Compose resource. It builds the Dockerfile and exposes internal container port 8090. In Coolify, configure an HTTPS domain for this service and set these variables (use your own values):

~~~env
GATEWAY_ADMIN_PASSWORD=<random-password-at-least-20-characters>
GATEWAY_API_TOKEN=<different-random-token-at-least-32-characters>
PUBLIC_ORIGIN=https://gateway.example.com
~~~

The domain above is only a placeholder. No personal domain, account name, SSH host, password, token or customer URL is present in the source. Admin URL: your PUBLIC_ORIGIN followed by /admin. The app must run as **one replica** because browser sessions and refresh locks are process-local. Keep its gateway_data volume across redeploys. For exact-Origin protection, PUBLIC_ORIGIN must match the HTTPS origin seen by the browser.

## 3. Transfer encrypted credentials to the self-hosted VM

The OpenAI self-hosted VM guide requires you to complete OAuth on the local computer first and then transfer credentials securely to the remote host. Establish a separate stable VM host ID inside the running gateway container before importing tokens:

~~~bash
python -m app.cli host-id
~~~

Use SSH/SCP to transfer only credentials.enc and secret.key into a temporary protected directory on the VM, then docker cp these files to the running container's /data directory. Set both files to owner UID 10001 and mode 0600 via docker exec -u root; delete the VM's temporary copies. **Do not overwrite /data/host-id with the laptop host ID.** Refresh the Admin page to see connection state.

Store the Fernet key securely: a party who obtains both secret.key and credentials.enc can decrypt credentials. The current self-hosted VM guidance notes limited per-host attribution/revocation functionality for transferred sessions. Do not use this design as a broadly shared, remotely hosted login service.

## 4. Internal integration API

Each service endpoint requires Authorization: Bearer <GATEWAY_API_TOKEN>:

~~~text
GET  /api/status
GET  /api/models
POST /api/generate
~~~

Example POST JSON:

~~~json
{"model":"<slug-listed-by-api-models>","prompt":"Summarize the following evidence","max_output_tokens":900}
~~~

The gateway is **not** an arbitrary OpenAI API proxy and never uses OPENAI_API_KEY. If plan authorization is missing or the limit is reached, it fails without paid fallback. Available quota/credits should be viewed and controlled in ChatGPT Settings → Usage. Exact remaining quota is not exposed by the gateway.

For AL_YOUTUBE use a protected private Docker network or an HTTPS endpoint with bearer authentication and additional network restrictions. On its backend set AI_SUBSCRIPTION_ONLY=true plus CHATGPT_GATEWAY_URL, CHATGPT_GATEWAY_API_TOKEN, CHATGPT_GATEWAY_MODEL. F26 uses the gateway; F29 calls it only when manually requested using the niche summary button. F29's 24-hour scan stays deterministic. **Eligibility for a private dependent app must be validated before enabling live usage.**

## 5. Tests / checkpoint status

~~~bash
PYTHONPATH=. pytest -q
~~~

CI runs these local tests on pushes. No live ChatGPT OAuth, permitted subscription inference, Docker build, remote Coolify deployment, network integration or penetration test is claimed. See [G01–G10 checklist](docs/ROADMAP.md).
