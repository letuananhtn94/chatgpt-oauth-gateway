"""Authenticated self-hosted gateway, never a paid OpenAI API proxy."""
from __future__ import annotations
import asyncio,hashlib,hmac,os,secrets,time
from collections import deque
from fastapi import Depends,FastAPI,Header,HTTPException,Request,Response
from fastapi.responses import HTMLResponse
from pydantic import BaseModel,Field
from .inference import HISTORY,connection_status,fetch_models,generate,log
from .oauth import revoke
from .security import delete_credentials,read_credentials

from .codex_admin import codex_admin
from . import operations

app=FastAPI(title="ChatGPT OAuth Gateway",docs_url=None,redoc_url=None,openapi_url=None)
SESSIONS:dict[str,int]={}
ATTEMPTS:deque[int]=deque(maxlen=100)
SESSION_TTL=8*3600

def setting(key:str)->str:return os.getenv(key,"").strip()

def check_origin(request:Request)->None:
    expected=setting("PUBLIC_ORIGIN")
    if not expected:raise HTTPException(503,"PUBLIC_ORIGIN is required")
    if request.headers.get("origin")!=expected:raise HTTPException(403,"Untrusted request origin")

def require_admin(request:Request)->None:
    raw=request.cookies.get("gw_session","")
    digest=hashlib.sha256(raw.encode()).hexdigest()
    if not raw or SESSIONS.get(digest,0)<time.time():raise HTTPException(401,"Sign in required")

def require_service(authorization:str=Header(default=""))->None:
    token=setting("GATEWAY_API_TOKEN")
    if len(token)<32 or not hmac.compare_digest(authorization,"Bearer "+token):
        raise HTTPException(401,"Invalid gateway token")

from .compat import router as compat_router
app.include_router(compat_router,dependencies=[Depends(require_service)])

@app.get("/admin/api/oauth/setup",dependencies=[Depends(require_admin)])
def oauth_setup():
    state=connection_status()
    result={k:state.get(k) for k in ("connected","status","plan_usage","client_registered","expires_at")}
    result["compat_enabled"]=setting("ENABLE_OSS_COMPAT_API")=="true"
    result["catalog_verified"]=False
    return Response(content=__import__("json").dumps(result),media_type="application/json",headers={"Cache-Control":"no-store"})

class Login(BaseModel):
    password:str=Field(min_length=1,max_length=256)
class InferenceRequest(BaseModel):
    model:str=Field(min_length=1,max_length=200)
    prompt:str=Field(min_length=1,max_length=16000)
    max_output_tokens:int=Field(default=900,ge=1,le=1500)

@app.get("/api/operations/status")
def operations_status(authorization:str=Header(default="")):
    if not authorization.startswith("Bearer ") or not operations.valid_key(authorization[7:]):
        raise HTTPException(401,"Invalid status key")
    return Response(content=__import__("json").dumps(operations.dashboard()),media_type="application/json",headers={"Cache-Control":"no-store"})

@app.get("/admin/api/operations",dependencies=[Depends(require_admin)])
def operations_read():
    return {"keys":operations.keys(),"activity":operations.dashboard()}

@app.post("/admin/api/operations/keys",dependencies=[Depends(require_admin)])
def operations_create(request:Request):
    check_origin(request)
    if len(operations.keys())>=20:raise HTTPException(409,"Key limit reached")
    return Response(content=__import__("json").dumps(operations.create_key()),media_type="application/json",headers={"Cache-Control":"no-store"})

@app.delete("/admin/api/operations/keys/{key_id}",dependencies=[Depends(require_admin)])
def operations_revoke(key_id:str,request:Request):
    check_origin(request)
    operations.revoke_key(key_id)
    return {"revoked":True}

class DefaultModel(BaseModel):
    model:str=Field(min_length=1,max_length=200)

@app.get("/admin/api/default-model",dependencies=[Depends(require_admin)])
def default_model():
    return {"model":operations.default_model()}

@app.post("/admin/api/default-model",dependencies=[Depends(require_admin)])
async def save_default_model(body:DefaultModel,request:Request):
    check_origin(request)
    catalog=await codex_admin.call("models")
    if body.model not in {m.get("model") for m in catalog.get("models",[])}:
        raise HTTPException(400,"Model unavailable")
    operations.set_default_model(body.model)
    return {"model":body.model}

@app.get("/health")
def health():
    return {"status":"ok","oauth_configured":connection_status().get("plan_usage",False)}

@app.get("/api/status",dependencies=[Depends(require_service)])
def status():
    return connection_status()

@app.get("/api/models",dependencies=[Depends(require_service)])
async def models():
    try:return {"models":await fetch_models()}
    except PermissionError:raise HTTPException(409,"ChatGPT plan usage is not authorized")
    except Exception:raise HTTPException(502,"Model catalog unavailable")

@app.post("/api/generate",dependencies=[Depends(require_service)])
async def inference(body:InferenceRequest):
    try:return await generate(**body.model_dump())
    except PermissionError:raise HTTPException(409,"ChatGPT plan usage is not authorized")
    except ValueError as e:raise HTTPException(400,str(e))
    except RuntimeError as e:
        if "limit" in str(e).lower():raise HTTPException(429,"ChatGPT plan limit reached; no paid fallback")
        raise HTTPException(502,"ChatGPT inference failed")
    except Exception:
        log("inference","error")
        raise HTTPException(502,"ChatGPT inference unavailable")

@app.get("/admin",response_class=HTMLResponse)
def admin_page():
    return HTML_PAGE

@app.post("/admin/login")
def login(body:Login,request:Request,response:Response):
    check_origin(request)
    now=int(time.time())
    while ATTEMPTS and ATTEMPTS[0]<now-60:ATTEMPTS.popleft()
    if len(ATTEMPTS)>=5:raise HTTPException(429,"Too many login attempts")
    ATTEMPTS.append(now)
    password=setting("GATEWAY_ADMIN_PASSWORD")
    if len(password)<20 or not hmac.compare_digest(password,body.password):
        raise HTTPException(401,"Incorrect password")
    raw=secrets.token_urlsafe(40)
    SESSIONS[hashlib.sha256(raw.encode()).hexdigest()]=now+SESSION_TTL
    response.set_cookie("gw_session",raw,httponly=True,secure=setting("COOKIE_SECURE")!="false",
        samesite="strict",max_age=SESSION_TTL,path="/admin")
    log("admin-login","ok")
    return {"authenticated":True}

@app.get("/admin/api/status",dependencies=[Depends(require_admin)])
def ui_status():
    return connection_status()
@app.get("/admin/api/device/status",dependencies=[Depends(require_admin)])
async def device_status():
    # Only advertise a grant explicitly published by the official issuer.
    import httpx
    try:
        async with httpx.AsyncClient(timeout=10,follow_redirects=False,trust_env=False) as client:
            response=await client.get("https://auth.openai.com/.well-known/openid-configuration")
            response.raise_for_status()
            metadata=response.json()
        advertised=bool(metadata.get("device_authorization_endpoint")) and "urn:ietf:params:oauth:grant-type:device_code" in metadata.get("grant_types_supported",[])
    except Exception:
        return {"enabled":False,"status":"discovery_unavailable"}
    return {"enabled":False,"status":"client_approval_required" if advertised else "grant_not_advertised"}

@app.post("/admin/api/playground/generate",dependencies=[Depends(require_admin)])
async def playground_generate(body:InferenceRequest,request:Request):
    check_origin(request)
    if not connection_status().get("plan_usage"):
        raise HTTPException(409,"Independent OSS plan authorization required; Codex login is separate")
    try:
        return Response(content=__import__("json").dumps(await generate(**body.model_dump())),media_type="application/json",headers={"Cache-Control":"no-store"})
    except PermissionError:raise HTTPException(409,"Plan authorization required")
    except ValueError:raise HTTPException(400,"Invalid model or prompt")
    except Exception:raise HTTPException(502,"Inference unavailable; no paid fallback")

CODEX_SMOKE_LOCK=asyncio.Lock()

class ChatMessage(BaseModel):
    role: __import__("typing").Literal["user","assistant"]
    content: str=Field(min_length=1,max_length=8000)

class SavedChat(BaseModel):
    title:str=Field(min_length=1,max_length=120)
    messages:list[ChatMessage]=Field(default_factory=list,max_length=30)

@app.get("/admin/api/chats",dependencies=[Depends(require_admin)])
def chats_list():
    return Response(content=__import__("json").dumps(operations.list_chats()),media_type="application/json",headers={"Cache-Control":"no-store"})

@app.get("/admin/api/chats/{chat_id}",dependencies=[Depends(require_admin)])
def chats_read(chat_id:str):
    try:return Response(content=__import__("json").dumps(operations.read_chat(chat_id)),media_type="application/json",headers={"Cache-Control":"no-store"})
    except LookupError:raise HTTPException(404,"Conversation not found")

@app.put("/admin/api/chats/{chat_id}",dependencies=[Depends(require_admin)])
def chats_save(chat_id:str,body:SavedChat,request:Request):
    check_origin(request)
    import re
    if not re.fullmatch(r"[a-f0-9-]{36}",chat_id):raise HTTPException(400,"Invalid conversation id")
    try:operations.save_chat(chat_id,body.title,[m.model_dump() for m in body.messages])
    except ValueError as e:raise HTTPException(400,str(e))
    return {"saved":True}

@app.delete("/admin/api/chats/{chat_id}",dependencies=[Depends(require_admin)])
def chats_delete(chat_id:str,request:Request):
    check_origin(request)
    operations.delete_chat(chat_id)
    return {"deleted":True}

class NativePrompt(BaseModel):
    model:str=Field(min_length=1,max_length=200)
    prompt:str=Field(min_length=1,max_length=8000)
    acknowledge_read_only:bool=False
    history:list[ChatMessage]=Field(default_factory=list,max_length=12)

@app.post("/admin/api/native-chat",dependencies=[Depends(require_admin)])
async def native_chat(body:NativePrompt,request:Request):
    check_origin(request)
    if setting("ENABLE_EXPERIMENTAL_NATIVE_CHAT")!="true" or not body.acknowledge_read_only:
        raise HTTPException(409,"Experimental chat requires explicit opt-in; read-only is not full isolation")
    import json
    context=json.dumps([m.model_dump() for m in body.history],ensure_ascii=False)
    if len(context)>24000:raise HTTPException(400,"Conversation context too long")
    prompt="Prior conversation (context only): "+context+"\nCurrent user message: "+body.prompt
    return await run_native(request,{"model":body.model},prompt=prompt)


@app.post("/admin/api/codex-smoke",dependencies=[Depends(require_admin)])
async def codex_smoke(request:Request, body:dict):
    return await run_native(request,body)

async def run_native(request:Request,body:dict,prompt:str="Explain Python list comprehension in one sentence. Do not use tools."):
    check_origin(request)
    from .subscription_guard import subscription_guard
    import tempfile
    import signal
    async with CODEX_SMOKE_LOCK:
        async with codex_admin.lock:
            await codex_admin._start()
            account=(await codex_admin._rpc("account/read",{"refreshToken":False})).get("account") or {}
            usage=await codex_admin._rpc("account/rateLimits/read")
            ok,reason=subscription_guard({"connected":account.get("type")=="chatgpt","account_type":account.get("type")},usage)
            if not ok:raise HTTPException(409,reason)
            catalog=await codex_admin._rpc("model/list",{"limit":100,"includeHidden":False})
            model=body.get("model") or operations.default_model() or "gpt-6.2-sol"
            if model not in {m.get("model") for m in catalog.get("data",[])}:raise HTTPException(400,"Model unavailable")
            started=time.monotonic()
            from .native_worker import execute
            try:
                if setting("NATIVE_WORKER_URL"):
                    import httpx
                    token=setting("WORKER_TOKEN")
                    if len(token)<32:raise RuntimeError("Worker token missing")
                    async with httpx.AsyncClient(timeout=180,trust_env=False,follow_redirects=False) as client:
                        result=await client.post(setting("NATIVE_WORKER_URL").rstrip("/")+"/execute",headers={"Authorization":"Bearer "+token},json={"model":model,"prompt":prompt})
                    if result.status_code==504:raise asyncio.TimeoutError()
                    if result.status_code==409:raise HTTPException(409,"Worker preflight rejected")
                    result.raise_for_status()
                    answer=result.json()["answer"]
                else:
                    answer=await execute(model,prompt)
            except HTTPException:raise
            except asyncio.TimeoutError:raise HTTPException(504,"Codex worker timed out")
            except Exception:raise HTTPException(502,"Codex worker failed")
            try:after=await codex_admin._rpc("account/rateLimits/read")
            except Exception:after={}
            try:operations.record(model,time.monotonic()-started)
            except Exception:log("operations","record_failed")
            def snapshot(u):
                l=u.get("rateLimits") or {}
                return {k:(l.get(k) or {}).get("usedPercent") for k in ("primary","secondary")}
            return Response(content=__import__("json").dumps({"answer":answer,"model":model,"seconds":round(time.monotonic()-started,1),"before":snapshot(usage),"after":snapshot(after)}),media_type="application/json",headers={"Cache-Control":"no-store"})

@app.get("/admin/api/playground/preflight",dependencies=[Depends(require_admin)])
async def playground_preflight():
    from .subscription_guard import subscription_guard
    try:
        status=await codex_admin.call("status")
        usage=await codex_admin.call("limits")
        ok,reason=subscription_guard(status,usage)
        return Response(content=__import__("json").dumps({"eligible_snapshot":ok,"reason":reason,"inference_enabled":False,"usage":usage}),media_type="application/json",headers={"Cache-Control":"no-store"})
    except Exception:raise HTTPException(502,"Preflight unavailable")

@app.get("/admin/api/codex/{action}",dependencies=[Depends(require_admin)])
async def codex_read(action:str):
    if action not in ("status","models","limits"):raise HTTPException(404)
    try:return await codex_admin.call(action)
    except Exception:raise HTTPException(502,"Codex unavailable")

@app.post("/admin/api/codex/{action}",dependencies=[Depends(require_admin)])
async def codex_write(action:str,request:Request):
    check_origin(request)
    if action not in ("start","cancel","logout"):raise HTTPException(404)
    try:return Response(content=__import__("json").dumps(await codex_admin.call(action)),media_type="application/json",headers={"Cache-Control":"no-store"})
    except Exception:raise HTTPException(502,"Codex operation failed")

@app.get("/admin/api/logs",dependencies=[Depends(require_admin)])
def ui_logs():
    return {"events":list(HISTORY)}
@app.get("/admin/api/models",dependencies=[Depends(require_admin)])
async def ui_models():
    try:return {"models":await fetch_models()}
    except Exception:raise HTTPException(409,"Cannot list models; check OAuth connection")

@app.post("/admin/logout",dependencies=[Depends(require_admin)])
def logout(request:Request,response:Response):
    check_origin(request)
    raw=request.cookies.get("gw_session","")
    SESSIONS.pop(hashlib.sha256(raw.encode()).hexdigest(),None)
    response.delete_cookie("gw_session",path="/admin")
    return {"authenticated":False}

@app.post("/admin/api/disconnect",dependencies=[Depends(require_admin)])
async def disconnect(request:Request):
    check_origin(request)
    row=read_credentials()
    confirmed=False
    if row:
        try:confirmed=await asyncio.to_thread(revoke,row)
        except Exception:pass
    delete_credentials()
    log("disconnect","revoked" if confirmed else "unconfirmed")
    return {"disconnected":True,"remote_revocation_confirmed":confirmed}

HTML_PAGE="""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>ChatGPT OAuth Gateway</title>
<style>
:root{color-scheme:dark;font-family:system-ui,sans-serif;background:#080e19;color:#e5edf8}*{box-sizing:border-box}body{margin:0;display:flex;min-height:100vh}aside{width:220px;flex-shrink:0;padding:28px 20px;background:#101a2a;border-right:1px solid #263449;position:sticky;top:0;height:100vh}aside strong{letter-spacing:.09em;color:#66e4c0}aside p,small,.dim{color:#9aacc2}main{padding:32px;flex:1;min-width:0;max-width:1200px;margin:auto;align-self:flex-start}h1{font-size:clamp(24px,4vw,34px);letter-spacing:-.04em}h2{font-size:19px;letter-spacing:-.02em}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}.panel{background:#111d30;border:1px solid #293a50;border-radius:16px;padding:22px;margin:16px 0;box-shadow:0 8px 24px #0002}.grid .panel{margin:0}.grid h2{overflow-wrap:anywhere}button,input,select,textarea{padding:11px 14px;border-radius:9px;border:1px solid #40536a;background:#18273e;color:#edf5ff;font:inherit}button{cursor:pointer;margin:3px 2px;min-height:44px}button:hover:not(:disabled){border-color:#67dfbd}button:disabled{opacity:.45;cursor:not-allowed}.primary{background:#087f66}.danger{background:#713045}input{max-width:400px;width:100%}select{max-width:100%;width:100%}textarea{resize:vertical}a{color:#66e4c0}pre{overflow:auto;white-space:pre-wrap;overflow-wrap:anywhere;font-size:13px;background:#0b1423;padding:12px;border-radius:9px}progress{height:12px;accent-color:#43d6ae}p{line-height:1.55}.hidden{display:none}code{overflow-wrap:anywhere;padding:3px;background:#0a1528}button:focus-visible,input:focus-visible,select:focus-visible,textarea:focus-visible{outline:2px solid #66e4c0;outline-offset:2px}@media(max-width:700px){body{display:block}aside{position:static;width:auto;height:auto;padding:15px 18px;border-right:0;border-bottom:1px solid #263449}aside p{display:none}main{padding:16px}.panel{padding:16px}.grid{grid-template-columns:repeat(2,minmax(0,1fr))}.grid .panel:last-child{grid-column:1/-1}button{font-size:14px}h1{margin:14px 0}}
.chat-heading{display:flex;justify-content:space-between;align-items:center;margin:18px 0}#chat-history{display:flex;flex-direction:column;gap:16px;max-height:65vh;overflow:auto;padding:12px 2px;min-height:120px}.chat-turn{max-width:92%;padding:14px 16px;border-radius:16px;overflow-wrap:anywhere}.chat-user{align-self:flex-end;background:#243850;white-space:pre-wrap}.chat-assistant{align-self:flex-start;background:#0c1626;border:1px solid #293a50;width:100%}.chat-assistant p{margin:8px 0;white-space:pre-wrap}.chat-assistant pre{white-space:pre;overflow:auto}.chat-meta{display:block;margin-top:10px;color:#9aacc2;font-size:12px}.chat-assistant button{font-size:12px;min-height:32px;padding:5px 10px}#native-prompt{margin-top:12px}summary{cursor:pointer;padding:12px 0;color:#9aacc2}@media(max-width:700px){.chat-turn{max-width:100%}#chat-history{max-height:55vh}}
</style>
<aside><strong>◈ AI GATEWAY</strong><p>Intelligence Pro</p><p>Overview</p><p>ChatGPT account</p><p>Models</p><p>Activity</p></aside>
<main><button onclick="toggleLang()" aria-label="Change language">VI / EN</button><h1 data-vi="Cổng ChatGPT OAuth">ChatGPT OAuth Gateway</h1><p class="dim">Open source · self-hosted · OAuth only · no paid API fallback</p>
<section id="login" class="panel"><h2 data-vi="Đăng nhập quản trị">Admin sign in</h2><input id="pass" type="password" placeholder="Admin password" autocomplete="current-password"> <button class="primary" onclick="signIn()">Sign in</button></section>
<section id="dashboard" class="hidden">
<div class="grid"><div class="panel"><small>Connection</small><h2 id="state">—</h2></div><div class="panel"><small>Plan permission</small><h2 id="plan">—</h2></div><div class="panel"><small>Models</small><h2 id="nmodels">—</h2></div></div>
<div class="panel"><h2 data-vi="Tài khoản ChatGPT">ChatGPT account</h2><p id="account">—</p><p>Connect locally with <code>python -m app.cli login</code>, then securely transfer encrypted credential files to your VM.</p><a href="https://chatgpt.com/#settings/Usage" target="_blank" rel="noopener noreferrer">ChatGPT usage and limits</a><p><button class="danger" onclick="disconnect()">Disconnect</button> <button onclick="reload()">Refresh</button> <button onclick="logout()">Log out</button></p></div>
<div class="panel"><h2 data-vi="Kết nối Codex">Native Codex</h2><p>Only authorize a login you personally initiated. Codex session is separate from OSS OAuth.</p><button onclick="codexAction('status')">Status</button> <button onclick="codexAction('start')">Login with Device Code</button> <button onclick="codexAction('cancel')">Cancel login</button> <button onclick="codexAction('models')">Models</button> <button onclick="codexAction('limits')">Usage limits</button> <button onclick="codexAction('logout')">Codex logout</button><p><a id="codex-link" target="_blank" rel="noopener noreferrer"></a></p><pre id="codex-result"></pre><p>Inference disabled until included-only billing and tool isolation can be verified.</p></div><div class="panel"><h2 data-vi="Hạn mức sử dụng">Usage Dashboard</h2><button onclick="refreshUsage()">Refresh usage</button><p id="usage-summary"></p><div id="usage-bars"></div></div><div class="panel"><h2 data-vi="Model và thử nghiệm AI">Model Manager / AI Playground</h2><button onclick="loadPlayModels()">Load models</button><p><select id="play-model" aria-label="Model"></select></p><button onclick="saveDefaultModel()">Save server default</button><div class="chat-heading"><strong>Native Codex Chat</strong><small>G17 · Experimental</small></div><div class="chat-library"><p class="dim">Optional saved chats: stored unencrypted in the server volume. Do not save secrets.</p><select id="saved-chats" aria-label="Saved conversations"></select><input id="chat-title" maxlength="120" placeholder="Conversation title"><button onclick="newChat()">New chat</button><button onclick="saveChat()">Save / rename</button><button onclick="openChat()">Open</button><button class="danger" onclick="deleteChat()">Delete saved chat</button></div><div id="chat-history" aria-live="polite"></div><textarea id="native-prompt" rows="5" maxlength="8000" style="width:100%" placeholder="Enter your prompt"></textarea><p class="dim">Experimental admin-only chat. Read-only sandbox is not full isolation. Do not submit secrets. Enable only on a trusted deployment with credit auto-purchase disabled.</p><label><input id="native-consent" type="checkbox" style="width:auto"> I accept these limitations</label><p><button class="primary" id="native-send" onclick="nativeSend()">Send message</button><button onclick="clearChat()">Clear history</button></p><details><summary>Diagnostics</summary><p><button class="primary" id="smoke-button" onclick="smokeTest()">Run Codex coding test</button><pre id="smoke-result" role="status"></pre><p id="smoke-stats"></p><button onclick="navigator.clipboard.writeText($('smoke-result').textContent)">Copy answer</button><p>Fixed coding question only. Read-only sandbox can still read files or run read-only commands. Confirm auto-purchase of credits is disabled before testing.</p></details><p>For authorized OSS inference, use the separate playground below.</p><div class="panel"><h2 data-vi="Thiết lập OSS OAuth">G22 — OSS OAuth Setup</h2><p data-vi="Phiên Codex không cấp quyền OSS OAuth. Chỉ tiếp tục nếu ứng dụng và deployment đủ điều kiện.">Codex login does not grant OSS OAuth. Proceed only if the app and deployment are eligible.</p><pre id="oauth-setup-state" role="status">—</pre><button onclick="oauthSetup()">Check OAuth connection</button><button onclick="oauthVerify()">Verify authorized models</button><pre id="oauth-verify" role="status"></pre><details><summary data-vi="Hướng dẫn thiết lập">Setup guide</summary><p>Review <a href="https://developers.openai.com/siwc/token-sharing-open-source" target="_blank" rel="noopener noreferrer">official eligibility requirements</a> first.</p><p>On your trusted local computer, follow the repository README and run:</p><pre>python -m app.cli login
python -m app.cli status</pre><p>For an eligible self-hosted deployment, follow the <a href="https://developers.openai.com/siwc/token-sharing-open-source/self-hosted-vms" target="_blank" rel="noopener noreferrer">official VM guide</a> and repository README. Never paste credentials into this page or chat. Keep the compatibility API disabled until deployment eligibility and plan permission are verified.</p></details></div><details><summary>Advanced: OSS OAuth Playground</summary><button onclick="loadOssModels()">Load authorized models</button><select id="oss-model" aria-label="OSS model"></select><textarea id="oss-prompt" maxlength="16000" rows="5" placeholder="Enter prompt"></textarea><button class="primary" id="oss-send" disabled onclick="sendOss()">Send</button><pre id="oss-answer" role="status"></pre></details></div><div class="panel"><h2>OSS Device Code Authentication</h2><p id="device-state">Check official issuer support before enabling device sign-in.</p><button onclick="checkDevice()">Check Device Code availability</button></div><div class="panel"><h2 data-vi="Danh sách model khả dụng">Available models</h2><div id="models">—</div></div><div class="panel"><h2>G18 Operations</h2><p>External keys permit status only, not inference.</p><button onclick="opsLoad()">Refresh activity</button><button onclick="opsCreate()">Create status key</button><pre id="ops-new"></pre><div id="ops-keys"></div><pre id="ops-activity"></pre></div><div class="panel"><h2 data-vi="Nhật ký thao tác (không chứa dữ liệu nhạy cảm)">Activity (no prompts or secrets)</h2><pre id="logs">—</pre></div>
</section><p id="msg" role="status"></p></main>
<script>
let currentLocale="en";function toggleLang(){currentLocale=currentLocale==="en"?"vi":"en";document.querySelectorAll("[data-vi]").forEach(el=>{if(!el.dataset.en)el.dataset.en=el.textContent;el.textContent=currentLocale==="vi"?el.dataset.vi:el.dataset.en})}
const $=id=>document.getElementById(id);
async function req(path,method='GET',body){const r=await fetch(path,{method,credentials:'same-origin',headers:body?{'Content-Type':'application/json'}:{},body:body?JSON.stringify(body):undefined,cache:'no-store'});if(!r.ok)throw Error('HTTP '+r.status);return r.json()}
async function oauthSetup(){try{const r=await req('/admin/api/oauth/setup');$('oauth-setup-state').textContent=JSON.stringify(r,null,2)}catch(e){$('oauth-setup-state').textContent=e.message}}
async function oauthVerify(){try{const r=await req('/admin/api/models');$('oauth-verify').textContent=r.models.length?'Authorized catalog: '+r.models.map(m=>m.slug).join(', '):'No authorized models returned';}catch(e){$('oauth-verify').textContent='Catalog not verified: '+e.message}await oauthSetup()}
async function checkDevice(){try{const r=await req('/admin/api/device/status');$('device-state').textContent=r.status==='grant_not_advertised'?'Device grant not advertised by OpenAI. Use local OAuth.':r.status==='client_approval_required'?'An approved device client and plan grant are required.':'Unable to verify issuer metadata.'}catch(e){$('device-state').textContent=e.message}}
async function codexAction(action){if(action==='logout'&&!confirm('Log out of the saved Codex session?'))return;try{const write=['start','cancel','logout'].includes(action);const r=await req('/admin/api/codex/'+action,write?'POST':'GET',write?{}:undefined);$('codex-result').textContent=JSON.stringify(r,null,2);const link=$('codex-link');link.removeAttribute('href');link.textContent='';if(r.verification_url){link.href=r.verification_url;link.textContent='Open official OpenAI authorization page'} }catch(e){$('codex-result').textContent=e.message}}
async function refreshUsage(){try{const r=await req('/admin/api/playground/preflight');$('usage-summary').textContent=r.reason;const l=r.usage.rateLimits||{};const nodes=[];for(const k of ['primary','secondary']){const w=l[k];if(!w||typeof w.usedPercent!=='number')continue;const p=document.createElement('p');p.textContent=(w.windowDurationMins===300?'5h':w.windowDurationMins===10080?'7d':w.windowDurationMins+' min')+' · '+(100-w.usedPercent)+'% remaining';const bar=document.createElement('progress');bar.max=100;bar.value=100-w.usedPercent;bar.style.width='100%';nodes.push(p,bar)}const p=document.createElement('p');p.textContent='Plan: '+(l.planType||'unknown')+' · Credits: '+(l.credits?.balance??'unknown');nodes.push(p);$('usage-bars').replaceChildren(...nodes)}catch(e){$('usage-summary').textContent=e.message;$('usage-bars').replaceChildren()}}
async function loadPlayModels(){try{const r=await req('/admin/api/codex/models');$('play-model').replaceChildren(...r.models.map(m=>{const o=document.createElement('option');o.value=m.model;o.textContent=m.displayName||m.model;return o}));const sel=$('play-model');const pref=await req('/admin/api/default-model');const saved=pref.model||localStorage.getItem('codex-model');if([...sel.options].some(o=>o.value===saved))sel.value=saved;sel.onchange=()=>localStorage.setItem('codex-model',sel.value)}catch(e){say(e.message)}}
async function saveDefaultModel(){try{await req('/admin/api/default-model','POST',{model:$('play-model').value});say('Default model saved')}catch(e){say(e.message)}}
async function loadOssModels(){try{const r=await req('/admin/api/models');$('oss-model').replaceChildren(...r.models.map(m=>{const o=document.createElement('option');o.value=m.slug;o.textContent=m.display_name||m.slug;return o}));$('oss-send').disabled=!r.models.length}catch(e){$('oss-send').disabled=true;$('oss-answer').textContent='Independent OSS OAuth authorization required: '+e.message}}
async function sendOss(){const b=$('oss-send');b.disabled=true;$('oss-answer').textContent='Waiting…';try{const r=await req('/admin/api/playground/generate','POST',{model:$('oss-model').value,prompt:$('oss-prompt').value});$('oss-answer').textContent=r.answer}catch(e){$('oss-answer').textContent=e.message}finally{b.disabled=false}}
async function smokeTest(){if(!confirm('Run one Codex coding test? Confirm credit auto-purchase is off. Read-only sandbox does not disable all tools.'))return;const b=$('smoke-button');b.disabled=true;$('smoke-result').textContent='Running…';try{const r=await req('/admin/api/codex-smoke','POST',{model:$('play-model').value});$('smoke-result').textContent=r.answer;$('smoke-stats').textContent=r.model+' · '+r.seconds+'s · Usage before/after: '+JSON.stringify(r.before)+' → '+JSON.stringify(r.after)}catch(e){$('smoke-result').textContent=e.message}finally{b.disabled=false}}
let chatContext=[],savedMessages=[],activeChat=null;
async function listChats(){try{const rows=await req('/admin/api/chats');const sel=$('saved-chats');sel.replaceChildren(new Option('Saved conversations',''),...rows.map(r=>new Option(r.title,r.id)));if(activeChat)sel.value=activeChat}catch(e){say(e.message)}}
function newChat(){if($('native-send').disabled)return;clearChat();$('chat-title').value='';$('saved-chats').value=''}
async function saveChat(){if($('native-send').disabled)return;try{const id=activeChat||crypto.randomUUID();await req('/admin/api/chats/'+id,'PUT',{title:$('chat-title').value.trim()||'Untitled chat',messages:savedMessages});activeChat=id;await listChats();say('Conversation saved')}catch(e){say(e.message)}}
async function openChat(){if($('native-send').disabled)return;const id=$('saved-chats').value;if(!id)return;try{const r=await req('/admin/api/chats/'+id);clearChat();activeChat=id;$('chat-title').value=r.title;savedMessages=r.messages;chatContext=r.messages.slice(-12);for(const m of r.messages){const d=document.createElement('div');d.className='chat-turn '+(m.role==='user'?'chat-user':'chat-assistant');if(m.role==='user')d.textContent=m.content;else renderMarkdown(d,m.content);$('chat-history').append(d)}}catch(e){say(e.message)}}
async function deleteChat(){if($('native-send').disabled)return;const id=$('saved-chats').value;if(!id||!confirm('Delete saved conversation?'))return;try{await req('/admin/api/chats/'+id,'DELETE');if(activeChat===id)newChat();await listChats()}catch(e){say(e.message)}}

function clearChat(){if($('native-send').disabled)return;chatContext=[];savedMessages=[];activeChat=null;$('chat-history').replaceChildren()}
function renderMarkdown(target,value){target.replaceChildren();const parts=value.split(/(\\x60{3}[\\s\\S]*?\\x60{3})/g);for(const part of parts){if(!part)continue;if(part.startsWith('\\x60\\x60\\x60')&&part.endsWith('\\x60\\x60\\x60')){const pre=document.createElement('pre');const code=document.createElement('code');const raw=part.slice(3,-3);const nl=raw.indexOf('\\n');code.textContent=nl>=0?raw.slice(nl+1):raw;pre.append(code);target.append(pre);continue}for(const line of part.split('\\n')){const heading=line.match(/^(#{1,3})\\s+(.*)$/);const p=document.createElement(heading?'h'+(heading[1].length+2):'p');const t=heading?heading[2]:line;for(const token of t.split(/(\\*\\*[^*]+\\*\\*|\\x60[^\\x60]+\\x60)/g)){if(token.startsWith('**')&&token.endsWith('**')){const b=document.createElement('strong');b.textContent=token.slice(2,-2);p.append(b)}else if(token.startsWith('\\x60')&&token.endsWith('\\x60')){const c=document.createElement('code');c.textContent=token.slice(1,-1);p.append(c)}else p.append(document.createTextNode(token))}target.append(p)}}}
async function nativeSend(){const p=$('native-prompt').value.trim();const b=$('native-send');if(b.disabled||!p||!$('native-consent').checked||!$('play-model').value)return;b.disabled=true;const h=$('chat-history');const q=document.createElement('div');q.className='chat-turn chat-user';q.textContent=p;h.append(q);const a=document.createElement('div');a.className='chat-turn chat-assistant';a.textContent='Working…';h.append(a);h.scrollTop=h.scrollHeight;try{let history=chatContext.slice(-12);while(JSON.stringify(history).length>18000)history.shift();const r=await req('/admin/api/native-chat','POST',{model:$('play-model').value,prompt:p,history,acknowledge_read_only:true});renderMarkdown(a,r.answer);chatContext.push({role:'user',content:p},{role:'assistant',content:r.answer.slice(0,8000)});chatContext=chatContext.slice(-12);savedMessages.push({role:'user',content:p},{role:'assistant',content:r.answer.slice(0,8000)});savedMessages=savedMessages.slice(-30);const meta=document.createElement('small');meta.className='chat-meta';meta.textContent=r.model+' · '+r.seconds+'s · Usage: '+JSON.stringify(r.before)+' → '+JSON.stringify(r.after);a.append(meta);const copy=document.createElement('button');copy.textContent='Copy answer';copy.onclick=()=>navigator.clipboard.writeText(r.answer);a.append(copy);$('native-prompt').value='';refreshUsage()}catch(e){a.textContent=e.message}finally{b.disabled=false;h.scrollTop=h.scrollHeight}}
async function opsLoad(){try{const r=await req('/admin/api/operations');$('ops-activity').textContent=JSON.stringify(r.activity,null,2);$('ops-keys').replaceChildren(...r.keys.map(k=>{const p=document.createElement('p');p.textContent=k.id+' · '+k.scope+' ';const b=document.createElement('button');b.textContent='Revoke';b.onclick=async()=>{if(confirm('Revoke this key?')){await req('/admin/api/operations/keys/'+k.id,'DELETE');opsLoad()}};p.append(b);return p}))}catch(e){say(e.message)}}
async function opsCreate(){try{const r=await req('/admin/api/operations/keys','POST',{});$('ops-new').textContent=r.token;opsLoad()}catch(e){say(e.message)}}
function say(v){$('msg').textContent=v}
async function signIn(){try{await req('/admin/login','POST',{password:$('pass').value});$('pass').value='';await reload()}catch(e){say('Sign in failed: '+e.message)}}
async function reload(){try{const s=await req('/admin/api/status');$('login').classList.add('hidden');$('dashboard').classList.remove('hidden');$('state').textContent=s.status;$('plan').textContent=s.plan_usage?'Granted':'Unavailable';$('account').textContent=s.email||'Not connected';try{const a=await req('/admin/api/models');$('nmodels').textContent=a.models.length;$('models').replaceChildren(...a.models.map(m=>{const p=document.createElement('p');p.textContent=m.display_name+' · '+m.slug;return p}))}catch(e){$('nmodels').textContent='—';$('models').textContent='Model catalog unavailable'}try{$('logs').textContent=JSON.stringify((await req('/admin/api/logs')).events,null,2)}catch(e){}say('');loadPlayModels();refreshUsage();opsLoad();listChats();oauthSetup()}catch(e){$('dashboard').classList.add('hidden');$('login').classList.remove('hidden')}}
async function disconnect(){if(!confirm('Disconnect and revoke the OAuth session?'))return;try{const r=await req('/admin/api/disconnect','POST',{});say(r.remote_revocation_confirmed?'Session revoked':'Local credentials removed; remote revocation unconfirmed');await reload()}catch(e){say(e.message)}}
async function logout(){try{await req('/admin/logout','POST',{})}finally{location.reload()}}
reload();
</script></html>"""
