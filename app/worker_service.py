"""Private experimental worker; never expose its port publicly."""
import asyncio
import hmac
import os
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field
from .codex_admin import codex_admin
from .subscription_guard import subscription_guard
from .native_worker import execute

app=FastAPI(docs_url=None,redoc_url=None,openapi_url=None)

class Job(BaseModel):
    model:str=Field(min_length=1,max_length=200)
    prompt:str=Field(min_length=1,max_length=40000)

@app.post("/execute")
async def run(body:Job,authorization:str=Header(default="")):
    token=os.getenv("WORKER_TOKEN","")
    if len(token)<32 or not hmac.compare_digest(authorization,"Bearer "+token):
        raise HTTPException(401,"Unauthorized")
    if os.getenv("ENABLE_EXPERIMENTAL_NATIVE_CHAT")!="true":
        raise HTTPException(403,"Experimental worker disabled")
    async with codex_admin.lock:
        await codex_admin._start()
        account=(await codex_admin._rpc("account/read",{"refreshToken":False})).get("account") or {}
        usage=await codex_admin._rpc("account/rateLimits/read")
        ok,reason=subscription_guard({"connected":account.get("type")=="chatgpt","account_type":account.get("type")},usage)
        if not ok:raise HTTPException(409,reason)
        catalog=await codex_admin._rpc("model/list",{"limit":100,"includeHidden":False})
        if body.model not in {m.get("model") for m in catalog.get("data",[])}:
            raise HTTPException(400,"Model unavailable")
        try:return {"answer":await execute(body.model,body.prompt)}
        except asyncio.TimeoutError:raise HTTPException(504,"Worker timeout")
        except Exception:raise HTTPException(502,"Worker failed")
