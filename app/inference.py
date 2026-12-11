"""OAuth-only model discovery and completed Responses API inference."""
from __future__ import annotations
import asyncio,json,time
from collections import deque
from typing import Any
import httpx
from .oauth import REQUIRED_SCOPE,refresh
from .security import read_credentials,save_credentials

API="https://api.openai.com/v1"
REFRESH_LOCK=asyncio.Lock()
HISTORY:deque[dict]=deque(maxlen=100)
MAX_STREAM_BYTES=2_000_000

def log(action:str,status:str)->None:
    HISTORY.appendleft({"at":int(time.time()),"action":action,"status":status})

def connection_status()->dict:
    try:row=read_credentials()
    except ValueError:return {"connected":False,"status":"invalid_credentials","plan_usage":False}
    if not row:return {"connected":False,"status":"disconnected","plan_usage":False}
    granted=REQUIRED_SCOPE in row["scopes"]
    return {"connected":True,"status":"connected" if granted else "plan_usage_not_granted",
        "plan_usage":granted,"email":row.get("email",""),"expires_at":row.get("expires_at"),
        "client_registered":bool(row.get("client_id")),
        "usage_url":"https://chatgpt.com/#settings/Usage"}

async def access_token()->str:
    async with REFRESH_LOCK:
        row=read_credentials()
        if not row or REQUIRED_SCOPE not in row["scopes"]:
            raise PermissionError("ChatGPT plan usage OAuth has not been granted")
        if int(row["expires_at"])<=int(time.time())+240:
            try:row=await asyncio.to_thread(refresh,row)
            except (httpx.HTTPError,ValueError,PermissionError) as e:
                log("token-refresh","failed")
                raise PermissionError("Unable to refresh OAuth session") from e
            save_credentials(row);log("token-refresh","ok")
        return str(row["access_token"])

async def fetch_models()->list[dict[str,str]]:
    token=await access_token()
    async with httpx.AsyncClient(timeout=25,follow_redirects=False,trust_env=False) as client:
        r=await client.get(API+"/models",headers={"Authorization":"Bearer "+token})
    if r.status_code==429:raise RuntimeError("ChatGPT plan rate limit reached")
    if r.status_code>=400:raise RuntimeError("Model catalog unavailable (HTTP "+str(r.status_code)+")")
    data=r.json().get("models",[])
    return [{"slug":x["slug"],"display_name":x.get("display_name") or x["slug"]}
        for x in data if isinstance(x,dict) and x.get("visibility")=="list" and isinstance(x.get("slug"),str)][:200]

async def generate(*,model:str,prompt:str,max_output_tokens:int=900)->dict[str,Any]:
    if not model or len(model)>200 or not prompt or len(prompt)>16000:raise ValueError("Invalid model or prompt")
    if not 1<=max_output_tokens<=1500:raise ValueError("Invalid output limit")
    token=await access_token()
    catalog=await fetch_models()
    if model not in {x["slug"] for x in catalog}:raise ValueError("Model not available for connected account")
    body={"model":model,"input":[{"role":"user","content":prompt}],
          "store":False,"stream":True,"max_output_tokens":max_output_tokens}
    chunks=[];count=0;completed=None
    async with httpx.AsyncClient(timeout=httpx.Timeout(120,connect=15),follow_redirects=False,trust_env=False) as client:
        async with client.stream("POST",API+"/responses",
            headers={"Authorization":"Bearer "+token,"Content-Type":"application/json"},json=body) as r:
            if r.status_code==429:
                log("inference","rate_limited")
                raise RuntimeError("ChatGPT plan limit reached; no paid fallback")
            if r.status_code>=400:
                log("inference","rejected")
                raise RuntimeError("OpenAI inference rejected (HTTP "+str(r.status_code)+")")
            async for line in r.aiter_lines():
                count+=len(line)
                if count>MAX_STREAM_BYTES:raise RuntimeError("Response size limit exceeded")
                if not line.startswith("data: "):continue
                payload=line[6:]
                if payload=="[DONE]":continue
                try:event=json.loads(payload)
                except ValueError as e:raise RuntimeError("Invalid stream event") from e
                typ=event.get("type")
                if typ=="response.output_text.delta":chunks.append(str(event.get("delta","")))
                elif typ=="response.completed":completed=event.get("response",{})
                elif typ in ("response.failed","response.incomplete","error"):
                    log("inference","failed")
                    raise RuntimeError("Inference did not complete")
    if completed is None:
        log("inference","incomplete")
        raise RuntimeError("Stream ended without response.completed")
    log("inference","ok")
    return {"model":model,"answer":"".join(chunks),"usage":completed.get("usage"),"status":"completed"}
