"""Limited non-streaming compatibility; never routes to native Codex."""
import os
import time
import secrets
from typing import Literal
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field, ConfigDict
from .inference import connection_status, fetch_models, generate

router=APIRouter(prefix="/v1")

def gate():
    if os.getenv("ENABLE_OSS_COMPAT_API")!="true" or not connection_status().get("plan_usage"):
        raise HTTPException(409,"Independent OSS plan authorization and explicit enablement required")

class Message(BaseModel):
    model_config=ConfigDict(extra="forbid")
    role:Literal["system","user","assistant"]
    content:str=Field(min_length=1,max_length=8000)

class ChatRequest(BaseModel):
    model_config=ConfigDict(extra="forbid")
    model:str=Field(min_length=1,max_length=200)
    messages:list[Message]=Field(min_length=1,max_length=12)
    stream:Literal[False]=False

@router.get("/models")
async def models():
    gate()
    try:rows=await fetch_models()
    except PermissionError:raise HTTPException(409,"Plan authorization required")
    except Exception:raise HTTPException(502,"Catalog unavailable")
    return {"object":"list","data":[{"id":m["slug"],"object":"model","created":0,"owned_by":"openai"} for m in rows]}

@router.post("/chat/completions")
async def chat(body:ChatRequest):
    gate()
    import json
    prompt=json.dumps([m.model_dump() for m in body.messages],ensure_ascii=False)
    if len(prompt)>16000:raise HTTPException(400,"Context too long")
    try:r=await generate(model=body.model,prompt=prompt)
    except PermissionError:raise HTTPException(409,"Plan authorization required")
    except ValueError:raise HTTPException(400,"Invalid model or context")
    except RuntimeError as e:
        if "rate limit" in str(e).lower() or "plan limit" in str(e).lower():raise HTTPException(429,"Plan limit reached")
        raise HTTPException(502,"Inference failed")
    except Exception:raise HTTPException(502,"Inference unavailable")
    result={"id":"chatcmpl-"+secrets.token_hex(16),"object":"chat.completion","created":int(time.time()),"model":r["model"],"choices":[{"index":0,"message":{"role":"assistant","content":r["answer"]},"finish_reason":"stop"}]}
    usage=r.get("usage")
    if isinstance(usage,dict) and all(isinstance(usage.get(k),int) for k in ("input_tokens","output_tokens","total_tokens")):
        result["usage"]={"prompt_tokens":usage["input_tokens"],"completion_tokens":usage["output_tokens"],"total_tokens":usage["total_tokens"]}
    return result
