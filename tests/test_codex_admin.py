import asyncio
from app.codex_admin import CodexAdmin

def test_existing_session_not_replaced(monkeypatch):
    admin=CodexAdmin()
    async def start(): pass
    async def rpc(method,params=None):
        assert method=="account/read"
        return {"account":{"type":"chatgpt","planType":"plus"}}
    monkeypatch.setattr(admin,"_start",start)
    monkeypatch.setattr(admin,"_rpc",rpc)
    assert asyncio.run(admin.call("start"))=={"status":"already_connected"}

def test_api_key_account_cannot_list_models(monkeypatch):
    import pytest
    admin=CodexAdmin()
    async def start(): pass
    async def rpc(method,params=None):
        assert method=="account/read"
        return {"account":{"type":"apiKey"}}
    monkeypatch.setattr(admin,"_start",start)
    monkeypatch.setattr(admin,"_rpc",rpc)
    with pytest.raises(RuntimeError):
        asyncio.run(admin.call("models"))
