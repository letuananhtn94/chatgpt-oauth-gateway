"""Pure local tests: do not contact a live OpenAI account."""
from fastapi.testclient import TestClient
from app.oauth import REQUIRED_SCOPE,authorize_url,pkce
from app.security import host_id,read_credentials,save_credentials
from app.main import app
import pytest

def test_host_id_is_stable(tmp_path):
    assert host_id(tmp_path)==host_id(tmp_path)
    assert host_id(tmp_path).startswith("urn:uuid:")

def test_encrypted_storage(tmp_path):
    row={"client_id":"oaiapp_test","subject":"account","access_token":"hidden-access",
        "refresh_token":"hidden-refresh","id_token":"hidden-id","scopes":[REQUIRED_SCOPE],"expires_at":123}
    save_credentials(row,tmp_path)
    assert read_credentials(tmp_path)==row
    assert b"hidden-access" not in (tmp_path/"credentials.enc").read_bytes()
    assert (tmp_path/"credentials.enc").stat().st_mode & 0o077==0
    assert (tmp_path/"secret.key").stat().st_mode & 0o077==0

def test_missing_key_fails_closed(tmp_path):
    row={"client_id":"x","subject":"x","access_token":"x","refresh_token":"x",
        "id_token":"x","scopes":[REQUIRED_SCOPE],"expires_at":1}
    save_credentials(row,tmp_path)
    (tmp_path/"secret.key").unlink()
    with pytest.raises(ValueError):read_credentials(tmp_path)

def test_auth_parameters():
    verifier,challenge=pkce()
    url=authorize_url(host="urn:uuid:0000",redirect="http://127.0.0.1:1455/auth/callback",
        state="state",nonce="nonce",challenge=challenge)
    assert len(verifier)>40
    assert "dynamic_agent_client" in url
    assert "chatgpt.tokens.use.direct" in url
    assert "code_challenge_method=S256" in url

def test_anonymous_service_is_rejected(tmp_path,monkeypatch):
    monkeypatch.setenv("GATEWAY_DATA_DIR",str(tmp_path))
    client=TestClient(app)
    assert client.get("/health").status_code==200
    assert client.get("/api/status").status_code==401
    assert client.post("/api/generate",json={"model":"demo","prompt":"hello"}).status_code==401
    assert client.get("/v1/chat/completions").status_code==404

def test_browser_origin_and_cookie(tmp_path,monkeypatch):
    monkeypatch.setenv("GATEWAY_DATA_DIR",str(tmp_path))
    monkeypatch.setenv("PUBLIC_ORIGIN","https://gateway.example.com")
    monkeypatch.setenv("GATEWAY_ADMIN_PASSWORD","long-random-password-for-testing")
    client=TestClient(app,base_url="https://gateway.example.com")
    assert client.post("/admin/login",json={"password":"long-random-password-for-testing"},
        headers={"Origin":"https://evil.example.com"}).status_code==403
    r=client.post("/admin/login",json={"password":"long-random-password-for-testing"},
        headers={"Origin":"https://gateway.example.com"})
    assert r.status_code==200
    assert "httponly" in r.headers["set-cookie"].lower()
    assert "secure" in r.headers["set-cookie"].lower()
    assert client.get("/admin/api/status").status_code==200
    assert client.post("/admin/api/disconnect",headers={"Origin":"https://evil.example.com"}).status_code==403


def test_inference_requires_response_completed(monkeypatch):
    import asyncio
    from app import inference
    async def fake_access():return "fake-oauth-bearer"
    async def fake_models():return [{"slug":"test-model","display_name":"Test"}]
    class FakeResponse:
        status_code=200
        async def aiter_lines(self):
            yield 'data: {"type":"response.output_text.delta","delta":"partial"}'
    class Stream:
        async def __aenter__(self):return FakeResponse()
        async def __aexit__(self,*args):return None
    class Client:
        def __init__(self,**kwargs):pass
        async def __aenter__(self):return self
        async def __aexit__(self,*args):return None
        def stream(self,method,url,*,headers,json):
            assert method=="POST" and url=="https://api.openai.com/v1/responses"
            assert json["store"] is False and json["stream"] is True
            assert headers["Authorization"]=="Bearer fake-oauth-bearer"
            return Stream()
    monkeypatch.setattr(inference,"access_token",fake_access)
    monkeypatch.setattr(inference,"fetch_models",fake_models)
    monkeypatch.setattr(inference.httpx,"AsyncClient",Client)
    with pytest.raises(RuntimeError,match="response.completed"):
        asyncio.run(inference.generate(model="test-model",prompt="Test"))
