from fastapi.testclient import TestClient
from app.main import app
from app import compat

def test_compat_gate(monkeypatch):
    monkeypatch.setenv("GATEWAY_API_TOKEN","x"*40)
    monkeypatch.setenv("ENABLE_OSS_COMPAT_API","false")
    client=TestClient(app)
    assert client.get("/v1/models").status_code==401
    assert client.get("/v1/models",headers={"Authorization":"Bearer "+"x"*40}).status_code==409

def test_compat_mock(monkeypatch):
    monkeypatch.setenv("GATEWAY_API_TOKEN","x"*40)
    monkeypatch.setenv("ENABLE_OSS_COMPAT_API","true")
    monkeypatch.setattr(compat,"connection_status",lambda:{"plan_usage":True})
    async def fake(**kwargs):
        return {"model":kwargs["model"],"answer":"test","usage":{"input_tokens":2,"output_tokens":1,"total_tokens":3}}
    monkeypatch.setattr(compat,"generate",fake)
    r=TestClient(app).post("/v1/chat/completions",headers={"Authorization":"Bearer "+"x"*40},json={"model":"test","messages":[{"role":"user","content":"hello"}]})
    assert r.status_code==200
    assert r.json()["choices"][0]["message"]["content"]=="test"
    assert r.json()["usage"]["total_tokens"]==3
