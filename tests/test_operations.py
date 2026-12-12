from app import operations

def test_key_lifecycle(tmp_path,monkeypatch):
    monkeypatch.setenv("GATEWAY_DATA_DIR",str(tmp_path))
    key=operations.create_key()
    assert operations.valid_key(key["token"])
    assert "token" not in operations.keys()[0]
    assert not operations.valid_key("invalid")
    operations.revoke_key(key["id"])
    assert not operations.valid_key(key["token"])

def test_metrics(tmp_path,monkeypatch):
    monkeypatch.setenv("GATEWAY_DATA_DIR",str(tmp_path))
    operations.record("test-model",2)
    operations.record("test-model",4)
    result=operations.dashboard()
    assert result["successful_native_requests"]==2
    assert result["average_seconds"]==3
    assert result["external_native_inference"] is False
