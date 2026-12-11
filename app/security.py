"""Encrypted credential persistence; never commit keys or OAuth tokens."""
from __future__ import annotations
import json, os, tempfile, uuid
from pathlib import Path
from cryptography.fernet import Fernet, InvalidToken

def data_dir() -> Path:
    return Path(os.getenv("GATEWAY_DATA_DIR",str(Path.home()/".config"/"chatgpt-oauth-gateway"))).expanduser()

def private_write(path:Path,data:bytes)->None:
    path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    fd,name=tempfile.mkstemp(prefix=".new-",dir=str(path.parent))
    try:
        with os.fdopen(fd,"wb") as out:
            os.fchmod(out.fileno(),0o600)
            out.write(data);out.flush();os.fsync(out.fileno())
        os.replace(name,path)
    finally:
        if os.path.exists(name):os.unlink(name)

def host_id(root:Path|None=None)->str:
    root=root or data_dir();p=root/"host-id"
    if p.exists():
        value=p.read_text().strip()
        if not value.startswith("urn:uuid:"):raise ValueError("Invalid persisted host ID")
        return value
    value="urn:uuid:"+str(uuid.uuid4())
    private_write(p,(value+"\n").encode())
    return value

def cipher(root:Path|None=None)->Fernet:
    root=root or data_dir();p=root/"secret.key"
    if not p.exists():
        if (root/"credentials.enc").exists():raise ValueError("Missing key for existing credentials")
        private_write(p,Fernet.generate_key())
    return Fernet(p.read_bytes().strip())

def read_credentials(root:Path|None=None)->dict|None:
    root=root or data_dir();p=root/"credentials.enc"
    if not p.exists():return None
    try:
        record=json.loads(cipher(root).decrypt(p.read_bytes()))
    except (InvalidToken,ValueError,json.JSONDecodeError) as e:
        raise ValueError("Credential store is invalid or key does not match") from e
    required=("client_id","subject","access_token","refresh_token","id_token","scopes","expires_at")
    if not isinstance(record,dict) or not all(record.get(k) for k in required):
        raise ValueError("Credential store has missing fields")
    return record

def save_credentials(record:dict,root:Path|None=None)->None:
    root=root or data_dir()
    private_write(root/"credentials.enc",cipher(root).encrypt(json.dumps(record,ensure_ascii=False,separators=(",",":")).encode()))

def delete_credentials(root:Path|None=None)->None:
    ((root or data_dir())/"credentials.enc").unlink(missing_ok=True)
