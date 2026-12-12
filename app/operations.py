import hashlib
import os
import secrets
import sqlite3
import time
from pathlib import Path
from contextlib import contextmanager

@contextmanager
def db():
    path=Path(os.getenv("GATEWAY_DATA_DIR","/data"))/"operations.sqlite3"
    fd=os.open(path,os.O_CREAT|os.O_RDWR,0o600)
    os.close(fd)
    conn=sqlite3.connect(path,timeout=5)
    try:
        conn.executescript("CREATE TABLE IF NOT EXISTS keys(id TEXT PRIMARY KEY, digest TEXT NOT NULL, created INTEGER NOT NULL); CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, created INTEGER, model TEXT, seconds REAL); CREATE TABLE IF NOT EXISTS settings(name TEXT PRIMARY KEY,value TEXT NOT NULL);")
        yield conn
        conn.commit()
    finally:
        conn.close()

def create_key():
    token=secrets.token_urlsafe(32)
    key_id=secrets.token_hex(8)
    with db() as c:
        c.execute("INSERT INTO keys VALUES(?,?,?)",(key_id,hashlib.sha256(token.encode()).hexdigest(),int(time.time())))
    return {"id":key_id,"token":token,"scope":"status:read"}

def keys():
    with db() as c:
        return [{"id":i,"created":t,"scope":"status:read"} for i,t in c.execute("SELECT id,created FROM keys ORDER BY created DESC")]

def revoke_key(key_id):
    with db() as c:c.execute("DELETE FROM keys WHERE id=?",(key_id,))

def valid_key(token):
    if not token or len(token)>128:return False
    with db() as c:return c.execute("SELECT 1 FROM keys WHERE digest=?",(hashlib.sha256(token.encode()).hexdigest(),)).fetchone() is not None

def record(model,seconds):
    with db() as c:
        c.execute("INSERT INTO events(created,model,seconds) VALUES(?,?,?)",(int(time.time()),model,seconds))
        c.execute("DELETE FROM events WHERE id NOT IN (SELECT id FROM events ORDER BY id DESC LIMIT 1000)")

def dashboard():
    with db() as c:
        count,avg=c.execute("SELECT count(*),avg(seconds) FROM events").fetchone()
        return {"successful_native_requests":count,"average_seconds":round(avg or 0,2),"retention":1000,"external_native_inference":False}

def default_model():
    with db() as c:
        row=c.execute("SELECT value FROM settings WHERE name='default_model'").fetchone()
        return row[0] if row else ""

def set_default_model(model):
    if not isinstance(model,str) or not 1<=len(model)<=200:raise ValueError("Invalid model")
    with db() as c:
        c.execute("INSERT OR REPLACE INTO settings VALUES('default_model',?)",(model,))

def chat_table(c):
    c.execute("CREATE TABLE IF NOT EXISTS chats(id TEXT PRIMARY KEY,title TEXT NOT NULL,updated INTEGER NOT NULL,messages TEXT NOT NULL)")

def list_chats():
    with db() as c:
        chat_table(c)
        return [{"id":i,"title":t,"updated":u} for i,t,u in c.execute("SELECT id,title,updated FROM chats ORDER BY updated DESC")]

def save_chat(chat_id,title,messages):
    import json
    payload=json.dumps(messages,ensure_ascii=False)
    if len(payload)>250000:raise ValueError("History too large")
    with db() as c:
        chat_table(c)
        c.execute("BEGIN IMMEDIATE")
        if not c.execute("SELECT 1 FROM chats WHERE id=?",(chat_id,)).fetchone() and c.execute("SELECT count(*) FROM chats").fetchone()[0]>=100:
            raise ValueError("Conversation limit reached")
        c.execute("INSERT OR REPLACE INTO chats VALUES(?,?,?,?)",(chat_id,title,int(time.time()),payload))

def read_chat(chat_id):
    import json
    with db() as c:
        chat_table(c)
        row=c.execute("SELECT title,messages FROM chats WHERE id=?",(chat_id,)).fetchone()
        if row is None:raise LookupError("Conversation not found")
        return {"id":chat_id,"title":row[0],"messages":json.loads(row[1])}

def delete_chat(chat_id):
    with db() as c:
        chat_table(c)
        c.execute("DELETE FROM chats WHERE id=?",(chat_id,))
