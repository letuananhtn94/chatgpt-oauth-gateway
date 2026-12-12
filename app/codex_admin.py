"""Admin-only Codex RPC. Never export credentials or invoke paid inference."""
import asyncio
import json
import os
from urllib.parse import urlsplit

class CodexAdmin:
    def __init__(self):
        self.lock = asyncio.Lock()
        self.proc = None
        self.reader = None
        self.pending = {}
        self.seq = 0
        self.login_id = None
        self.login_state = "idle"

    async def _read(self):
        try:
            while line := await self.proc.stdout.readline():
                msg = json.loads(line)
                if "id" in msg and "method" not in msg:
                    future = self.pending.get(msg["id"])
                    if future and not future.done():
                        future.set_result(msg)
                elif msg.get("method") == "account/login/completed":
                    p = msg.get("params", {})
                    if p.get("loginId") == self.login_id:
                        self.login_state = "completed" if p.get("success") else "failed"
                        self.login_id = None
        finally:
            for future in self.pending.values():
                if not future.done():
                    future.set_exception(RuntimeError("Codex stopped"))

    async def _rpc(self, method, params=None):
        self.seq += 1
        ident = self.seq
        future = asyncio.get_running_loop().create_future()
        self.pending[ident] = future
        try:
            self.proc.stdin.write((json.dumps({"id":ident,"method":method,"params":params or {}})+"\n").encode())
            await self.proc.stdin.drain()
            msg = await asyncio.wait_for(future, 30)
            if "error" in msg:
                raise RuntimeError("Codex RPC rejected")
            return msg.get("result", {})
        finally:
            self.pending.pop(ident, None)

    async def _start(self):
        if self.proc and self.proc.returncode is None and self.reader and not self.reader.done():
            return
        env = {k:v for k,v in os.environ.items() if k in ("PATH","HOME","CODEX_HOME","LANG","SSL_CERT_FILE","SSL_CERT_DIR")}
        self.proc = await asyncio.create_subprocess_exec("codex","app-server",stdin=asyncio.subprocess.PIPE,stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.DEVNULL,env=env,limit=2**20)
        self.reader = asyncio.create_task(self._read())
        self.login_id = None
        self.login_state = "idle"
        try:
            await self._rpc("initialize",{"clientInfo":{"name":"gateway_admin","version":"0.13.0"},"capabilities":{"experimentalApi":True}})
            self.proc.stdin.write(b'{"method":"initialized"}\n')
            await self.proc.stdin.drain()
        except Exception:
            self.proc.kill()
            await self.proc.wait()
            raise

    async def call(self, action):
        async with self.lock:
            await self._start()
            if action == "status":
                result = await self._rpc("account/read",{"refreshToken":False})
                account = result.get("account") or {}
                return {"connected":account.get("type")=="chatgpt","account_type":account.get("type"),"plan":account.get("planType"),"login_state":self.login_state}
            if action == "start":
                if self.login_id:
                    raise RuntimeError("Login already pending")
                account = (await self._rpc("account/read",{"refreshToken":False})).get("account") or {}
                if account.get("type")=="chatgpt":
                    return {"status":"already_connected"}
                result = await self._rpc("account/login/start",{"type":"chatgptDeviceCode"})
                url = result.get("verificationUrl","")
                self.login_id = result.get("loginId")
                if urlsplit(url).scheme!="https" or urlsplit(url).netloc!="auth.openai.com" or not self.login_id:
                    raise RuntimeError("Unexpected authorization response")
                self.login_state = "pending"
                return {"status":"pending","verification_url":url,"user_code":result["userCode"]}
            if action == "cancel":
                if self.login_id:
                    await self._rpc("account/login/cancel",{"loginId":self.login_id})
                self.login_id = None
                self.login_state = "cancelled"
                return {"status":self.login_state}
            account = (await self._rpc("account/read",{"refreshToken":False})).get("account") or {}
            if account.get("type")!="chatgpt":
                raise RuntimeError("ChatGPT login required")
            if action == "models":
                result = await self._rpc("model/list",{"limit":100,"includeHidden":False})
                return {"models":[{"id":m.get("id"),"model":m.get("model"),"displayName":m.get("displayName")} for m in result.get("data",[])]}
            if action == "limits":
                result = await self._rpc("account/rateLimits/read")
                return {k:result.get(k) for k in ("ordinaryUsageAllowed","rateLimits","rateLimitsByLimitId")}
            if action == "logout":
                await self._rpc("account/logout")
                return {"status":"logged_out"}
            raise ValueError("Unknown action")

codex_admin = CodexAdmin()
