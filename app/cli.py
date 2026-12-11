"""Complete OSS OAuth locally on the computer that opens the browser."""
from __future__ import annotations
import argparse,http.server,secrets,time,urllib.parse,webbrowser
from .oauth import authorize_url,build_record,exchange_code,pkce,REQUIRED_SCOPE
from .security import data_dir,host_id,read_credentials,save_credentials

class Callback(http.server.BaseHTTPRequestHandler):
    result:dict|None=None
    def do_GET(self)->None:
        parsed=urllib.parse.urlsplit(self.path)
        if parsed.path!="/auth/callback":self.send_error(404);return
        vals=urllib.parse.parse_qs(parsed.query)
        self.__class__.result={k:v[0] for k,v in vals.items() if v}
        self.send_response(200)
        self.send_header("Content-Type","text/html; charset=utf-8")
        self.send_header("Cache-Control","no-store")
        self.end_headers()
        self.wfile.write(b"<!doctype html><title>OAuth callback</title><p>Return to the terminal to finish sign-in.</p>")
    def log_message(self,*args)->None:pass

def login()->None:
    root=data_dir();prior=read_credentials(root);Callback.result=None
    state=secrets.token_urlsafe(32);nonce=secrets.token_urlsafe(32)
    verifier,challenge=pkce()
    server=http.server.HTTPServer(("127.0.0.1",0),Callback);server.timeout=3
    uri=f"http://127.0.0.1:{server.server_port}/auth/callback"
    url=authorize_url(host=host_id(root),redirect=uri,state=state,nonce=nonce,challenge=challenge,saved=prior)
    print("Opening ChatGPT authorization in your local browser.")
    if not webbrowser.open(url):
        print("Open URL privately; do not share a URL containing login hints:\n"+url)
    deadline=time.monotonic()+300
    try:
        while not Callback.result and time.monotonic()<deadline:server.handle_request()
    finally:server.server_close()
    result=Callback.result
    if not result:raise RuntimeError("OAuth callback timed out")
    if not secrets.compare_digest(result.get("state",""),state):raise RuntimeError("OAuth state mismatch")
    if result.get("error"):raise RuntimeError("Authorization not granted")
    code=result.get("code","");issued=result.get("client_id","")
    client_id=prior["client_id"] if prior else issued
    if not code or not client_id or (prior and issued and issued!=prior["client_id"]):
        raise RuntimeError("Invalid callback or missing issued client ID")
    tokens=exchange_code(client_id=client_id,code=code,verifier=verifier,redirect=uri)
    record=build_record(tokens=tokens,client_id=client_id,nonce=nonce,previous=prior)
    save_credentials(record,root)
    print("Identity verified and encrypted credentials saved: "+str(root))
    print("Plan usage granted: "+str(REQUIRED_SCOPE in record["scopes"]))

def main()->None:
    p=argparse.ArgumentParser();p.add_argument("command",choices=["login","host-id","status"]);args=p.parse_args()
    if args.command=="login":login()
    elif args.command=="host-id":print(host_id())
    else:
        row=read_credentials()
        print("Connected:",bool(row))
        if row:print("Plan usage:",REQUIRED_SCOPE in row["scopes"])

if __name__=="__main__":main()
