"""Official OSS SIWC loopback OAuth, signed ID-token validation and token renewal."""
from __future__ import annotations
import base64,hashlib,secrets,time,urllib.parse
from typing import Any
import httpx,jwt

ISSUER="https://auth.openai.com"
AUTH_URL=ISSUER+"/api/accounts/authorize"
TOKEN_URL=ISSUER+"/api/accounts/oauth/token"
RESOURCE="https://api.openai.com/v1"
SCOPES="openid profile email offline_access resource.invoke chatgpt.tokens.use.direct"
REQUIRED_SCOPE="chatgpt.tokens.use.direct"

def pkce()->tuple[str,str]:
    verifier=secrets.token_urlsafe(64)
    challenge=base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).decode().rstrip("=")
    return verifier,challenge

def authorize_url(*,host:str,redirect:str,state:str,nonce:str,challenge:str,saved:dict|None=None)->str:
    params={"response_type":"code","client_id":saved["client_id"] if saved else "dynamic_agent_client",
      "redirect_uri":redirect,"scope":SCOPES,"resource":RESOURCE,"state":state,"nonce":nonce,
      "code_challenge":challenge,"code_challenge_method":"S256","ext_agent_host_id":host}
    if not saved:params["agent_name_hint"]="ChatGPT OAuth Gateway"
    elif saved.get("email"):params["login_hint"]=saved["email"]
    return AUTH_URL+"?"+urllib.parse.urlencode(params)

def validate_id_token(raw:str,client_id:str,nonce:str)->dict[str,Any]:
    with httpx.Client(timeout=12,follow_redirects=False,trust_env=False) as client:
        response=client.get(ISSUER+"/.well-known/openid-configuration")
        response.raise_for_status()
        discovery=response.json()
    url=str(discovery.get("jwks_uri",""))
    parsed=urllib.parse.urlsplit(url)
    if parsed.scheme!="https" or parsed.netloc!="auth.openai.com":raise ValueError("Untrusted OIDC JWKS URL")
    jwks=jwt.PyJWKClient(url,timeout=12,lifespan=300)
    key=jwks.get_signing_key_from_jwt(raw)
    claims=jwt.decode(raw,key.key,algorithms=["RS256"],audience=client_id,issuer=ISSUER,options={"require":["exp","iat","sub","nonce"]})
    if not secrets.compare_digest(str(claims.get("nonce","")),nonce):raise ValueError("OIDC nonce mismatch")
    return claims

def exchange_code(*,client_id:str,code:str,verifier:str,redirect:str)->dict:
    with httpx.Client(timeout=25,follow_redirects=False,trust_env=False) as client:
        r=client.post(TOKEN_URL,data={"grant_type":"authorization_code","client_id":client_id,
            "code":code,"code_verifier":verifier,"redirect_uri":redirect,"resource":RESOURCE})
        r.raise_for_status()
        return r.json()

def build_record(*,tokens:dict,client_id:str,nonce:str,previous:dict|None=None)->dict:
    if not client_id.startswith("oaiapp_"):raise ValueError("OpenAI did not issue a valid app client ID")
    claims=validate_id_token(tokens["id_token"],client_id,nonce)
    if previous and (previous["client_id"]!=client_id or previous["subject"]!=claims["sub"]):
        raise ValueError("A different OpenAI identity was returned")
    return {"client_id":client_id,"subject":claims["sub"],"email":claims.get("email",""),
        "issuer":ISSUER,"access_token":tokens["access_token"],"refresh_token":tokens["refresh_token"],
        "id_token":tokens["id_token"],"scopes":str(tokens.get("scope","")).split(),
        "expires_at":int(time.time())+int(tokens.get("expires_in",3600))}

def refresh(record:dict)->dict:
    with httpx.Client(timeout=25,follow_redirects=False,trust_env=False) as client:
        r=client.post(TOKEN_URL,data={"grant_type":"refresh_token","client_id":record["client_id"],
            "refresh_token":record["refresh_token"],"resource":RESOURCE})
        r.raise_for_status()
        t=r.json()
    updated=dict(record)
    updated["access_token"]=t["access_token"]
    updated["refresh_token"]=t.get("refresh_token") or record["refresh_token"]
    updated["expires_at"]=int(time.time())+int(t.get("expires_in",3600))
    if t.get("scope"):updated["scopes"]=str(t["scope"]).split()
    if REQUIRED_SCOPE not in updated["scopes"]:raise PermissionError("Plan permission no longer granted")
    return updated

def revoke(record:dict)->bool:
    with httpx.Client(timeout=20,follow_redirects=False,trust_env=False) as client:
        r=client.get(ISSUER+"/.well-known/openid-configuration");r.raise_for_status()
        url=str(r.json().get("revocation_endpoint",""))
        parsed=urllib.parse.urlsplit(url)
        if parsed.scheme!="https" or parsed.netloc!="auth.openai.com":return False
        r=client.post(url,data={"token":record["refresh_token"],"token_type_hint":"refresh_token",
                                "client_id":record["client_id"]})
        return r.status_code==200
