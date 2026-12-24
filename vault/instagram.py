"""Read-only Instagram professional account follower summary via Facebook Login Graph API."""
import os,re,uuid
import httpx
from .bounds import bounded_request
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from .core import VaultError,identifier,now

PAGE=re.compile(r"^[1-9][0-9]{0,24}$")
class ProviderOffline(Exception):pass
class ProviderRejected(Exception):pass

def fetch_page(page,token,transport=None):
    if not PAGE.fullmatch(page):raise ProviderRejected()
    try:
        with httpx.Client(base_url="https://graph.facebook.com",follow_redirects=False,trust_env=False,timeout=10,transport=transport) as client:
            r=bounded_request(client,"GET","/v25.0/"+page,params={"fields":"id,followers_count"},headers={"Accept-Encoding":"identity","Authorization":"Bearer "+token,"Accept":"application/json"})
    except httpx.HTTPError:raise ProviderOffline() from None
    if r.status_code!=200:raise ProviderRejected()
    try:
        data=r.json()
        if data.get("error") or data["id"]!=page:raise ValueError()
        followers=data["followers_count"]
        if type(followers) is not int or not 0<=followers<=4294967295:raise ValueError()
    except Exception:raise ProviderRejected() from None
    return {"instagram_account_id":page,"followers_count":followers}

def import_token(v,owner,ref,token):
    v.require_provider_import()
    ref=identifier(ref)
    if not isinstance(token,str) or not re.fullmatch(r"[A-Za-z0-9._~-]{20,4096}",token):raise VaultError("invalid_instagram_token")
    nonce=os.urandom(12)
    with v.tx() as c:
        v.owner(c,owner)
        if c.execute("select 1 from retired_key where provider='instagram' and ref=?",(ref,)).fetchone():raise VaultError("retired_reference",409)
        if c.execute("select 1 from instagram_key where ref=?",(ref,)).fetchone():raise VaultError("reference_exists",409)
        c.execute("insert into instagram_key values(?,?,?)",(ref,nonce,AESGCM(v.key).encrypt(nonce,token.encode(),("instagram-token-v1:"+ref).encode())))
        v.audit(c,"owner","instagram_token_imported",detail=ref)

def grant(v,owner,sid,ref,page,ttl=300,max_reads=5):
    sid=identifier(sid);ref=identifier(ref)
    if not PAGE.fullmatch(page) or type(ttl) is not int or not 1<=ttl<=900 or type(max_reads) is not int or not 1<=max_reads<=20:raise VaultError("invalid_role")
    with v.tx() as c:
        v.owner(c,owner)
        s=c.execute("select * from session where id=? and revoked=0 and expires>?",(sid,now())).fetchone()
        if not s or not c.execute("select 1 from instagram_key where ref=?",(ref,)).fetchone():raise VaultError("scope_missing",404)
        if c.execute("select 1 from instagram_role where sid=?",(sid,)).fetchone():raise VaultError("immutable_role",409)
        c.execute("insert into instagram_role values(?,?,?,?,?,0,0)",(sid,ref,page,min(now()+ttl,s["expires"]),max_reads))
        v.audit(c,"owner","instagram_role_granted",detail=sid)

def revoke(v,owner,sid):
    sid=identifier(sid)
    with v.tx() as c:
        v.owner(c,owner);c.execute("update instagram_role set revoked=1 where sid=?",(sid,))
        recorded=v.safety_audit(c,"instagram_role_revoked",detail=sid)
    return {"status":"revoked","audit_recorded":recorded}

def read(v,credential,page,request_id=None):
    rid=identifier(request_id or uuid.uuid4().hex)
    if not isinstance(page,str) or not PAGE.fullmatch(page):raise VaultError("invalid_page")
    with v.tx() as c:
        s=v.session(c,credential)
        role=c.execute("select * from instagram_role where sid=? and revoked=0 and expires>? and used<max_reads",(s["id"],now())).fetchone()
        if not role or page!=role["page"]:
            v.audit(c,s["agent"],"instagram_denied",rid);outcome="denied"
        elif c.execute("select 1 from instagram_read where id=?",(rid,)).fetchone():
            v.audit(c,s["agent"],"instagram_duplicate",rid);outcome="duplicate"
        else:
            c.execute("insert into instagram_read values(?,?,?,'consumed')",(rid,s["id"],page))
            c.execute("update instagram_role set used=used+1 where sid=?",(s["id"],))
            key=c.execute("select * from instagram_key where ref=?",(role["ref"],)).fetchone()
            v.audit(c,s["agent"],"instagram_read_consumed",rid);outcome="consumed"
    if outcome!="consumed":raise VaultError(outcome,403 if outcome=="denied" else 409)
    # No automatic retry; consumption survives crashes. Revocation after claim does not cancel in-flight read.
    result=None
    try:
        token=AESGCM(v.key).decrypt(key["nonce"],key["ciphertext"],("instagram-token-v1:"+role["ref"]).encode()).decode()
        result=v.executor.instagram(page,token)
        outcome="succeeded"
    except ProviderOffline:outcome="offline"
    except Exception:outcome="failed"
    with v.tx() as c:
        c.execute("update instagram_read set status=? where id=?",(outcome,rid))
        v.audit(c,s["agent"],"instagram_"+outcome,rid)
    return {"request_id":rid,"status":outcome,**({"result":result} if result is not None else {})}
