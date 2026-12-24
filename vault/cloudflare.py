"""Owner-bound read-only Cloudflare zone summary. No generic API proxy."""
import json, os, re, uuid
import httpx
from .bounds import bounded_request
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from .core import VaultError,identifier,now

ZONE=re.compile(r"^[0-9a-f]{32}$")
STATUS={"active","pending","initializing","moved","deleted","deactivated","read only"}
class ProviderOffline(Exception):pass
class ProviderRejected(Exception):pass

def fetch_zone(zone,token,transport=None):
    if not ZONE.fullmatch(zone):raise ProviderRejected()
    try:
        with httpx.Client(base_url="https://api.cloudflare.com",follow_redirects=False,trust_env=False,timeout=10,transport=transport) as client:
            r=bounded_request(client,"GET","/client/v4/zones/"+zone,headers={"Accept-Encoding":"identity","Authorization":"Bearer "+token,"Accept":"application/json"})
    except httpx.HTTPError:raise ProviderOffline() from None
    if r.status_code!=200:raise ProviderRejected()
    try:
        data=r.json()
        if data["success"] is not True or data["result"]["id"]!=zone:raise ValueError()
        status=data["result"]["status"]
        if status not in STATUS:raise ValueError()
        paused=data["result"].get("paused")
        if "paused" in data["result"] and type(paused) is not bool:raise ValueError()
        # Omitted field is unknown, never infer that proxying is enabled.
    except Exception:raise ProviderRejected() from None
    # Return only deterministic validated fields, never arbitrary provider strings.
    return {"zone_id":zone,"status":status,"paused":paused}

def import_token(v,owner,ref,token):
    v.require_provider_import()
    ref=identifier(ref)
    if not isinstance(token,str) or not re.fullmatch(r"[A-Za-z0-9_-]{20,200}",token):raise VaultError("invalid_cloudflare_token")
    nonce=os.urandom(12)
    with v.tx() as c:
        v.owner(c,owner)
        if c.execute("select 1 from retired_key where provider='cloudflare' and ref=?",(ref,)).fetchone():raise VaultError("retired_reference",409)
        if c.execute("select 1 from cloudflare_key where ref=?",(ref,)).fetchone():raise VaultError("reference_exists",409)
        c.execute("insert into cloudflare_key values(?,?,?)",(ref,nonce,AESGCM(v.key).encrypt(nonce,token.encode(),("cloudflare-token-v1:"+ref).encode())))
        v.audit(c,"owner","cloudflare_token_imported",detail=ref)

def grant(v,owner,sid,ref,zone,ttl=300,max_reads=5):
    sid=identifier(sid);ref=identifier(ref)
    if not ZONE.fullmatch(zone) or type(ttl) is not int or not 1<=ttl<=900 or type(max_reads) is not int or not 1<=max_reads<=20:raise VaultError("invalid_role")
    with v.tx() as c:
        v.owner(c,owner)
        s=c.execute("select * from session where id=? and revoked=0 and expires>?",(sid,now())).fetchone()
        if not s or not c.execute("select 1 from cloudflare_key where ref=?",(ref,)).fetchone():raise VaultError("scope_missing",404)
        if c.execute("select 1 from cloudflare_role where sid=?",(sid,)).fetchone():raise VaultError("immutable_role",409)
        c.execute("insert into cloudflare_role values(?,?,?,?,?,0,0)",(sid,ref,zone,min(now()+ttl,s["expires"]),max_reads))
        v.audit(c,"owner","cloudflare_role_granted",detail=sid)

def revoke(v,owner,sid):
    sid=identifier(sid)
    with v.tx() as c:
        v.owner(c,owner);c.execute("update cloudflare_role set revoked=1 where sid=?",(sid,))
        recorded=v.safety_audit(c,"cloudflare_role_revoked",detail=sid)
    return {"status":"revoked","audit_recorded":recorded}

def read(v,credential,zone,request_id=None):
    rid=identifier(request_id or uuid.uuid4().hex)
    if not isinstance(zone,str) or not ZONE.fullmatch(zone):raise VaultError("invalid_zone")
    with v.tx() as c:
        s=v.session(c,credential)
        role=c.execute("select * from cloudflare_role where sid=? and revoked=0 and expires>? and used<max_reads",(s["id"],now())).fetchone()
        if not role or zone!=role["zone"]:
            v.audit(c,s["agent"],"cloudflare_denied",rid);outcome="denied"
        elif c.execute("select 1 from cloudflare_read where id=?",(rid,)).fetchone():
            v.audit(c,s["agent"],"cloudflare_duplicate",rid);outcome="duplicate"
        else:
            c.execute("insert into cloudflare_read values(?,?,?,'consumed')",(rid,s["id"],zone))
            c.execute("update cloudflare_role set used=used+1 where sid=?",(s["id"],))
            key=c.execute("select * from cloudflare_key where ref=?",(role["ref"],)).fetchone()
            v.audit(c,s["agent"],"cloudflare_read_consumed",rid);outcome="consumed"
    if outcome!="consumed":raise VaultError(outcome,403 if outcome=="denied" else 409)
    # No automatic retry; consumption survives crashes. Revocation after claim does not cancel in-flight read.
    result=None
    try:
        token=AESGCM(v.key).decrypt(key["nonce"],key["ciphertext"],("cloudflare-token-v1:"+role["ref"]).encode()).decode()
        result=v.executor.zone(zone,token)
        outcome="succeeded"
    except ProviderOffline:outcome="offline"
    except Exception:outcome="failed"
    with v.tx() as c:
        c.execute("update cloudflare_read set status=? where id=?",(outcome,rid))
        v.audit(c,s["agent"],"cloudflare_"+outcome,rid)
    return {"request_id":rid,"status":outcome,**({"result":result} if result is not None else {})}
