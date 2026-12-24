"""Read-only Meta Ads campaign aggregate. No advertising writes."""
import os,re,uuid
import httpx
from .bounds import bounded_request
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from .core import VaultError,identifier,now

PAGE=re.compile(r"^[1-9][0-9]{0,24}:[1-9][0-9]{0,24}$")
class ProviderOffline(Exception):pass
class ProviderRejected(Exception):pass

def fetch_page(page,token,transport=None):
    if not PAGE.fullmatch(page):raise ProviderRejected()
    account,campaign=page.split(":")
    try:
        with httpx.Client(base_url="https://graph.facebook.com",follow_redirects=False,trust_env=False,timeout=10,transport=transport) as client:
            r=bounded_request(client,"GET","/v25.0/"+campaign+"/insights",params={"fields":"account_id,campaign_id,account_currency,spend,impressions,clicks","level":"campaign","date_preset":"last_7d","limit":"1"},headers={"Accept-Encoding":"identity","Authorization":"Bearer "+token,"Accept":"application/json"})
    except httpx.HTTPError:raise ProviderOffline() from None
    if r.status_code!=200:raise ProviderRejected()
    try:
        data=r.json()
        if data.get("error") or not isinstance(data["data"],list) or len(data["data"])!=1 or data.get("paging",{}).get("next"):raise ValueError()
        row=data["data"][0]
        if row["account_id"]!=account or row["campaign_id"]!=campaign:raise ValueError()
        currency=row["account_currency"]
        if not isinstance(currency,str) or not re.fullmatch(r"[A-Z]{3}",currency):raise ValueError()
        spend=row["spend"]
        if not isinstance(spend,str) or not re.fullmatch(r"[0-9]{1,15}(?:\.[0-9]{1,6})?",spend):raise ValueError()
        def count(value):
            if not isinstance(value,str) or not re.fullmatch(r"[0-9]{1,18}",value):raise ValueError()
            return int(value)
        impressions=count(row["impressions"]);clicks=count(row["clicks"])
    except Exception:raise ProviderRejected() from None
    return {"account_id":account,"campaign_id":campaign,"date_preset":"last_7d","currency":currency,"spend":spend,"impressions":impressions,"clicks":clicks}

def import_token(v,owner,ref,token):
    v.require_provider_import()
    ref=identifier(ref)
    if not isinstance(token,str) or not re.fullmatch(r"[A-Za-z0-9._~-]{20,4096}",token):raise VaultError("invalid_meta_campaign_token")
    nonce=os.urandom(12)
    with v.tx() as c:
        v.owner(c,owner)
        if c.execute("select 1 from retired_key where provider='meta_campaign' and ref=?",(ref,)).fetchone():raise VaultError("retired_reference",409)
        if c.execute("select 1 from meta_campaign_key where ref=?",(ref,)).fetchone():raise VaultError("reference_exists",409)
        c.execute("insert into meta_campaign_key values(?,?,?)",(ref,nonce,AESGCM(v.key).encrypt(nonce,token.encode(),("meta_campaign-token-v1:"+ref).encode())))
        v.audit(c,"owner","meta_campaign_token_imported",detail=ref)

def grant(v,owner,sid,ref,page,ttl=300,max_reads=5):
    sid=identifier(sid);ref=identifier(ref)
    if not PAGE.fullmatch(page) or type(ttl) is not int or not 1<=ttl<=900 or type(max_reads) is not int or not 1<=max_reads<=20:raise VaultError("invalid_role")
    with v.tx() as c:
        v.owner(c,owner)
        s=c.execute("select * from session where id=? and revoked=0 and expires>?",(sid,now())).fetchone()
        if not s or not c.execute("select 1 from meta_campaign_key where ref=?",(ref,)).fetchone():raise VaultError("scope_missing",404)
        if c.execute("select 1 from meta_campaign_role where sid=?",(sid,)).fetchone():raise VaultError("immutable_role",409)
        c.execute("insert into meta_campaign_role values(?,?,?,?,?,0,0)",(sid,ref,page,min(now()+ttl,s["expires"]),max_reads))
        v.audit(c,"owner","meta_campaign_role_granted",detail=sid)

def revoke(v,owner,sid):
    sid=identifier(sid)
    with v.tx() as c:
        v.owner(c,owner);c.execute("update meta_campaign_role set revoked=1 where sid=?",(sid,))
        recorded=v.safety_audit(c,"meta_campaign_role_revoked",detail=sid)
    return {"status":"revoked","audit_recorded":recorded}

def read(v,credential,page,request_id=None):
    rid=identifier(request_id or uuid.uuid4().hex)
    if not isinstance(page,str) or not PAGE.fullmatch(page):raise VaultError("invalid_page")
    with v.tx() as c:
        s=v.session(c,credential)
        role=c.execute("select * from meta_campaign_role where sid=? and revoked=0 and expires>? and used<max_reads",(s["id"],now())).fetchone()
        if not role or page!=role["page"]:
            v.audit(c,s["agent"],"meta_campaign_denied",rid);outcome="denied"
        elif c.execute("select 1 from meta_campaign_read where id=?",(rid,)).fetchone():
            v.audit(c,s["agent"],"meta_campaign_duplicate",rid);outcome="duplicate"
        else:
            c.execute("insert into meta_campaign_read values(?,?,?,'consumed')",(rid,s["id"],page))
            c.execute("update meta_campaign_role set used=used+1 where sid=?",(s["id"],))
            key=c.execute("select * from meta_campaign_key where ref=?",(role["ref"],)).fetchone()
            v.audit(c,s["agent"],"meta_campaign_read_consumed",rid);outcome="consumed"
    if outcome!="consumed":raise VaultError(outcome,403 if outcome=="denied" else 409)
    # No automatic retry; consumption survives crashes. Revocation after claim does not cancel in-flight read.
    result=None
    try:
        token=AESGCM(v.key).decrypt(key["nonce"],key["ciphertext"],("meta_campaign-token-v1:"+role["ref"]).encode()).decode()
        result=v.executor.campaign(page,token)
        outcome="succeeded"
    except ProviderOffline:outcome="offline"
    except Exception:outcome="failed"
    with v.tx() as c:
        c.execute("update meta_campaign_read set status=? where id=?",(outcome,rid))
        v.audit(c,s["agent"],"meta_campaign_"+outcome,rid)
    return {"request_id":rid,"status":outcome,**({"result":result} if result is not None else {})}
