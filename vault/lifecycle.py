"""Owner-only local credential retirement; no provider revocation claim."""
import json
from .core import VaultError,identifier,now
PROVIDERS={"github","cloudflare","meta","meta_ads","meta_campaign","instagram"}

def retire(v,owner,provider,ref):
    ref=identifier(ref)
    if provider not in PROVIDERS:raise VaultError("invalid_provider")
    with v.tx() as c:
        v.owner(c,owner)
        table=provider+"_key"
        if not c.execute("select 1 from "+table+" where ref=?",(ref,)).fetchone():raise VaultError("key_missing",404)
        c.execute("insert into retired_key values(?,?,?)",(provider,ref,now()))
        if provider=="github":
            # Invalidate policies and pre-staged publication jobs that use this exact signing reference.
            for row in c.execute("select sid,policy from developer_policy").fetchall():
                if json.loads(row["policy"])["key_ref"]==ref:
                    c.execute("insert or ignore into github_role_revoked values(?)",(row["sid"],))
                    c.execute("update request set status='revoked' where session=? and operation='github.publish' and status in ('pending','approved')",(row["sid"],))
            for row in c.execute("select ref,description from github_job").fetchall():
                if json.loads(row["description"]).get("key_ref")==ref:
                    c.execute("update request set status='revoked' where ref=? and status in ('pending','approved')",(row["ref"],))
                    c.execute("delete from grant_rule where ref=? and operation='github.publish'",(row["ref"],))
        else:c.execute("update "+provider+"_role set revoked=1 where ref=?",(ref,))
        c.execute("delete from "+table+" where ref=?",(ref,))
        recorded=v.safety_audit(c,"credential_retired",detail=provider+":"+ref)
    return {"status":"retired_locally","provider":provider,"ref":ref,"provider_revocation_confirmed":False,"audit_recorded":recorded}
