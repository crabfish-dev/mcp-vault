"""Local-only campaign planning: no credentials, provider calls or creation."""
import re,uuid,json
from .core import VaultError,now
OBJECTIVES={"OUTCOME_AWARENESS","OUTCOME_TRAFFIC","OUTCOME_ENGAGEMENT","OUTCOME_LEADS","OUTCOME_APP_PROMOTION","OUTCOME_SALES"}
def draft(v,credential,account_id,objective,budget_minor,currency):
    if not isinstance(account_id,str) or not re.fullmatch(r"[1-9][0-9]{0,24}",account_id):raise VaultError("invalid_account")
    if objective not in OBJECTIVES or type(budget_minor) is not int or not 1<=budget_minor<=10000000 or not isinstance(currency,str) or not re.fullmatch(r"[A-Z]{3}",currency):raise VaultError("invalid_draft")
    with v.tx() as c:
        s=v.session(c,credential)
        role=c.execute("select * from meta_ads_role where sid=? and page=? and revoked=0 and expires>? and used<max_reads",(s["id"],account_id,now())).fetchone()
        if not role:raise VaultError("policy_denied",403)
        rid=uuid.uuid4().hex
        c.execute("update meta_ads_role set used=used+1 where sid=?",(s["id"],))
        v.audit(c,s["agent"],"local_campaign_plan_created",rid)
        result={"draft_id":rid,"account_id":account_id,"objective":objective,"proposed_daily_budget_minor":budget_minor,"currency":currency,"planned_status":"PAUSED","creation_allowed":False,"provider_mutation":False,"next_checks":["verify account currency and billing","review targeting, placement, creative and copy","confirm legal and advertising policy","separate explicit authorization before any provider creation"]}
        c.execute("insert into campaign_draft values(?,?,?)",(rid,s["id"],json.dumps(result)))
        return result
