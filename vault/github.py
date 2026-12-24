"""GitHub App connector: owner-staged, exact branch and parent, create-only publication."""
import re, time, json, base64
from datetime import datetime, timezone
import httpx
from .bounds import bounded_request
import jwt
from urllib.parse import quote

SHA = re.compile(r"^[a-f0-9]{40}$")
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$")
BRANCH = re.compile(r"^mcp-vault/[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
def validate(job):
    if set(job)!={"app_id","installation_id","key_ref","owner","repo","base_branch","base_sha","branch","files","message","create_pr"}:raise ValueError()
    for k in ("app_id","installation_id"):
        if type(job[k]) is not int or job[k]<1:raise ValueError()
    for k in ("owner","repo","base_branch"):
        if not isinstance(job[k],str) or not NAME.fullmatch(job[k]) or job[k].endswith("."):raise ValueError()
    if not BRANCH.fullmatch(job["branch"]) or not SHA.fullmatch(job["base_sha"]):raise ValueError()
    if job["branch"]==job["base_branch"] or not isinstance(job["create_pr"],bool):raise ValueError()
    if not NAME.fullmatch(job["key_ref"]):raise ValueError()
    if not isinstance(job["message"],str) or not 1<=len(job["message"])<=200:raise ValueError()
    files=job["files"]
    if not isinstance(files,dict) or not 1<=len(files)<=50:raise ValueError()
    for path,content in files.items():
        # No dotfiles, workflow changes, hidden paths, traversal or symlinks.
        if len(path)>200 or not all(NAME.fullmatch(piece) and not piece.startswith(".") and not piece.endswith(".") for piece in path.split("/")):raise ValueError()
        if not isinstance(content,str) or len(content.encode())>100000:raise ValueError()
    if sum(len(s.encode()) for s in files.values())>500000:raise ValueError()
    # Heuristic only; human must review exact contents privately.
    for value in [job["message"],*files.values()]:
        if re.search(r"-----BEGIN [A-Z ]*PRIVATE KEY-----|(?:gh[pousr]_|github_pat_|ghs_)[A-Za-z0-9_]{15,}|AKIA[A-Z0-9]{16}",value):raise ValueError()
    return job

def describe(job):
    validate(job)
    import hashlib
    return {"key_ref":job["key_ref"],"app_id":job["app_id"],"installation_id":job["installation_id"],"repo":job["owner"]+"/"+job["repo"],"base_branch":job["base_branch"],"base_sha":job["base_sha"],"branch":job["branch"],"message":job["message"],"create_pr":job["create_pr"],"files":[{"path":p,"sha256":hashlib.sha256(c.encode()).hexdigest()} for p,c in sorted(job["files"].items())]}

class PublicationUncertain(Exception):pass

def publish(job,private_key,transport=None):
    validate(job)
    now=int(time.time())
    assertion=jwt.encode({"iat":now-30,"exp":now+540,"iss":str(job["app_id"])},private_key,algorithm="RS256")
    prefix="/repos/"+job["owner"]+"/"+job["repo"]
    api="https://api.github.com"
    with httpx.Client(base_url=api,transport=transport,follow_redirects=False,trust_env=False,timeout=15) as c:
        def call(method,path,credential,payload=None,expected=(200,201)):
            r=bounded_request(c,method,path,headers={"Accept-Encoding":"identity","Authorization":"Bearer "+credential,"Accept":"application/vnd.github+json","X-GitHub-Api-Version":"2022-11-28"},json=payload)
            if r.status_code not in expected:raise ValueError("github_rejected")
            return r.json() if r.content else {}
        perms={"contents":"write"}
        if job["create_pr"]:perms["pull_requests"]="write"
        issued=call("POST","/app/installations/"+str(job["installation_id"])+"/access_tokens",assertion,{"repositories":[job["repo"]],"permissions":perms})
        tok=issued["token"]
        revoked=False
        try:
            repos=issued.get("repositories")
            if not isinstance(repos,list) or len(repos)!=1 or repos[0].get("full_name","").lower()!=(job["owner"]+"/"+job["repo"]).lower():raise ValueError("scope_unverified")
            granted=issued.get("permissions")
            if not isinstance(granted,dict) or any(granted.get(k)!=v for k,v in perms.items()) or any(k not in perms and not(k=="metadata" and v=="read") for k,v in granted.items()):raise ValueError("permissions_unverified")
            expiry=datetime.fromisoformat(issued["expires_at"].replace("Z","+00:00")).timestamp()
            if not now<expiry<=now+3700:raise ValueError("expiry_unverified")
            meta=call("GET",prefix,tok)
            if meta["full_name"].lower()!=(job["owner"]+"/"+job["repo"]).lower() or meta["default_branch"]==job["branch"]:raise ValueError()
            base=call("GET",prefix+"/git/ref/heads/"+quote(job["base_branch"],safe=""),tok)["object"]["sha"]
            if base!=job["base_sha"]:raise ValueError("stale_base")
            parent=call("GET",prefix+"/git/commits/"+base,tok)
            tree_sha=parent["tree"]["sha"]
            if not SHA.fullmatch(tree_sha):raise ValueError()
            tree=call("POST",prefix+"/git/trees",tok,{"base_tree":tree_sha,"tree":[{"path":p,"mode":"100644","type":"blob","content":v} for p,v in sorted(job["files"].items())]})["sha"]
            if not SHA.fullmatch(tree):raise ValueError()
            commit=call("POST",prefix+"/git/commits",tok,{"message":job["message"],"tree":tree,"parents":[base]})["sha"]
            if not SHA.fullmatch(commit):raise ValueError()
            # Recheck immediately before mutation. GitHub create-ref is create-only, no force/update path.
            if call("GET",prefix+"/git/ref/heads/"+quote(job["base_branch"],safe=""),tok)["object"]["sha"]!=base:raise ValueError("stale_base")
            try:
                ref=call("POST",prefix+"/git/refs",tok,{"ref":"refs/heads/"+job["branch"],"sha":commit})
                if ref.get("ref")!="refs/heads/"+job["branch"] or ref.get("object",{}).get("sha")!=commit:raise ValueError()
            except Exception:raise PublicationUncertain("reconcile_branch") from None
            result={"commit":commit,"branch":job["branch"],"repo":job["owner"]+"/"+job["repo"],"pr_number":None}
            if job["create_pr"]:
                try:
                    pr=call("POST",prefix+"/pulls",tok,{"title":job["message"],"head":job["branch"],"base":job["base_branch"]})
                    number=pr["number"]
                    if type(number) is not int or number<1:raise ValueError()
                    result["pr_number"]=number
                except Exception: result["pr_status"]="unconfirmed"
        finally:
            try:call("DELETE","/installation/token",tok,expected=(204,));revoked=True
            except Exception:pass
        result["token_revoked"]=revoked
        return result
