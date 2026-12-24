import os,re
from pathlib import Path
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.exceptions import RequestValidationError
from pydantic import BaseModel, ConfigDict
from .core import Vault, VaultError

class Strict(BaseModel):
    model_config=ConfigDict(extra="forbid")
class Secret(Strict): ref:str; value:str
class Agent(Strict): agent:str
class Session(Strict): agent:str; context:str; ttl:int=3600
class ReadRole(Strict): provider:str;session_id:str;ref:str;resource_id:str;ttl:int=300;max_reads:int=5
class Scope(Strict): session_id:str; ref:str; operation:str
class Decision(Strict): approve:bool
class Proposal(Strict): base_sha:str; files:dict[str,str]; message:str; request_id:str
class Draft(Strict): account_id:str;objective:str;budget_minor:int;currency:str
class MetaRead(Strict): page:str; request_id:str
class CloudflareRead(Strict): zone:str; request_id:str
class Action(Strict): ref:str; operation:str; request_id:str

def create_app(vault):
    app=FastAPI(title="MCP Vault",docs_url=None,redoc_url=None,openapi_url=None)
    def bear(authorization):
        if not authorization or not authorization.startswith("Bearer ") or len(authorization)>256: raise HTTPException(401,"unauthorized")
        return authorization[7:]
    @app.exception_handler(VaultError)
    async def handle(req,exc): return JSONResponse({"error":exc.code},status_code=exc.status)
    @app.exception_handler(RequestValidationError)
    async def invalid(req,exc): return JSONResponse({"error":"invalid_request"},status_code=422)
    from .bounds import bounded_body,RequestBudget
    ingress= RequestBudget()
    safety_ingress=RequestBudget(30)
    app.add_middleware(bounded_body)
    @app.middleware("http")
    async def guard(req:Request,call_next):
        path=req.url.path
        safety=req.method=="POST" and (path=="/owner/stop" or re.fullmatch(r"/owner/sessions/[A-Za-z0-9_.:-]{1,80}/revoke(?:-(?:github|cloudflare|meta|meta_ads|meta_campaign|instagram))?",path))
        # Owner safety controls have independent capacity; fake owner requests
        # may not consume authenticated reserve. Owner digest auth is cheap.
        if not safety and not ingress.allow():return JSONResponse({"error":"rate_limit"},429)
        # No cross-origin calls, DNS rebinding, or cookie authentication.
        host=req.headers.get("host","")
        allowed={"127.0.0.1","localhost","[::1]","testserver"}|set(filter(None,os.getenv("VAULT_ALLOWED_HOSTS","").split(",")))
        if host.split(":")[0] not in allowed and host not in allowed: return JSONResponse({"error":"invalid_host"},400)
        origin=req.headers.get("origin")
        if origin and origin not in (f"http://{host}",f"https://{host}"):return JSONResponse({"error":"invalid_origin"},403)
        if req.url.path.startswith(("/owner/","/agent/")):
            try:
                key=bear(req.headers.get("authorization"))
                with vault.tx() as c:
                    if req.url.path.startswith("/owner/"):vault.owner(c,key)
                    else:vault.session(c,key)
                if safety:
                    if not safety_ingress.allow():return JSONResponse({"error":"rate_limit"},429)
                    req.scope["vault_owner_safety"]=True
            except HTTPException:return JSONResponse({"error":"unauthorized"},401)
            except VaultError as exc:return JSONResponse({"error":exc.code},exc.status)
        resp=await call_next(req)
        resp.headers.update({"Cache-Control":"no-store","X-Content-Type-Options":"nosniff","Referrer-Policy":"no-referrer","X-Frame-Options":"DENY","Content-Security-Policy":"default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'"})
        return resp
    @app.get("/",response_class=HTMLResponse)
    def page():return Path(__file__).with_name("index.html").read_text()
    @app.post("/owner/stop")
    def stop(authorization:str=Header("")):return vault.stop(bear(authorization))
    @app.get("/owner/overview")
    def overview(authorization:str=Header("")):return vault.overview(bear(authorization))
    @app.post("/owner/secrets")
    def secret(body:Secret,authorization:str=Header("")):
        vault.put(bear(authorization),body.ref,body.value);return {"status":"stored"}
    @app.post("/owner/agents")
    def agent(body:Agent,authorization:str=Header("")):
        vault.register(bear(authorization),body.agent);return {"status":"registered"}
    @app.post("/owner/sessions")
    def session(body:Session,authorization:str=Header("")):
        return vault.open_session(bear(authorization),body.agent,body.context,body.ttl)
    @app.post("/owner/read-roles")
    def role(body:ReadRole,authorization:str=Header("")):
        from . import cloudflare,meta,meta_ads,meta_campaign,instagram
        grants={"cloudflare":cloudflare.grant,"meta":meta.grant,"meta_ads":meta_ads.grant,"meta_campaign":meta_campaign.grant,"instagram":instagram.grant}
        if body.provider not in grants:raise VaultError("invalid_provider")
        grants[body.provider](vault,bear(authorization),body.session_id,body.ref,body.resource_id,body.ttl,body.max_reads)
        return {"status":"granted"}
    @app.post("/owner/scopes")
    def scope(body:Scope,authorization:str=Header("")):
        vault.allow(bear(authorization),body.session_id,body.ref,body.operation);return {"status":"allowed"}
    @app.post("/owner/sessions/{sid}/revoke")
    def revoke(sid:str,authorization:str=Header("")):
        return vault.revoke(bear(authorization),sid)
    @app.post("/owner/requests/{rid}/decision")
    def decide(rid:str,body:Decision,authorization:str=Header("")):
        return vault.decide(bear(authorization),rid,body.approve)
    @app.get("/owner/audit/verify")
    def verify(authorization:str=Header("")):return {"valid":vault.verify_audit(bear(authorization))}
    @app.get("/owner/requests/{rid}/content")
    def content(rid:str,authorization:str=Header("")):
        from .proposals import owner_content
        return owner_content(vault,bear(authorization),rid)
    @app.post("/agent/meta_campaign/draft")
    def campaign_draft(body:Draft,authorization:str=Header("")):
        from .campaign_draft import draft
        return draft(vault,bear(authorization),body.account_id,body.objective,body.budget_minor,body.currency)
    @app.post("/agent/meta_campaign/summary")
    def meta_campaign_summary(body:MetaRead,authorization:str=Header("")):
        from .meta_campaign import read
        return read(vault,bear(authorization),body.page,body.request_id)
    @app.post("/owner/sessions/{sid}/revoke-meta_campaign")
    def revoke_meta_campaign(sid:str,authorization:str=Header("")):
        from .meta_campaign import revoke
        return revoke(vault,bear(authorization),sid)
    @app.post("/agent/meta_ads/summary")
    def meta_ads_summary(body:MetaRead,authorization:str=Header("")):
        from .meta_ads import read
        return read(vault,bear(authorization),body.page,body.request_id)
    @app.post("/owner/sessions/{sid}/revoke-meta_ads")
    def revoke_meta_ads(sid:str,authorization:str=Header("")):
        from .meta_ads import revoke
        return revoke(vault,bear(authorization),sid)
    @app.post("/agent/instagram/summary")
    def instagram_summary(body:MetaRead,authorization:str=Header("")):
        from .instagram import read
        return read(vault,bear(authorization),body.page,body.request_id)
    @app.post("/owner/sessions/{sid}/revoke-instagram")
    def revoke_instagram(sid:str,authorization:str=Header("")):
        from .instagram import revoke
        return revoke(vault,bear(authorization),sid)
    @app.post("/agent/meta/page")
    def meta_page(body:MetaRead,authorization:str=Header("")):
        from .meta import read
        return read(vault,bear(authorization),body.page,body.request_id)
    @app.post("/owner/sessions/{sid}/revoke-meta")
    def revoke_meta(sid:str,authorization:str=Header("")):
        from .meta import revoke
        return revoke(vault,bear(authorization),sid)
    @app.post("/agent/cloudflare/zone")
    def cloudflare_zone(body:CloudflareRead,authorization:str=Header("")):
        from .cloudflare import read
        return read(vault,bear(authorization),body.zone,body.request_id)
    @app.post("/owner/sessions/{sid}/revoke-github")
    def revoke_github(sid:str,authorization:str=Header("")):
        return vault.revoke_github_role(bear(authorization),sid)
    @app.post("/owner/sessions/{sid}/revoke-cloudflare")
    def revoke_cloudflare(sid:str,authorization:str=Header("")):
        from .cloudflare import revoke
        return revoke(vault,bear(authorization),sid)
    @app.post("/agent/proposals")
    def proposal(body:Proposal,authorization:str=Header("")):
        from .proposals import propose
        return propose(vault,bear(authorization),body.base_sha,body.files,body.message,body.request_id)
    @app.post("/agent/requests")
    def request(body:Action,authorization:str=Header("")):return vault.request(bear(authorization),body.ref,body.operation,body.request_id)
    @app.post("/agent/requests/{rid}/execute")
    def execute(rid:str,authorization:str=Header("")):return vault.execute(bear(authorization),rid)
    return app
