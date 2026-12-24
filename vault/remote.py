"""Authenticated stateless Streamable HTTP MCP (custom pre-issued bearer, not OAuth)."""
from contextvars import ContextVar
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from starlette.responses import JSONResponse
from .core import VaultError
import uuid

credential=ContextVar("credential")
def create_remote(vault,allowed_hosts=None,allowed_origins=None):
    mcp=FastMCP("MCP Vault Remote",stateless_http=True,json_response=True,
                transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=True,allowed_hosts=allowed_hosts or ["127.0.0.1:*","localhost:*"],allowed_origins=allowed_origins or []))
    def safe(fn,*args):
        try:return fn(credential.get(),*args)
        except VaultError as e:return {"status":"rejected","code":e.code}
    @mcp.tool()
    def request_use(secret_ref:str,operation:str="demo.verify")->dict:
        """Request a single use of an owner-staged credential or publication job."""
        return safe(vault.request,secret_ref,operation,uuid.uuid4().hex)
    @mcp.tool()
    def draft_meta_campaign(account_id:str,objective:str,budget_minor:int,currency:str)->dict:
        """Build a local, non-executable campaign plan. Never creates or spends in Meta."""
        from .campaign_draft import draft
        return safe(lambda key:draft(vault,key,account_id,objective,budget_minor,currency))
    @mcp.tool()
    def meta_campaign_summary(resource_id:str)->dict:
        from .meta_campaign import read
        return safe(lambda key:read(vault,key,resource_id))
    @mcp.tool()
    def meta_ads_summary(resource_id:str)->dict:
        from .meta_ads import read
        return safe(lambda key:read(vault,key,resource_id))
    @mcp.tool()
    def instagram_summary(resource_id:str)->dict:
        from .instagram import read
        return safe(lambda key:read(vault,key,resource_id))
    @mcp.tool()
    def meta_page_summary(page_id:str)->dict:
        from .meta import read
        return safe(lambda key:read(vault,key,page_id))
    @mcp.tool()
    def cloudflare_zone_summary(zone_id:str)->dict:
        from .cloudflare import read
        return safe(lambda key:read(vault,key,zone_id))
    @mcp.tool()
    def propose_change(base_sha:str,files:dict[str,str],message:str)->dict:
        from .proposals import propose
        return safe(lambda key:propose(vault,key,base_sha,files,message,uuid.uuid4().hex))
    @mcp.tool()
    def execute_use(request_id:str)->dict:
        """Execute an approved action once, without returning raw credentials."""
        return safe(vault.execute,request_id)
    app=mcp.streamable_http_app()
    from .bounds import bounded_body,RequestBudget
    ingress=RequestBudget()
    body_app=bounded_body(app)
    async def wrapped(scope,receive,send):
        if scope["type"]!="http":return await app(scope,receive,send)
        if not ingress.allow():return await JSONResponse({"error":"rate_limit"},429)(scope,receive,send)
        headers=dict(scope.get("headers",[]))
        auth=headers.get(b"authorization",b"")
        if not auth.startswith(b"Bearer ") or len(auth)>256:
            return await JSONResponse({"error":"unauthorized"},401,headers={"WWW-Authenticate":"Bearer"})(scope,receive,send)
        try:
            key=auth[7:].decode("ascii")
            with vault.tx() as c:vault.session(c,key)
        except (VaultError,UnicodeError):
            return await JSONResponse({"error":"unauthorized"},401,headers={"WWW-Authenticate":"Bearer"})(scope,receive,send)
        marker=credential.set(key)
        try:return await body_app(scope,receive,send)
        finally:credential.reset(marker)
    return wrapped
