import os
from mcp.server.fastmcp import FastMCP
from .sdk import Client

def main():
    client=Client(os.environ.get("VAULT_URL","http://127.0.0.1:8765"),os.environ["VAULT_SESSION_TOKEN"])
    mcp=FastMCP("MCP Vault")
    @mcp.tool()
    def request_use(secret_ref:str,operation:str="demo.verify")->dict:
        """Request one approved use of a known secret reference; returns request ID, not secret."""
        return client.request(secret_ref,operation)
    @mcp.tool()
    def draft_meta_campaign(account_id:str,objective:str,budget_minor:int,currency:str)->dict:
        """Local plan only; no Meta creation or spend."""
        return client.draft_campaign(account_id,objective,budget_minor,currency)
    @mcp.tool()
    def meta_campaign_summary(resource_id:str)->dict:
        return client.meta_campaign_summary(resource_id)
    @mcp.tool()
    def meta_ads_summary(resource_id:str)->dict:
        return client.meta_ads_summary(resource_id)
    @mcp.tool()
    def instagram_summary(resource_id:str)->dict:
        return client.instagram_summary(resource_id)
    @mcp.tool()
    def meta_page_summary(page_id:str)->dict:
        """Read the follower count of one owner-approved Facebook Page."""
        return client.meta_page(page_id)
    @mcp.tool()
    def cloudflare_zone_summary(zone_id:str)->dict:
        """Read one owner-approved Cloudflare zone; never returns credentials."""
        return client.cloudflare_zone(zone_id)
    @mcp.tool()
    def propose_change(base_sha:str,files:dict[str,str],message:str)->dict:
        """Submit actual file contents within the owner-configured developer role."""
        return client.propose(base_sha,files,message)
    @mcp.tool()
    def execute_use(request_id:str)->dict:
        """Execute the approved request once, returning only the allowlisted result."""
        return client.execute(request_id)
    mcp.run(transport="stdio")
if __name__=="__main__":main()
