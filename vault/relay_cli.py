import argparse, json, os,time
from pathlib import Path
import uvicorn
from .relay import Mailbox,create_relay,generate_pair
from .relay_client import Device,RelayClient
from .core import Vault
from mcp.server.fastmcp import FastMCP

def read_private(path):
    p=Path(path)
    if p.stat().st_mode & 0o077:raise RuntimeError("config must be private (0600)")
    return json.loads(p.read_text())
def write_private(path,value):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,"w") as f:json.dump(value,f)
def main():
    p=argparse.ArgumentParser();s=p.add_subparsers(dest="cmd",required=True)
    pair=s.add_parser("pair");pair.add_argument("--prefix",required=True)
    for name in ("provision","revoke","serve"):
        q=s.add_parser(name);q.add_argument("--db",required=True)
        if name=="provision":q.add_argument("--config",required=True)
        if name=="revoke":q.add_argument("--pair",required=True)
        if name=="serve":
            q.add_argument("--host",default="127.0.0.1");q.add_argument("--port",type=int,default=8770)
            q.add_argument("--tls-cert");q.add_argument("--tls-key")
    for name in ("device","mcp"):
        q=s.add_parser(name);q.add_argument("--config",required=True);q.add_argument("--url",required=True)
        if name=="device":q.add_argument("--vault",required=True);q.add_argument("--session-config",required=True);q.add_argument("--key-provider",choices=["macos-keychain","dev-file","macos-disposable-keychain"],default="macos-keychain")
    a=p.parse_args()
    if a.cmd=="pair":
        k=generate_pair();common={x:k[x] for x in ("pair","request_key","response_key")}
        write_private(a.prefix+"-relay.json",{x:k[x] for x in ("pair","client_token","device_token")})
        write_private(a.prefix+"-device.json",{**common,"device_token":k["device_token"]})
        write_private(a.prefix+"-client.json",{**common,"client_token":k["client_token"]})
        print("Pair configuration files created privately.")
    elif a.cmd=="provision":Mailbox(a.db).provision(**read_private(a.config))
    elif a.cmd=="revoke":Mailbox(a.db).revoke(a.pair)
    elif a.cmd=="serve":
        if a.host not in ("127.0.0.1","localhost") and not(a.tls_cert and a.tls_key):p.error("TLS required")
        uvicorn.run(create_relay(Mailbox(a.db)),host=a.host,port=a.port,ssl_certfile=a.tls_cert,ssl_keyfile=a.tls_key,access_log=False,limit_concurrency=32,timeout_keep_alive=5)
    elif a.cmd=="device":
        dev=Device(a.url,**read_private(a.config),vault=Vault(a.vault,a.key_provider),session_token=read_private(a.session_config)["session_token"])
        while True:
            try:dev.poll()
            except Exception:pass # transient network issue, no action retry beyond durable receipts
            time.sleep(1)
    else:
        client=RelayClient(a.url,**read_private(a.config))
        mcp=FastMCP("MCP Vault Relay")
        @mcp.tool()
        def request_use(secret_ref:str,operation:str="demo.verify")->dict:return client.rpc("request",ref=secret_ref,operation=operation)
        @mcp.tool()
        def request_status(request_id:str)->dict:return client.rpc("status",request_id=request_id)
        @mcp.tool()
        def draft_meta_campaign(account_id:str,objective:str,budget_minor:int,currency:str)->dict:return client.rpc("draft_campaign",account_id=account_id,objective=objective,budget_minor=budget_minor,currency=currency)
        @mcp.tool()
        def meta_campaign_summary(resource_id:str)->dict:return client.rpc("meta_campaign",resource_id=resource_id)
        @mcp.tool()
        def meta_ads_summary(resource_id:str)->dict:return client.rpc("meta_ads",resource_id=resource_id)
        @mcp.tool()
        def instagram_summary(resource_id:str)->dict:return client.rpc("instagram",resource_id=resource_id)
        @mcp.tool()
        def meta_page_summary(page_id:str)->dict:return client.rpc("meta_page",page_id=page_id)
        @mcp.tool()
        def queue_meta_page_summary(page_id:str)->dict:return client.submit_receipt("meta_page",page_id=page_id)
        @mcp.tool()
        def queue_execute(request_id:str)->dict:return client.submit_receipt("execute",request_id=request_id)
        @mcp.tool()
        def relay_receipt_status(relay_id:str,expires:int)->dict:return client.check_receipt(relay_id,expires)
        @mcp.tool()
        def cloudflare_zone_summary(zone_id:str)->dict:return client.rpc("cloudflare_zone",zone_id=zone_id)
        @mcp.tool()
        def propose_change(base_sha:str,files:dict[str,str],message:str)->dict:return client.rpc("propose",base_sha=base_sha,files=files,message=message)
        @mcp.tool()
        def execute_use(request_id:str)->dict:return client.rpc("execute",request_id=request_id)
        mcp.run(transport="stdio")
if __name__=="__main__":main()
