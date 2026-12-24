from vault.executor import LocalExecutor
import asyncio, json, os, socket, subprocess, sys, tempfile, time, unittest
import httpx
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from vault.core import Vault

class MCPIntegration(unittest.TestCase):
    def test_stdio_through_http(self):
        with tempfile.TemporaryDirectory() as d:
            v=Vault(d,key_provider="dev-file",executor=LocalExecutor()); o=v.bootstrap(); v.put(o,"fake-ref","FAKE_MCP_SECRET")
            v.register(o,"demo-agent"); s=v.open_session(o,"demo-agent","test-conversation")
            v.allow(o,s["session_id"],"fake-ref","demo.verify")
            with socket.socket() as sock:
                sock.bind(("127.0.0.1",0)); port=sock.getsockname()[1]
            url=f"http://127.0.0.1:{port}"
            proc=subprocess.Popen([sys.executable,"-m","vault.cli","--directory",d,"--key-provider","dev-file","serve","--port",str(port)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            try:
                for _ in range(100):
                    try:
                        if httpx.get(url,timeout=.1,trust_env=False).status_code==200:break
                    except httpx.HTTPError:pass
                    time.sleep(.05)
                else:self.fail("HTTP listener not ready")
                async def run():
                    params=StdioServerParameters(command=sys.executable,args=["-m","vault.mcp_server"],env={**os.environ,"VAULT_URL":url,"VAULT_SESSION_TOKEN":s["session_token"]})
                    async with stdio_client(params) as (read,write):
                        async with ClientSession(read,write) as client:
                            await client.initialize()
                            self.assertEqual({t.name for t in (await client.list_tools()).tools},{"request_use","execute_use","propose_change","cloudflare_zone_summary","meta_page_summary","meta_ads_summary","meta_campaign_summary","instagram_summary","draft_meta_campaign"})
                            result=await client.call_tool("request_use",{"secret_ref":"fake-ref"})
                            self.assertFalse(result.isError)
                            rid=json.loads(result.content[0].text)["request_id"]
                            before=await client.call_tool("execute_use",{"request_id":rid})
                            self.assertEqual(json.loads(before.content[0].text)["status"],"rejected")
                            v.decide(o,rid,True)
                            after=await client.call_tool("execute_use",{"request_id":rid})
                            self.assertEqual(json.loads(after.content[0].text)["result"]["verified"],True)
                            self.assertNotIn("FAKE_MCP_SECRET",str(after))
                            replay=await client.call_tool("execute_use",{"request_id":rid})
                            self.assertEqual(json.loads(replay.content[0].text)["status"],"rejected")
                asyncio.run(run())
            finally:
                proc.terminate();proc.wait(timeout=10)
