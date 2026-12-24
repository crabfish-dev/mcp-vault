"""Real local stdio MCP -> loopback HTTP -> broker; upstream provider mocked."""
import asyncio
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx
import uvicorn
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from vault.api import create_app
from vault.cloudflare import import_token, grant, revoke, fetch_zone
from vault.core import Vault
from vault.executor import LocalExecutor

ZONE = '1' * 32
FAKE_TOKEN = 'SYNTHETIC_TEST_ONLY_TOKEN'

class LocalAcceptance(unittest.TestCase):
    def test_local_mcp_read_and_independent_revocation(self):
        with tempfile.TemporaryDirectory() as d:
            v = Vault(d, 'dev-file', executor=LocalExecutor())
            owner = v.bootstrap()
            v.register(owner, 'acceptance-agent')
            s = v.open_session(owner, 'acceptance-agent', 'acceptance', ttl=120)
            v.put(owner, 'fake', 'SYNTHETIC_DEMO_FIXTURE')
            v.allow(owner, s['session_id'], 'fake', 'demo.verify')
            import_token(v, owner, 'cf', FAKE_TOKEN)
            grant(v, owner, s['session_id'], 'cf', ZONE, ttl=120, max_reads=3)
            calls = []
            def upstream(zone, token):
                def handler(request):
                    calls.append(request.method)
                    self.assertEqual(str(request.url), 'https://api.cloudflare.com/client/v4/zones/' + ZONE)
                    self.assertEqual(request.headers['Authorization'], 'Bearer ' + FAKE_TOKEN)
                    return httpx.Response(200, json={'success': True, 'result': {'id': ZONE, 'status': 'pending', 'paused': False, 'account': {'name': FAKE_TOKEN}}})
                return fetch_zone(zone, token, httpx.MockTransport(handler))
            with socket.socket() as sock:
                sock.bind(('127.0.0.1', 0)); port = sock.getsockname()[1]
                url = f'http://127.0.0.1:{port}'
                sock.listen()
                server = uvicorn.Server(uvicorn.Config(create_app(v), log_level='error', access_log=False))
                with patch('vault.cloudflare.fetch_zone', side_effect=upstream):
                    runner = threading.Thread(target=server.run, kwargs={'sockets': [sock]}, daemon=True)
                    runner.start()
                    try:
                        deadline = time.monotonic() + 10
                        while not server.started and time.monotonic() < deadline:
                            time.sleep(.02)
                        self.assertTrue(server.started)
                        async def run():
                            cfg = StdioServerParameters(command=sys.executable,args=['-m','vault.mcp_server'],env={**os.environ,'VAULT_URL':url,'VAULT_SESSION_TOKEN':s['session_token']})
                            async with stdio_client(cfg) as (read,write):
                                async with ClientSession(read,write) as client:
                                    await client.initialize()
                                    async def call(name,args):
                                        response = await client.call_tool(name,args)
                                        self.assertFalse(response.isError)
                                        self.assertNotIn(FAKE_TOKEN,str(response))
                                        return json.loads(response.content[0].text)
                                    first = await call('cloudflare_zone_summary',{'zone_id':ZONE})
                                    self.assertEqual(first['status'],'succeeded')
                                    self.assertEqual(first['result'],{'zone_id':ZONE,'status':'pending','paused':False})
                                    other = await call('cloudflare_zone_summary',{'zone_id':'2'*32})
                                    self.assertEqual(other['status'],'rejected')
                                    # Agent cannot authorize itself via owner HTTP route.
                                    with httpx.Client(base_url=url,trust_env=False) as h:
                                        denied=h.post('/owner/sessions/'+s['session_id']+'/revoke-cloudflare',headers={'Authorization':'Bearer '+s['session_token']})
                                        self.assertEqual(denied.status_code,401)
                                        stopped=h.post('/owner/sessions/'+s['session_id']+'/revoke-cloudflare',headers={'Authorization':'Bearer '+owner})
                                        self.assertEqual(stopped.status_code,200)
                                    self.assertEqual((await call('cloudflare_zone_summary',{'zone_id':ZONE}))['status'],'rejected')
                                    self.assertEqual(calls,['GET'])
                                    self.assertEqual(v.overview(owner)['cloudflare_roles'][0]['revoked'],1)
                                    req=await call('request_use',{'secret_ref':'fake'})
                                    v.decide(owner,req['request_id'],True)
                                    self.assertEqual((await call('execute_use',{'request_id':req['request_id']}))['result']['verified'],True)
                                    v.revoke(owner,s['session_id'])
                                    self.assertEqual((await call('request_use',{'secret_ref':'fake'}))['status'],'rejected')
                                    self.assertTrue(v.verify_audit(owner))
                        asyncio.run(run())
                    finally:
                        server.should_exit=True
                        runner.join(timeout=10)
                        self.assertFalse(runner.is_alive())
            self.assertNotIn(FAKE_TOKEN.encode(),Path(v.db).read_bytes())
