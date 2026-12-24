from vault.executor import LocalExecutor
import unittest, tempfile, json
from datetime import datetime, timezone, timedelta
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
import httpx
from vault.core import Vault, VaultError
from vault.github import publish,validate
from vault.remote import create_remote
from starlette.testclient import TestClient
A="a"*40;B="b"*40;C="c"*40
class GitHubTests(unittest.TestCase):
    def setUp(self):
        key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        pem=key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()).decode()
        self.job=dict(app_id=12,installation_id=34,key_ref="app-key",owner="fake-org",repo="sample",base_branch="main",base_sha=A,branch="mcp-vault/demo",files={"README.md":"test"},message="Synthetic change",create_pr=True)
        self.pem=pem.encode();self.calls=[]
    def transport(self, stale=False,redirect=False,broad=False,uncertain=False):
        def handler(req):
            self.calls.append((req.method,req.url.path,json.loads(req.content) if req.content else None))
            p=req.url.path
            assert req.url.host=="api.github.com"
            if p.endswith("/access_tokens"):
                return httpx.Response(201,json={"token":"SYNTHETIC_TOKEN","repositories":[{"full_name":"fake-org/sample"}]+([{"full_name":"fake-org/other"}] if broad else []),"permissions":{"contents":"write","pull_requests":"write"},"expires_at":(datetime.now(timezone.utc)+timedelta(minutes=59)).isoformat()})
            if p=="/installation/token":return httpx.Response(204)
            if redirect:return httpx.Response(302,headers={"location":"https://evil.invalid"},json={"token":"SYNTHETIC_TOKEN"})
            if p=="/repos/fake-org/sample":return httpx.Response(200,json={"full_name":"fake-org/sample","default_branch":"main"})
            if "/git/ref/heads/" in p:return httpx.Response(200,json={"object":{"sha":B if stale else A}})
            if p.endswith("/git/commits/"+A):return httpx.Response(200,json={"tree":{"sha":B}})
            if p.endswith("/git/trees"):return httpx.Response(201,json={"sha":B})
            if p.endswith("/git/commits"):return httpx.Response(201,json={"sha":C})
            if p.endswith("/git/refs"):return httpx.Response(503 if uncertain else 201,json={"ref":"refs/heads/mcp-vault/demo","object":{"sha":C}})
            if p.endswith("/pulls"):return httpx.Response(201,json={"number":1,"secret":"SYNTHETIC_TOKEN"})
            raise AssertionError(p)
        return httpx.MockTransport(handler)
    def test_publish(self):
        r=publish(self.job,self.pem,self.transport())
        self.assertEqual(r["commit"],C)
        self.assertEqual(r["pr_number"],1)
        self.assertNotIn("SYNTHETIC_TOKEN",str(r))
        self.assertEqual(self.calls[0][2]["repositories"],["sample"])
        self.assertIn(("POST","/repos/fake-org/sample/git/refs",{"ref":"refs/heads/mcp-vault/demo","sha":C}),self.calls)
        self.assertEqual(self.calls[-1][0],"DELETE")
        self.assertFalse(any(m=="PATCH" for m,p,d in self.calls))
    def test_stale_redirect(self):
        for mode in ("stale","redirect"):
            self.calls=[]
            with self.assertRaises(ValueError):publish(self.job,self.pem,self.transport(**{mode:True}))
            self.assertFalse(any(p.endswith("/git/refs") for m,p,d in self.calls))
            self.assertEqual(self.calls[-1][0],"DELETE")
    def test_scope_validation(self):
        for overrides in ({"branch":"main"},{"repo":"../bad"},{"owner":"bad/url"},{"files":{".github/workflows/run.yml":"bad"}},{"base_sha":"bad"}):
            with self.assertRaises(ValueError):validate({**self.job,**overrides})
    def test_broker(self):
        with tempfile.TemporaryDirectory() as d:
            v=Vault(d,key_provider="dev-file",executor=LocalExecutor()); o=v.bootstrap();v.import_github_key(o,"app-key",self.pem);v.put_github_job(o,"job",self.job)
            v.register(o,"agent");s=v.open_session(o,"agent","project",purpose="github.publish");t=s["session_token"]
            v.allow(o,s["session_id"],"job","github.publish")
            v.request(t,"job","github.publish","r1")
            with self.assertRaises(VaultError):v.execute(t,"r1")
            v.decide(o,"r1",True)
            with patch("vault.github.publish",side_effect=lambda job,pem:publish(job,pem,self.transport())):
                r=v.execute(t,"r1")
            self.assertEqual(r["result"]["commit"],C)
            with self.assertRaises(VaultError):v.execute(t,"r1")
            self.assertNotIn("PRIVATE KEY",json.dumps(v.overview(o)))
            with self.assertRaises(VaultError):v.request(t,"job","github.publish","fresh-id")
    def test_key_and_session_isolation(self):
        with tempfile.TemporaryDirectory() as d:
            from pathlib import Path
            from vault.api import create_app
            v=Vault(d,key_provider="dev-file",executor=LocalExecutor());o=v.bootstrap();v.import_github_key(o,"app-key",self.pem);v.put_github_job(o,"job",self.job)
            self.assertNotIn(self.pem,Path(v.db).read_bytes())
            v.register(o,"demo");s=v.open_session(o,"demo","demo")
            with self.assertRaises(VaultError):v.allow(o,s["session_id"],"job","github.publish")
            with TestClient(create_app(v)) as c:
                self.assertEqual(c.post("/owner/github-jobs",headers={"Authorization":"Bearer "+o},json={"ref":"x","job":self.job}).status_code,404)
            with self.assertRaises(ValueError):validate({**self.job,"files":{"file.txt":self.pem.decode()}})
    def test_token_scope_and_uncertain(self):
        from vault.github import PublicationUncertain
        with self.assertRaises(ValueError):publish(self.job,self.pem,self.transport(broad=True))
        self.assertEqual(self.calls[-1][0],"DELETE")
        self.assertFalse(any(p.endswith("/git/refs") for m,p,d in self.calls))
        with self.assertRaises(PublicationUncertain):publish(self.job,self.pem,self.transport(uncertain=True))
    def test_remote_auth(self):
        with tempfile.TemporaryDirectory() as d:
            v=Vault(d,key_provider="dev-file",executor=LocalExecutor());o=v.bootstrap();v.put(o,"fake","SYNTHETIC");v.register(o,"agent");s=v.open_session(o,"agent","ctx");v.allow(o,s["session_id"],"fake","demo.verify")
            with TestClient(create_remote(v,["testserver"])) as http:
                self.assertEqual(http.post("/mcp",json={}).status_code,401)
                h={"Authorization":"Bearer "+s["session_token"],"Accept":"application/json, text/event-stream","Content-Type":"application/json"}
                r=http.post("/mcp",headers=h,json={"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1"}}})
                self.assertEqual(r.status_code,200,r.text)
                self.assertIn("serverInfo",r.text)
                r=http.post("/mcp",headers=h,json={"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}})
                self.assertEqual(r.status_code,200,r.text)
                self.assertIn("request_use",r.text)
                r=http.post("/mcp",headers=h,json={"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"request_use","arguments":{"secret_ref":"fake"}}})
                self.assertEqual(r.status_code,200,r.text)
                rid=json.loads(r.json()["result"]["content"][0]["text"])["request_id"]
                v.decide(o,rid,True)
                r=http.post("/mcp",headers=h,json={"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"execute_use","arguments":{"request_id":rid}}})
                self.assertEqual(json.loads(r.json()["result"]["content"][0]["text"])["result"]["verified"],True,r.text)
                v.revoke(o,s["session_id"])
                self.assertEqual(http.post("/mcp",headers=h,json={}).status_code,401)
