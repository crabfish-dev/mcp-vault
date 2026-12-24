from vault.executor import LocalExecutor
import unittest,tempfile,json,time
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from vault.core import Vault,VaultError
from vault.proposals import configure,propose,owner_content
from vault.remote import create_remote
from starlette.testclient import TestClient
A="a"*40; B="b"*40
class ProposalTests(unittest.TestCase):
    def setUp(self):
        self.d=tempfile.TemporaryDirectory();self.v=Vault(self.d.name,key_provider="dev-file",executor=LocalExecutor());self.o=self.v.bootstrap()
        pem=rsa.generate_private_key(public_exponent=65537,key_size=2048).private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
        self.v.import_github_key(self.o,"test-key",pem)
        self.v.register(self.o,"developer")
        self.policy=dict(app_id=12,installation_id=34,key_ref="test-key",owner="fake-org",repo="sample",base_branch="main",base_sha=A,branch_prefix="mcp-vault/dev-",paths=["README.md","src/app.py"],auto=False,create_pr=True,max_changes=2)
    def tearDown(self):self.d.cleanup()
    def session(self,auto=False):
        s=self.v.open_session(self.o,"developer","context",ttl=600,purpose="github.publish")
        configure(self.v,self.o,s["session_id"],{**self.policy,"auto":auto})
        return s
    def test_manual_and_exact_review(self):
        t=self.session()["session_token"]
        r=propose(self.v,t,A,{"src/app.py":"print('hello')"},"add demo","r1")
        self.assertEqual(r["status"],"pending")
        self.assertEqual(owner_content(self.v,self.o,"r1")["files"],{"src/app.py":"print('hello')"})
        with self.assertRaises(VaultError):owner_content(self.v,t,"r1")
        with self.assertRaises(VaultError):self.v.execute(t,"r1")
        self.v.decide(self.o,"r1",True)
        with patch("vault.github.publish",return_value={"commit":B,"pr_number":3,"token_revoked":True}) as p:
            self.assertEqual(self.v.execute(t,"r1")["result"]["pr_number"],3)
            self.assertEqual(p.call_args.args[0]["files"],{"src/app.py":"print('hello')"})
        with self.assertRaises(VaultError):self.v.execute(t,"r1")
    def test_auto_mcp(self):
        s=self.session(True);t=s["session_token"]
        h={"Authorization":"Bearer "+t,"Accept":"application/json, text/event-stream","Content-Type":"application/json"}
        with TestClient(create_remote(self.v,["testserver"])) as c:
            def call(name,args,id):
                r=c.post("/mcp",headers=h,json={"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":name,"arguments":args}})
                self.assertEqual(r.status_code,200,r.text)
                return json.loads(r.json()["result"]["content"][0]["text"])
            r=call("propose_change",{"base_sha":A,"files":{"README.md":"hello"},"message":"demo"},1)
            self.assertEqual(r["status"],"approved")
            self.assertTrue(r["branch"].startswith("mcp-vault/dev-"))
            from test_github import GitHubTests
            from vault.github import publish
            fixture=GitHubTests();fixture.setUp()
            # Existing mocked GitHub REST fixture verifies token scope, create-only ref and PR.
            def provider(job,pem):
                original=job["branch"]
                # Substitute only fake provider fixture's expected path/ref metadata.
                transport=fixture.transport()
                import httpx
                def handler(req):
                    if req.url.path.endswith("/git/refs"):
                        body=json.loads(req.content)
                        self.assertEqual(body["ref"],"refs/heads/"+original)
                        self.assertEqual(req.url.path,"/repos/fake-org/sample/git/refs")
                        return httpx.Response(201,json={"ref":body["ref"],"object":{"sha":"c"*40}})
                    return transport.handle_request(req)
                return publish(job,pem,httpx.MockTransport(handler))
            with patch("vault.github.publish",side_effect=provider) as p:
                result=call("execute_use",{"request_id":r["request_id"]},2)
                self.assertEqual(result["status"],"succeeded")
                job=p.call_args.args[0];self.assertEqual(job["repo"],"sample");self.assertEqual(job["base_sha"],A);self.assertNotEqual(job["branch"],"main")
                self.assertNotIn("PRIVATE KEY",str(result));self.assertEqual(p.call_count,1)
                self.assertEqual(call("execute_use",{"request_id":r["request_id"]},3)["status"],"rejected")
    def test_role_bounds(self):
        s=self.session(True);t=s["session_token"];other=self.session(True)["session_token"]
        for sha,files in [(B,{"README.md":"x"}),(A,{"../README.md":"x"}),(A,{".env":"x"}),(A,{"README.md":"-----BEGIN PRIVATE KEY-----"})]:
            with self.assertRaises(VaultError):propose(self.v,t,sha,files,"demo","bad")
        with self.assertRaises(VaultError):configure(self.v,t,s["session_id"],self.policy)
        with self.assertRaises(VaultError):configure(self.v,self.o,s["session_id"],self.policy)
        r=propose(self.v,t,A,{"README.md":"x"},"demo","one")
        with self.assertRaises(VaultError):self.v.execute(other,"one")
        with self.assertRaises(VaultError):propose(self.v,t,A,{"README.md":"x"},"demo","one")
        propose(self.v,t,A,{"README.md":"x"},"demo","two")
        with self.assertRaises(VaultError):propose(self.v,t,A,{"README.md":"x"},"demo","three")
        self.v.revoke(self.o,s["session_id"])
        with self.assertRaises(VaultError):self.v.execute(t,r["request_id"])
    def test_expired(self):
        s=self.session(True);t=s["session_token"]
        propose(self.v,t,A,{"README.md":"x"},"demo","one")
        with self.v.tx() as c:c.execute("update session set expires=? where id=?",(int(time.time())-1,s["session_id"]))
        with self.assertRaises(VaultError):self.v.execute(t,"one")
