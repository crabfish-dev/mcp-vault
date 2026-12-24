from vault.executor import LocalExecutor
import unittest,tempfile,json,time
from pathlib import Path
from unittest.mock import patch
import httpx
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding,PrivateFormat,NoEncryption
from starlette.testclient import TestClient
from vault.core import Vault,VaultError
from vault.meta import import_token,grant,revoke,read,fetch_page
from vault.cloudflare import import_token as cf_import,grant as cf_grant
from vault.proposals import configure,propose
from vault.remote import create_remote
PAGE="123456789";TOKEN="SYNTHETIC_META_TOKEN_NOT_REAL";A="a"*40;Z="1"*32
class MetaTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.v=Vault(self.tmp.name,key_provider="dev-file",executor=LocalExecutor());self.o=self.v.bootstrap()
        self.v.import_github_key(self.o,"key",rsa.generate_private_key(public_exponent=65537,key_size=2048).private_bytes(Encoding.PEM,PrivateFormat.PKCS8,NoEncryption()))
        import_token(self.v,self.o,"meta",TOKEN);cf_import(self.v,self.o,"cf","SYNTHETIC_CF_TOKEN_NOT_REAL")
        self.v.register(self.o,"agent");self.s=self.v.open_session(self.o,"agent","context",ttl=600,purpose="github.publish");self.t=self.s["session_token"]
        configure(self.v,self.o,self.s["session_id"],dict(app_id=1,installation_id=2,key_ref="key",owner="fake-org",repo="sample",base_branch="main",base_sha=A,branch_prefix="mcp-vault/demo-",paths=["README.md"],auto=True,create_pr=True,max_changes=2))
        self.calls=[]
    def tearDown(self):self.tmp.cleanup()
    def fetch(self,page,token,kind="good"):
        def handler(req):
            self.calls.append(req)
            self.assertEqual(req.method,"GET");self.assertEqual(req.url.host,"graph.facebook.com");self.assertEqual(req.url.path,"/v25.0/"+PAGE)
            self.assertEqual(dict(req.url.params),{"fields":"id,followers_count"});self.assertEqual(req.headers["authorization"],"Bearer "+TOKEN)
            if kind=="offline":raise httpx.ConnectError(TOKEN)
            if kind=="redirect":return httpx.Response(302,headers={"Location":"https://evil.invalid/"+TOKEN})
            if kind=="error":return httpx.Response(200,json={"error":{"message":TOKEN}})
            return httpx.Response(200,json={"id":page if kind!="mismatch" else "999","followers_count":42 if kind!="bad" else TOKEN,"access_token":TOKEN,"name":TOKEN})
        return fetch_page(page,token,httpx.MockTransport(handler))
    def test_all_three_mcp_roles(self):
        grant(self.v,self.o,self.s["session_id"],"meta",PAGE,max_reads=3);cf_grant(self.v,self.o,self.s["session_id"],"cf",Z)
        h={"Authorization":"Bearer "+self.t,"Accept":"application/json, text/event-stream","Content-Type":"application/json"}
        with TestClient(create_remote(self.v,["testserver"])) as c:
            def call(name,args,i):
                r=c.post("/mcp",headers=h,json={"jsonrpc":"2.0","id":i,"method":"tools/call","params":{"name":name,"arguments":args}})
                self.assertEqual(r.status_code,200,r.text)
                return json.loads(r.json()["result"]["content"][0]["text"])
            with patch("vault.meta.fetch_page",side_effect=self.fetch):
                result=call("meta_page_summary",{"page_id":PAGE},1);self.assertEqual(result["result"],{"page_id":PAGE,"followers_count":42});self.assertNotIn(TOKEN,str(result))
                with patch("vault.cloudflare.fetch_zone",return_value={"zone_id":Z,"status":"active","paused":False}):
                    self.assertEqual(call("cloudflare_zone_summary",{"zone_id":Z},2)["status"],"succeeded")
                    revoke(self.v,self.o,self.s["session_id"])
                    self.assertEqual(call("meta_page_summary",{"page_id":PAGE},3)["status"],"rejected")
                    self.assertEqual(call("cloudflare_zone_summary",{"zone_id":Z},4)["status"],"succeeded")
                r=call("propose_change",{"base_sha":A,"files":{"README.md":"demo"},"message":"demo"},5)
                with patch("vault.github.publish",return_value={"commit":"b"*40,"token_revoked":True}):
                    self.assertEqual(call("execute_use",{"request_id":r["request_id"]},6)["status"],"succeeded")
    def test_scope_expiry_and_budget(self):
        with self.assertRaises(VaultError):read(self.v,self.t,PAGE)
        grant(self.v,self.o,self.s["session_id"],"meta",PAGE,max_reads=1)
        with self.assertRaises(VaultError):read(self.v,self.t,"222")
        with self.assertRaises(VaultError):grant(self.v,self.t,self.s["session_id"],"meta",PAGE)
        with patch("vault.meta.fetch_page",side_effect=self.fetch):
            self.assertEqual(read(self.v,self.t,PAGE,"once")["status"],"succeeded")
            with self.assertRaises(VaultError):read(self.v,self.t,PAGE)
        with self.v.tx() as c:c.execute("update meta_role set expires=?,used=0 where sid=?",(int(time.time())-1,self.s["session_id"]))
        with self.assertRaises(VaultError):read(self.v,self.t,PAGE)
        self.assertEqual(propose(self.v,self.t,A,{"README.md":"later"},"demo","gh")["status"],"approved")
    def test_fail_closed(self):
        grant(self.v,self.o,self.s["session_id"],"meta",PAGE,max_reads=5)
        for kind,expected in (("offline","offline"),("redirect","failed"),("bad","failed"),("mismatch","failed"),("error","failed")):
            with patch("vault.meta.fetch_page",side_effect=lambda page,token:self.fetch(page,token,kind)):
                r=read(self.v,self.t,PAGE);self.assertEqual(r["status"],expected);self.assertNotIn(TOKEN,str(r))
        self.assertNotIn(TOKEN,json.dumps(self.v.overview(self.o)));self.assertNotIn(TOKEN.encode(),Path(self.v.db).read_bytes())
    def test_other_roles_stop_not_meta(self):
        grant(self.v,self.o,self.s["session_id"],"meta",PAGE)
        self.v.revoke_github_role(self.o,self.s["session_id"])
        with patch("vault.meta.fetch_page",side_effect=self.fetch):
            self.assertEqual(read(self.v,self.t,PAGE)["status"],"succeeded")
        self.v.revoke(self.o,self.s["session_id"])
        with self.assertRaises(VaultError):read(self.v,self.t,PAGE)
