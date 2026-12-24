from vault.executor import LocalExecutor
import unittest,tempfile,json,time
from pathlib import Path
from unittest.mock import patch
import httpx
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding,PrivateFormat,NoEncryption
from starlette.testclient import TestClient
from vault.core import Vault,VaultError
from vault.cloudflare import import_token,grant,revoke,read,fetch_zone,ProviderRejected
from vault.proposals import configure,propose
from vault.remote import create_remote
A="a"*40; Z="1"*32; TOKEN="SYNTHETIC_READ_TOKEN_NOT_REAL"
class CloudflareTests(unittest.TestCase):
    def setUp(self):
        self.d=tempfile.TemporaryDirectory();self.v=Vault(self.d.name,key_provider="dev-file",executor=LocalExecutor());self.o=self.v.bootstrap()
        self.v.import_github_key(self.o,"key",rsa.generate_private_key(public_exponent=65537,key_size=2048).private_bytes(Encoding.PEM,PrivateFormat.PKCS8,NoEncryption()))
        import_token(self.v,self.o,"cf",TOKEN)
        self.v.register(self.o,"agent")
        self.s=self.v.open_session(self.o,"agent","ctx",ttl=600,purpose="github.publish")
        self.t=self.s["session_token"]
        configure(self.v,self.o,self.s["session_id"],dict(app_id=1,installation_id=2,key_ref="key",owner="fake-org",repo="sample",base_branch="main",base_sha=A,branch_prefix="mcp-vault/demo-",paths=["README.md"],auto=True,create_pr=True,max_changes=2))
        self.calls=[]
    def tearDown(self):self.d.cleanup()
    def fetch(self,zone,token,kind="good"):
        def handler(req):
            self.calls.append(req)
            self.assertEqual(req.method,"GET");self.assertEqual(str(req.url),"https://api.cloudflare.com/client/v4/zones/"+Z)
            self.assertEqual(req.headers["authorization"],"Bearer "+TOKEN)
            if kind=="offline":raise httpx.ConnectError(TOKEN)
            if kind=="redirect":return httpx.Response(302,headers={"Location":"https://evil.invalid/"+TOKEN})
            return httpx.Response(200,json={"success":True,"result":{"id":zone,"status":("active" if kind=="good" else TOKEN),"paused":False,"account":{"name":TOKEN}}})
        return fetch_zone(zone,token,httpx.MockTransport(handler))
    def test_multi_service_one_mcp(self):
        grant(self.v,self.o,self.s["session_id"],"cf",Z,max_reads=3)
        h={"Authorization":"Bearer "+self.t,"Accept":"application/json, text/event-stream","Content-Type":"application/json"}
        with TestClient(create_remote(self.v,["testserver"])) as c:
            def call(name,args,i):
                r=c.post("/mcp",headers=h,json={"jsonrpc":"2.0","id":i,"method":"tools/call","params":{"name":name,"arguments":args}})
                self.assertEqual(r.status_code,200,r.text)
                return json.loads(r.json()["result"]["content"][0]["text"])
            with patch("vault.cloudflare.fetch_zone",side_effect=self.fetch):
                result=call("cloudflare_zone_summary",{"zone_id":Z},1)
                self.assertEqual(result["result"],{"zone_id":Z,"status":"active","paused":False})
                self.assertNotIn(TOKEN,str(result))
                r=call("propose_change",{"base_sha":A,"files":{"README.md":"hello"},"message":"demo"},2)
                self.assertEqual(r["status"],"approved")
                with patch("vault.github.publish",return_value={"commit":"b"*40,"token_revoked":True}):
                    self.assertEqual(call("execute_use",{"request_id":r["request_id"]},3)["status"],"succeeded")
                self.v.revoke_github_role(self.o,self.s["session_id"])
                self.assertEqual(call("propose_change",{"base_sha":A,"files":{"README.md":"hello"},"message":"demo"},4)["status"],"rejected")
                self.assertEqual(call("cloudflare_zone_summary",{"zone_id":Z},5)["status"],"succeeded")
                revoke(self.v,self.o,self.s["session_id"])
                self.assertEqual(call("cloudflare_zone_summary",{"zone_id":Z},6)["status"],"rejected")
    def test_cross_scope_expiry_and_quota(self):
        with self.assertRaises(VaultError):read(self.v,self.t,Z)
        grant(self.v,self.o,self.s["session_id"],"cf",Z,max_reads=1)
        with self.assertRaises(VaultError):read(self.v,self.t,"2"*32)
        with self.assertRaises(VaultError):grant(self.v,self.t,self.s["session_id"],"cf",Z)
        with self.assertRaises(VaultError):grant(self.v,self.o,self.s["session_id"],"cf",Z)
        with patch("vault.cloudflare.fetch_zone",side_effect=self.fetch):
            self.assertEqual(read(self.v,self.t,Z,"once")["status"],"succeeded")
            with self.assertRaises(VaultError):read(self.v,self.t,Z,"twice")
        with self.v.tx() as c:c.execute("update cloudflare_role set expires=? where sid=?",(int(time.time())-1,self.s["session_id"]))
        with self.assertRaises(VaultError):read(self.v,self.t,Z)
        self.assertEqual(propose(self.v,self.t,A,{"README.md":"later"},"demo","gh")["status"],"approved")
    def test_github_expiry_independent(self):
        grant(self.v,self.o,self.s["session_id"],"cf",Z)
        with self.v.tx() as c:c.execute("update github_role_expiry set expires=? where sid=?",(int(time.time())-1,self.s["session_id"]))
        with self.assertRaises(VaultError):propose(self.v,self.t,A,{"README.md":"later"},"demo","gh")
        with patch("vault.cloudflare.fetch_zone",side_effect=self.fetch):
            self.assertEqual(read(self.v,self.t,Z)["status"],"succeeded")
        self.v.revoke(self.o,self.s["session_id"])
        with self.assertRaises(VaultError):read(self.v,self.t,Z)
    def test_fail_closed(self):
        grant(self.v,self.o,self.s["session_id"],"cf",Z,max_reads=4)
        for kind,expected in (("offline","offline"),("redirect","failed"),("bad","failed")):
            with patch("vault.cloudflare.fetch_zone",side_effect=lambda zone,token:self.fetch(zone,token,kind)):
                r=read(self.v,self.t,Z)
                self.assertEqual(r["status"],expected);self.assertNotIn(TOKEN,str(r))
        self.assertNotIn(TOKEN,json.dumps(self.v.overview(self.o)))
        self.assertNotIn(TOKEN.encode(),Path(self.v.db).read_bytes())
        self.assertEqual(len(self.calls),3)

    def test_pending_zone_and_optional_paused(self):
        def result(fields):
            return fetch_zone(Z,TOKEN,httpx.MockTransport(lambda req:httpx.Response(200,json={"success":True,"result":{"id":Z,"status":"pending",**fields}})))
        self.assertEqual(result({"paused":False}),{"zone_id":Z,"status":"pending","paused":False})
        self.assertEqual(result({}),{"zone_id":Z,"status":"pending","paused":None})
        for malformed in (None,"false",0,[]):
            with self.assertRaises(ProviderRejected):result({"paused":malformed})
        with self.assertRaises(ProviderRejected):result({"paused":False,"status":"invalid"})
