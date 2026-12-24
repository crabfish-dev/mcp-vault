from vault.executor import LocalExecutor
import tempfile, unittest, sqlite3, time
from pathlib import Path
from fastapi.testclient import TestClient
from vault.core import Vault
from vault.api import create_app

class BrokerTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.v=Vault(self.tmp.name,key_provider="dev-file",executor=LocalExecutor())
        self.owner=self.v.bootstrap()
        self.v.put(self.owner,"sample","UNIQUE_FAKE_SECRET_82726")
        self.v.register(self.owner,"agent-one")
        self.v.register(self.owner,"agent-two")
        self.s=self.v.open_session(self.owner,"agent-one","task-a")
        self.other=self.v.open_session(self.owner,"agent-two","task-b")
        self.http=TestClient(create_app(self.v))
        self.a={"Authorization":"Bearer "+self.s["session_token"]}
        self.b={"Authorization":"Bearer "+self.other["session_token"]}
        self.o={"Authorization":"Bearer "+self.owner}
    def tearDown(self): self.tmp.cleanup()
    def request(self,rid="r1",headers=None,operation="demo.verify",**extra):
        return self.http.post("/agent/requests",headers=headers or self.a,json=dict(ref="sample",operation=operation,request_id=rid,**extra))
    def approve(self,rid="r1",approve=True):
        return self.http.post("/owner/requests/"+rid+"/decision",headers=self.o,json={"approve":approve})
    def execute(self,rid="r1",headers=None):
        return self.http.post("/agent/requests/"+rid+"/execute",headers=headers or self.a)
    def allow(self):
        self.v.allow(self.owner,self.s["session_id"],"sample","demo.verify")
    def test_denied_by_default(self):
        self.assertEqual(self.request().status_code,403)
        self.assertEqual(self.http.get("/owner/overview",headers=self.a).status_code,401)
    def test_two_phase_one_use(self):
        self.allow(); self.assertEqual(self.request().json()["status"],"pending")
        self.assertEqual(self.execute().status_code,403)
        self.assertEqual(self.approve().status_code,200)
        self.assertEqual(self.execute(headers=self.b).status_code,403)
        self.assertEqual(self.execute().json()["result"]["verified"],True)
        self.assertEqual(self.execute().status_code,403)
        self.assertEqual(self.request().status_code,409)
    def test_deny_and_revocation(self):
        self.allow(); self.request();self.approve(approve=False)
        self.assertEqual(self.execute().status_code,403)
        self.request("r2");self.approve("r2")
        self.v.revoke(self.owner,self.s["session_id"])
        self.assertEqual(self.execute("r2").status_code,401)
    def test_expiry_and_scope(self):
        self.allow()
        self.assertEqual(self.request(operation="http.fetch").status_code,403)
        self.assertEqual(self.request(url="https://example.org").status_code,422)
        self.request();self.approve()
        with self.v.tx() as c:c.execute("update request set expires=?",(int(time.time())-1,))
        self.assertEqual(self.execute().status_code,403)
    def test_secret_closure(self):
        self.allow();self.request();self.approve(); result=self.execute()
        self.assertNotIn("UNIQUE_FAKE_SECRET_82726",result.text)
        self.assertNotIn("UNIQUE_FAKE_SECRET_82726",self.http.get("/owner/overview",headers=self.o).text)
        self.assertNotIn(b"UNIQUE_FAKE_SECRET_82726",Path(self.v.db).read_bytes())
        r=self.http.post("/owner/secrets",headers=self.o,json={"ref":"bad","value":["UNIQUE_FAKE_SECRET_82726"]})
        self.assertNotIn("UNIQUE_FAKE_SECRET_82726",r.text)
    def test_ciphertext_tamper(self):
        self.allow();self.request();self.approve()
        with self.v.tx() as c:c.execute("update secret set ciphertext=zeroblob(length(ciphertext))")
        self.assertEqual(self.execute().status_code,502)
        self.assertEqual(self.execute().status_code,403)
    def test_audit_tamper(self):
        self.assertTrue(self.v.verify_audit(self.owner))
        with self.v.tx() as c:c.execute("update audit set detail='edited' where seq=1")
        self.assertFalse(self.v.verify_audit(self.owner))
    def test_host_and_origin(self):
        self.assertEqual(self.http.get("/",headers={"Host":"attacker.invalid"}).status_code,400)
        self.assertEqual(self.http.get("/",headers={"Origin":"https://attacker.invalid"}).status_code,403)
        self.assertIn("MCP Vault",self.http.get("/").text)
    def test_session_binding(self):
        self.allow()
        self.assertEqual(self.request(headers=self.b).status_code,403)
        self.assertEqual(self.request(context="task-a").status_code,422)
