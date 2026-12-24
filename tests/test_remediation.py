import os,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
import httpx
from starlette.testclient import TestClient
from vault.core import Vault,VaultError
from vault.api import create_app
from vault.keys import MacKeychainProvider
from vault.cloudflare import fetch_zone,ProviderOffline
from test_keys import FakeKeychain

class RemediationTests(unittest.TestCase):
    def test_all_dev_imports_denied(self):
        from vault import cloudflare,meta,meta_ads,meta_campaign,instagram
        with tempfile.TemporaryDirectory() as d:
            v=Vault(d,"dev-file");o=v.bootstrap()
            for m in (cloudflare,meta,meta_ads,meta_campaign,instagram):
                with self.assertRaisesRegex(VaultError,"dev_file_provider_import_denied"):m.import_token(v,o,"fake","SYNTHETIC_TEST_ONLY_TOKEN")
            with self.assertRaisesRegex(VaultError,"dev_file_provider_import_denied"):v.import_github_key(o,"fake",b"fixture")
    def test_stop_and_running_key_denial(self):
        with tempfile.TemporaryDirectory() as d:
            backend=FakeKeychain();provider=MacKeychainProvider(backend)
            v=Vault(d,provider);o=v.bootstrap();v.register(o,"agent");sess=v.open_session(o,"agent","ctx")
            v.put(o,"fake","fixture");v.allow(o,sess["session_id"],"fake","demo.verify")
            token=sess["session_token"];v.request(token,"fake","demo.verify","rid");v.decide(o,"rid",True)
            backend.deny=True
            with self.assertRaisesRegex(VaultError,"key_unavailable"):v.execute(token,"rid")
            backend.deny=False
            c=TestClient(create_app(v))
            self.assertEqual(c.post("/owner/stop",headers={"Authorization":"Bearer "+token}).status_code,401)
            self.assertEqual(c.post("/owner/stop",headers={"Authorization":"Bearer "+o}).status_code,200)
            for instance in (v,Vault(d,provider)):
                with self.assertRaisesRegex(VaultError,"unauthorized"):instance.execute(token,"rid")
                with self.assertRaisesRegex(VaultError,"broker_stopped"):instance.open_session(o,"agent","new")
    def test_ancestry_and_sidecar(self):
        with tempfile.TemporaryDirectory() as d:
            parent=Path(d,"parent");parent.mkdir();parent.chmod(0o777)
            with self.assertRaises(RuntimeError):Vault(parent/"state","dev-file")
            parent.chmod(0o700);v=Vault(parent/"state","dev-file");o=v.bootstrap()
            parent.chmod(0o777)
            with self.assertRaises(RuntimeError):v.verify_audit(o)
            parent.chmod(0o700)
            side=Path(str(v.db)+"-wal");side.symlink_to(v.db)
            with self.assertRaises(RuntimeError):v.verify_audit(o)
            side.unlink()
    def test_auth_before_parse_and_body_bound(self):
        with tempfile.TemporaryDirectory() as d:
            v=Vault(d,"dev-file");o=v.bootstrap();c=TestClient(create_app(v))
            bad=b"{"*1_000_001
            self.assertEqual(c.post("/owner/secrets",content=bad).status_code,401)
            self.assertEqual(c.post("/owner/secrets",content=bad,headers={"Authorization":"Bearer "+o}).status_code,413)
            self.assertEqual(c.post("/owner/secrets",content=iter([b"{"*600000,b"x"*600000]),headers={"Authorization":"Bearer "+o}).status_code,413)
    def test_provider_body_bound(self):
        t=httpx.MockTransport(lambda req:httpx.Response(200,content=b"x"*1_000_001))
        with self.assertRaises(ProviderOffline):fetch_zone("1"*32,"SYNTHETIC_TEST_TOKEN",t)

    def test_invalid_credential_precedes_keychain_and_ingress_rate(self):
        with tempfile.TemporaryDirectory() as d:
            backend=FakeKeychain();v=Vault(d,MacKeychainProvider(backend));o=v.bootstrap();v.register(o,"agent");sess=v.open_session(o,"agent","ctx")
            backend.deny=True
            c=TestClient(create_app(v))
            with patch.object(backend,"get_password",wraps=backend.get_password) as calls:
                with v.tx() as tx:
                    with self.assertRaisesRegex(VaultError,"unauthorized"):v.session(tx,"invalid")
                for _ in range(120):
                    response=c.post("/agent/requests",headers={"Authorization":"Bearer invalid"},json={})
                    self.assertEqual(response.status_code,401)
                self.assertEqual(c.post("/agent/requests",headers={"Authorization":"Bearer invalid"},json={}).status_code,429)
                calls.assert_not_called()
    def test_safety_operations_commit_at_audit_capacity(self):
        from vault import cloudflare
        from vault.lifecycle import retire
        from vault.executor import LocalExecutor
        with tempfile.TemporaryDirectory() as d:
            v=Vault(d,"dev-file",executor=LocalExecutor());o=v.bootstrap();v.register(o,"agent")
            a=v.open_session(o,"agent","ctx");b=v.open_session(o,"agent","other")
            cloudflare.import_token(v,o,"key","SYNTHETIC_TEST_ONLY_TOKEN")
            cloudflare.grant(v,o,a["session_id"],"key","1"*32)
            cloudflare.grant(v,o,b["session_id"],"key","1"*32)
            with patch("vault.core.AUDIT_LIMIT",0):
                self.assertFalse(cloudflare.revoke(v,o,a["session_id"])["audit_recorded"])
                self.assertFalse(v.revoke(o,a["session_id"])["audit_recorded"])
                self.assertFalse(retire(v,o,"cloudflare","key")["audit_recorded"])
                self.assertFalse(v.stop(o)["audit_recorded"])
            with v.tx() as tx:
                self.assertEqual(tx.execute("select count(*) from session where revoked=1").fetchone()[0],2)
                self.assertEqual(tx.execute("select count(*) from cloudflare_role where revoked=1").fetchone()[0],2)
                self.assertEqual(tx.execute("select count(*) from cloudflare_key").fetchone()[0],0)
            self.assertTrue(v.overview(o)["audit_safety_gap"]);self.assertFalse(v.verify_audit(o))

    def test_owner_safety_reserve_after_agent_flood(self):
        with tempfile.TemporaryDirectory() as d:
            v=Vault(d,"dev-file");o=v.bootstrap();v.register(o,"agent");sess=v.open_session(o,"agent","ctx")
            c=TestClient(create_app(v));agent={"Authorization":"Bearer "+sess["session_token"]};owner={"Authorization":"Bearer "+o}
            for _ in range(120):c.post("/agent/requests",headers=agent,json={})
            self.assertEqual(c.post("/agent/requests",headers=agent,json={}).status_code,429)
            for _ in range(40):self.assertEqual(c.post("/owner/stop",headers=agent).status_code,401)
            self.assertEqual(c.post("/owner/sessions/"+sess["session_id"]+"/revoke-cloudflare",headers=owner).status_code,200)
            self.assertEqual(c.post("/owner/stop",headers=owner).status_code,200)
