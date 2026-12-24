import unittest,tempfile,os,base64
from pathlib import Path
from vault.core import Vault,VaultError
from vault.keys import MacKeychainProvider
from vault.cloudflare import import_token,grant,read
from starlette.testclient import TestClient
from vault.api import create_app
class FakeKeychain:
    def __init__(self):self.data={};self.deny=False
    def get_password(self,s,a):
        if self.deny:raise RuntimeError("denied")
        return self.data.get((s,a))
    def set_password(self,s,a,p):self.data[(s,a)]=p
class KeyTests(unittest.TestCase):
    def test_keychain_restart_and_fail_closed(self):
        with tempfile.TemporaryDirectory() as d:
            f=FakeKeychain();k=MacKeychainProvider(f);v=Vault(d,k);o=v.bootstrap();v.put(o,"fake","DEMO")
            self.assertFalse(Path(d,"master.key").exists())
            self.assertTrue(Vault(d,k).verify_audit(o))
            f.deny=True
            with self.assertRaises(RuntimeError):Vault(d,k)
            self.assertFalse(Path(d,"master.key").exists())
            f.deny=False;f.data.clear()
            with self.assertRaises(RuntimeError):Vault(d,k)
    def test_mismatch_and_legacy(self):
        with tempfile.TemporaryDirectory() as d:
            f=FakeKeychain();k=MacKeychainProvider(f);Vault(d,k).bootstrap()
            f.data[next(iter(f.data))]=base64.b64encode(os.urandom(32)).decode()
            with self.assertRaises(RuntimeError):Vault(d,k)
        with tempfile.TemporaryDirectory() as d:
            v=Vault(d,"dev-file");v.bootstrap()
            with self.assertRaises(RuntimeError):Vault(d,MacKeychainProvider(FakeKeychain()))
            # No fallback replacing a lost or wrong dev key.
            Path(d,"master.key").write_bytes(os.urandom(32))
            with self.assertRaises(RuntimeError):Vault(d,"dev-file")
    def test_dev_file_provider_denies_real_connector_and_ui_grant(self):
        with tempfile.TemporaryDirectory() as d:
            v=Vault(d,"dev-file");o=v.bootstrap();v.register(o,"agent");s=v.open_session(o,"agent","ctx")
            with self.assertRaises(VaultError):import_token(v,o,"fake","SYNTHETIC_TEST_ONLY_TOKEN")
            from vault.executor import LocalExecutor
            fixture=Vault(d,"dev-file",executor=LocalExecutor())
            import_token(fixture,o,"fake","SYNTHETIC_TEST_ONLY_TOKEN")
            c=TestClient(create_app(v));body={"provider":"cloudflare","session_id":s["session_id"],"ref":"fake","resource_id":"1"*32,"ttl":30,"max_reads":1}
            self.assertEqual(c.post("/owner/read-roles",headers={"Authorization":"Bearer "+s["session_token"]},json=body).status_code,401)
            self.assertEqual(c.post("/owner/read-roles",headers={"Authorization":"Bearer "+o},json=body).status_code,200)
            from unittest.mock import patch
            with patch("vault.cloudflare.fetch_zone") as fetch:
                self.assertEqual(read(v,s["session_token"],"1"*32)["status"],"failed")
                fetch.assert_not_called()
    def test_demo_first_run(self):
        from vault.demo import main
        main()
