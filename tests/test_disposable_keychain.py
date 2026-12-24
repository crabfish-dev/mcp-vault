import os,tempfile,unittest
from pathlib import Path
from vault.core import Vault,VaultError
from vault.disposable_keychain import DisposableKeychainProvider,FILENAME
from vault.executor import LocalExecutor
from test_keys import FakeKeychain

class DisposableKeychainTests(unittest.TestCase):
    def test_explicit_path_only_and_lock_fail_closed(self):
        with tempfile.TemporaryDirectory() as d:
            backend=FakeKeychain();paths=[]
            def factory(path):paths.append(path);return backend
            p=DisposableKeychainProvider(factory);target=Path(d,FILENAME)
            with self.assertRaises(RuntimeError):Vault(d,p)
            fd=os.open(target,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);os.close(fd)
            v=Vault(d,p);o=v.bootstrap();v.register(o,"agent");s=v.open_session(o,"agent","ctx")
            v.put(o,"fixture","SYNTHETIC");v.allow(o,s["session_id"],"fixture","demo.verify")
            v.request(s["session_token"],"fixture","demo.verify","a");v.decide(o,"a",True)
            backend.deny=True
            with self.assertRaisesRegex(VaultError,"key_unavailable"):v.execute(s["session_token"],"a")
            with self.assertRaises(RuntimeError):Vault(d,p)
            backend.deny=False
            self.assertTrue(v.execute(s["session_token"],"a")["result"]["verified"])
            self.assertTrue(Vault(d,p).verify_audit(o))
            self.assertTrue(all(path==target.resolve() for path in paths))
            with self.assertRaisesRegex(VaultError,"disposable_provider_import_denied"):v.import_github_key(o,"key",b"none")
            with self.assertRaises(RuntimeError):Vault(d,p,executor=LocalExecutor())
    def test_reject_public_and_symlink_target(self):
        with tempfile.TemporaryDirectory() as d:
            target=Path(d,FILENAME);target.symlink_to("/dev/null")
            p=DisposableKeychainProvider(lambda _:self.fail("no keychain access"))
            with self.assertRaises(RuntimeError):Vault(d,p)
            target.unlink();target.touch();target.chmod(0o644)
            with self.assertRaises(RuntimeError):Vault(d,p)
