"""Explicit master-key providers. No fallback, no key in process arguments."""
import os,sys,stat,hashlib,base64
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def private_file(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.getuid() or s.st_mode&0o077 or s.st_nlink!=1:raise RuntimeError("private regular file required")
        return f.read(33)

class DevFileProvider:
    name="dev-file"
    def load(self,directory,existing):
        path=directory/"master.key"
        if path.exists() or path.is_symlink():return private_file(path)
        if existing:raise RuntimeError("missing dev key")
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        key=AESGCM.generate_key(bit_length=256)
        with os.fdopen(fd,"wb") as f:f.write(key);f.flush();os.fsync(f.fileno())
        return key

class MacKeychainProvider:
    name="macos-keychain"
    def __init__(self,backend=None):
        if backend is None:
            if sys.platform!="darwin":raise RuntimeError("macOS Keychain backend unavailable on this host")
            try:
                from keyring.backends.macOS import Keyring
                backend=Keyring()
            except Exception:raise RuntimeError("macOS Keychain unavailable") from None
        self.backend=backend
    def load(self,directory,existing):
        if (directory/"master.key").exists() or (directory/"master.key").is_symlink():raise RuntimeError("legacy file key present; use a fresh Keychain directory")
        service="dev.crabfish.mcp-vault.master";account=hashlib.sha256(str(directory.resolve()).encode()).hexdigest()
        try:
            value=self.backend.get_password(service,account)
            if value is None:
                if existing:raise RuntimeError("missing Keychain key")
                key=AESGCM.generate_key(bit_length=256)
                value=base64.b64encode(key).decode()
                self.backend.set_password(service,account,value)
                if self.backend.get_password(service,account)!=value:raise RuntimeError("Keychain write unverified")
            return base64.b64decode(value,validate=True)
        except Exception:raise RuntimeError("Keychain unavailable or denied; no fallback") from None

def select(name):
    if name=="macos-disposable-keychain":
        from .disposable_keychain import DisposableKeychainProvider
        return DisposableKeychainProvider()
    if name=="dev-file":return DevFileProvider()
    if name=="macos-keychain":return MacKeychainProvider()
    raise RuntimeError("unknown key provider")
