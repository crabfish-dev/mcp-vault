"""macOS explicit-target file Keychain test adapter, not a production backend."""
import ctypes as C
import os,stat,sys,threading
from contextlib import contextmanager
from pathlib import Path
from .keys import MacKeychainProvider

FILENAME="disposable.keychain-db"
UNLOCKED=1
ITEM_MISSING=-25300
class NativeFileKeychain:
    """Only opens an existing owner-private file inside a dedicated vault."""
    def __init__(self,path):
        if sys.platform!="darwin":raise RuntimeError("native Keychain requires macOS")
        self.path=Path(path)
        self.security=C.CDLL("/System/Library/Frameworks/Security.framework/Security")
        self.cf=C.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
        P=C.c_void_p;U=C.c_uint32;I=C.c_int32;B=C.c_ubyte;PP=C.POINTER(P)
        signatures={
            "SecKeychainOpen":[C.c_char_p,PP],
            "SecKeychainGetPath":[P,C.POINTER(U),P],
            "SecKeychainGetStatus":[P,C.POINTER(U)],
            "SecKeychainGetUserInteractionAllowed":[C.POINTER(B)],
            "SecKeychainSetUserInteractionAllowed":[B],
            "SecKeychainFindGenericPassword":[P,U,C.c_char_p,U,C.c_char_p,C.POINTER(U),PP,PP],
            "SecKeychainAddGenericPassword":[P,U,C.c_char_p,U,C.c_char_p,U,P,PP],
            "SecKeychainItemFreeContent":[P,P],
        }
        for name,args in signatures.items():
            f=getattr(self.security,name);f.argtypes=args;f.restype=I
        self.cf.CFRelease.argtypes=[P];self.cf.CFRelease.restype=None
    @staticmethod
    def check(code):
        if code!=0:raise RuntimeError("explicit Keychain operation denied")
    _interaction_lock=threading.RLock()
    @contextmanager
    def opened(self):
        info=self.path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or info.st_nlink!=1 or info.st_mode&0o077:
            raise RuntimeError("private disposable Keychain file required")
        k=C.c_void_p();s=self.security
        with self._interaction_lock:
            old=C.c_ubyte()
            self.check(s.SecKeychainGetUserInteractionAllowed(C.byref(old)))
            self.check(s.SecKeychainSetUserInteractionAllowed(0))
            try:
                self.check(s.SecKeychainOpen(os.fsencode(self.path),C.byref(k)))
                if not k.value:raise RuntimeError("explicit Keychain missing")
                size=C.c_uint32(4096);buf=C.create_string_buffer(size.value)
                self.check(s.SecKeychainGetPath(k,C.byref(size),buf))
                if Path(os.fsdecode(buf.value)).resolve()!=self.path.resolve():raise RuntimeError("Keychain target mismatch")
                self.require_unlocked(k)
                yield k
                self.require_unlocked(k)
            finally:
                if k.value:self.cf.CFRelease(k)
                self.check(s.SecKeychainSetUserInteractionAllowed(old.value))
    def require_unlocked(self,k):
        status=C.c_uint32()
        self.check(self.security.SecKeychainGetStatus(k,C.byref(status)))
        if not status.value&UNLOCKED:raise RuntimeError("disposable Keychain locked")
    def get_password(self,service,account):
        service=service.encode();account=account.encode();size=C.c_uint32();data=C.c_void_p()
        with self.opened() as k:
            result=self.security.SecKeychainFindGenericPassword(k,len(service),service,len(account),account,C.byref(size),C.byref(data),None)
            try:
                if result==ITEM_MISSING:return None
                self.check(result)
                if size.value!=44 or not data.value:raise RuntimeError("invalid disposable key")
                return C.string_at(data,size.value).decode("ascii")
            finally:
                if data.value:self.check(self.security.SecKeychainItemFreeContent(None,data))
    def set_password(self,service,account,value):
        service=service.encode();account=account.encode();value=value.encode()
        with self.opened() as k:
            # Create only, never overwrite. No system/default/search-list changes.
            self.check(self.security.SecKeychainAddGenericPassword(k,len(service),service,len(account),account,len(value),C.c_char_p(value),None))

class DisposableKeychainProvider:
    name="macos-disposable-keychain"
    synthetic_only=True
    def __init__(self,backend_factory=NativeFileKeychain):
        self.backend_factory=backend_factory
    def load(self,directory,existing):
        directory=Path(directory)
        path=directory/FILENAME
        try:
            info=path.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or info.st_mode&0o077 or info.st_nlink!=1:
                raise RuntimeError("invalid explicit target")
            return MacKeychainProvider(self.backend_factory(path)).load(directory,existing)
        except Exception:raise RuntimeError("disposable Keychain unavailable; no fallback") from None
