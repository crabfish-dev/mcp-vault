import argparse, os
import uvicorn
from .core import Vault
from .api import create_app
def main():
    p=argparse.ArgumentParser()
    p.add_argument("--directory",default=os.path.expanduser("~/.mcp-vault"))
    p.add_argument("--key-provider",choices=["macos-keychain","dev-file","macos-disposable-keychain"],default="macos-keychain")
    sub=p.add_subparsers(dest="cmd",required=True)
    sub.add_parser("init")
    serve=sub.add_parser("serve")
    remote=sub.add_parser("remote")
    remote.add_argument("--host",default="127.0.0.1");remote.add_argument("--port",type=int,default=8766)
    remote.add_argument("--tls-cert");remote.add_argument("--tls-key");remote.add_argument("--allowed-host",action="append",default=[])
    serve.add_argument("--host",default="127.0.0.1");serve.add_argument("--port",type=int,default=8765)
    serve.add_argument("--tls-cert");serve.add_argument("--tls-key")
    a=p.parse_args()
    if a.cmd in ("serve","remote") and a.host not in ("127.0.0.1","localhost") and not(a.tls_cert and a.tls_key):
        p.error("LAN requires TLS certificate and key")
    v=Vault(a.directory,a.key_provider)
    if a.cmd=="init":
        print("Store the one-time owner token securely; do not share it with agents.")
        print(v.bootstrap())
    elif a.cmd=="remote":
        from .remote import create_remote
        if a.host not in ("127.0.0.1","localhost") and not a.allowed_host:p.error("remote LAN requires explicit --allowed-host")
        uvicorn.run(create_remote(v,a.allowed_host or None),host=a.host,port=a.port,ssl_certfile=a.tls_cert,ssl_keyfile=a.tls_key,access_log=False,limit_concurrency=32,timeout_keep_alive=5)
    else:uvicorn.run(create_app(v),host=a.host,port=a.port,ssl_certfile=a.tls_cert,ssl_keyfile=a.tls_key,access_log=False,limit_concurrency=32,timeout_keep_alive=5)
if __name__=="__main__":main()
