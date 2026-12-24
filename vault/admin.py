"""Local-terminal administration. Never use these commands in a livestream."""
import argparse,getpass,os,stat,json
from pathlib import Path
from .core import Vault,VaultError
from .github import describe
def private_read(path,limit):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd,"rb") as f:
        s=os.fstat(f.fileno())
        if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.getuid() or s.st_mode & 0o077 or s.st_size>limit:raise ValueError("private regular file required")
        return f.read(limit+1)
def main():
    p=argparse.ArgumentParser();p.add_argument("--directory",default=str(Path.home()/".mcp-vault"))
    p.add_argument("--key-provider",choices=["macos-keychain","dev-file","macos-disposable-keychain"],default="macos-keychain")
    subs=p.add_subparsers(dest="cmd",required=True)
    k=subs.add_parser("import-key");k.add_argument("ref");k.add_argument("file")
    j=subs.add_parser("stage-job");j.add_argument("ref");j.add_argument("file")
    s=subs.add_parser("publication-session");s.add_argument("agent");s.add_argument("context");s.add_argument("ref");s.add_argument("output")
    d=subs.add_parser("developer-session");d.add_argument("agent");d.add_argument("context");d.add_argument("policy");d.add_argument("output");d.add_argument("--github-ttl",type=int,default=900)
    cf=subs.add_parser("import-cloudflare");cf.add_argument("ref");cf.add_argument("file")
    g=subs.add_parser("grant-cloudflare");g.add_argument("sid");g.add_argument("ref");g.add_argument("zone");g.add_argument("--ttl",type=int,default=300);g.add_argument("--max-reads",type=int,default=5)
    meta=subs.add_parser("import-meta");meta.add_argument("ref");meta.add_argument("file")
    mg=subs.add_parser("grant-meta");mg.add_argument("sid");mg.add_argument("ref");mg.add_argument("page");mg.add_argument("--ttl",type=int,default=300);mg.add_argument("--max-reads",type=int,default=5)
    imp=subs.add_parser("import-meta_campaign");imp.add_argument("ref");imp.add_argument("file")
    gg=subs.add_parser("grant-meta_campaign");gg.add_argument("sid");gg.add_argument("ref");gg.add_argument("page");gg.add_argument("--ttl",type=int,default=300);gg.add_argument("--max-reads",type=int,default=5)
    imp=subs.add_parser("import-meta_ads");imp.add_argument("ref");imp.add_argument("file")
    gg=subs.add_parser("grant-meta_ads");gg.add_argument("sid");gg.add_argument("ref");gg.add_argument("page");gg.add_argument("--ttl",type=int,default=300);gg.add_argument("--max-reads",type=int,default=5)
    imp=subs.add_parser("import-instagram");imp.add_argument("ref");imp.add_argument("file")
    gg=subs.add_parser("grant-instagram");gg.add_argument("sid");gg.add_argument("ref");gg.add_argument("page");gg.add_argument("--ttl",type=int,default=300);gg.add_argument("--max-reads",type=int,default=5)
    subs.add_parser("stop")
    rt=subs.add_parser("retire-key");rt.add_argument("provider");rt.add_argument("ref")
    a=p.parse_args()
    try:
        v=Vault(a.directory,a.key_provider);o=getpass.getpass("Owner token: ")
        if a.cmd.startswith("import-"):v.require_provider_import()
        if a.cmd=="stop":
            if input("Type STOP to permanently stop new claims in this vault: ")!="STOP":return
            print(v.stop(o))
        elif a.cmd=="import-key":
            v.import_github_key(o,a.ref,private_read(a.file,32768));print("Encrypted import complete; key never displayed.")
        elif a.cmd=="stage-job":
            raw=private_read(a.file,600000);job=json.loads(raw);summary=describe(job)
            print(json.dumps(summary,indent=2));print("Exact reviewed file contents (JSON escaped):")
            print(json.dumps(job["files"],ensure_ascii=True,indent=2))
            if input("Type STAGE only after reviewing every line: ")!="STAGE":return
            v.put_github_job(o,a.ref,job);print("Staged.")
        elif a.cmd=="import-meta_campaign":
            from .meta_campaign import import_token
            import_token(v,o,a.ref,private_read(a.file,4096).decode().strip())
            print("Encrypted reporting token imported.")
        elif a.cmd=="grant-meta_campaign":
            from .meta_campaign import grant
            print("Standing read-only role for resource",a.page,"until",a.ttl,"seconds, maximum",a.max_reads,"reads")
            if input("Type GRANT READ to enable: ")!="GRANT READ":return
            grant(v,o,a.sid,a.ref,a.page,a.ttl,a.max_reads)
            print("Read-only role enabled.")
        elif a.cmd=="import-meta_ads":
            from .meta_ads import import_token
            import_token(v,o,a.ref,private_read(a.file,4096).decode().strip())
            print("Encrypted reporting token imported.")
        elif a.cmd=="grant-meta_ads":
            from .meta_ads import grant
            print("Standing read-only role for resource",a.page,"until",a.ttl,"seconds, maximum",a.max_reads,"reads")
            if input("Type GRANT READ to enable: ")!="GRANT READ":return
            grant(v,o,a.sid,a.ref,a.page,a.ttl,a.max_reads)
            print("Read-only role enabled.")
        elif a.cmd=="import-instagram":
            from .instagram import import_token
            import_token(v,o,a.ref,private_read(a.file,4096).decode().strip())
            print("Encrypted reporting token imported.")
        elif a.cmd=="grant-instagram":
            from .instagram import grant
            print("Standing read-only role for resource",a.page,"until",a.ttl,"seconds, maximum",a.max_reads,"reads")
            if input("Type GRANT READ to enable: ")!="GRANT READ":return
            grant(v,o,a.sid,a.ref,a.page,a.ttl,a.max_reads)
            print("Read-only role enabled.")
        elif a.cmd=="retire-key":
            from .lifecycle import retire
            print("Retire exact local provider reference",a.provider,a.ref)
            if input("Type RETIRE to remove local key and stop associated roles: ")!="RETIRE":return
            result=retire(v,o,a.provider,a.ref)
            print("Retired locally. Separately revoke provider credential.")
            if not result["audit_recorded"]:print("AUDIT CAPACITY: safety action committed without audit entry; stop and inspect.")
        elif a.cmd=="import-meta":
            from .meta import import_token
            import_token(v,o,a.ref,private_read(a.file,4096).decode().strip())
            print("Encrypted Meta Page token imported.")
        elif a.cmd=="grant-meta":
            from .meta import grant
            print("Standing read-only Meta Page role for page",a.page,"until",a.ttl,"seconds, maximum",a.max_reads,"reads")
            if input("Type GRANT READ to enable: ")!="GRANT READ":return
            grant(v,o,a.sid,a.ref,a.page,a.ttl,a.max_reads)
            print("Meta Page read-only role enabled.")
        elif a.cmd=="import-cloudflare":
            from .cloudflare import import_token
            import_token(v,o,a.ref,private_read(a.file,300).decode().strip())
            print("Encrypted Cloudflare token imported.")
        elif a.cmd=="grant-cloudflare":
            from .cloudflare import grant
            print("Standing read-only role for zone",a.zone,"until",a.ttl,"seconds, maximum",a.max_reads,"reads")
            if input("Type GRANT READ to enable: ")!="GRANT READ":return
            grant(v,o,a.sid,a.ref,a.zone,a.ttl,a.max_reads)
            print("Cloudflare read-only role enabled.")
        elif a.cmd=="developer-session":
            from .proposals import configure,policy_validate
            policy=policy_validate(json.loads(private_read(a.policy,600000)))
            print(json.dumps(policy,indent=2))
            if input("Type ENABLE AUTO or ENABLE MANUAL as shown: ")!=("ENABLE AUTO" if policy["auto"] else "ENABLE MANUAL"):return
            sess=v.open_session(o,a.agent,a.context,ttl=900,purpose="github.publish")
            configure(v,o,sess["session_id"],policy,a.github_ttl)
            fd=os.open(a.output,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,"w") as f:json.dump(sess,f)
            print("Scoped developer session written privately.")
        else:
            sess=v.open_session(o,a.agent,a.context,ttl=900,purpose="github.publish")
            v.allow(o,sess["session_id"],a.ref,"github.publish")
            fd=os.open(a.output,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
            with os.fdopen(fd,"w") as f:json.dump(sess,f)
            print("15-minute publication session written privately.")
    except Exception:raise SystemExit("Admin operation failed; check local input/permissions. No credential details printed.") from None
if __name__=="__main__":main()
