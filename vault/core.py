"""Trusted local broker. No secret-read API is exposed."""
import base64, hashlib, hmac, json, os, re, secrets, sqlite3, time, uuid, stat, fcntl
from pathlib import Path
from contextlib import contextmanager
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

AUDIT_LIMIT=100000

class VaultError(Exception):
    def __init__(self, code, status=400):
        self.code, self.status = code, status

def now(): return int(time.time())
def token(): return secrets.token_urlsafe(32)
def digest(value):
    if not isinstance(value,str) or not 1<=len(value)<=256:raise VaultError("unauthorized",401)
    return hashlib.sha256(value.encode()).hexdigest()
def identifier(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,79}", value):
        raise VaultError("invalid_identifier")
    return value

# Immutable destinations/operations. No caller-supplied URL, headers, arguments or subprocess.
OPERATIONS = {"demo.verify": "local:synthetic-service", "github.publish": "https://api.github.com"}

class Vault:
    def __init__(self, directory, key_provider="macos-keychain", executor=None):
        from .keys import select
        from .executor import LocalExecutor
        self.executor=executor
        self._test_provider_imports = executor is not None and getattr(executor,"allow_provider",False)
        self.directory = Path(directory).absolute()
        self._check_ancestry(self.directory.parent)
        if self.directory.is_symlink():raise RuntimeError("vault directory cannot be a symlink")
        self.directory = self.directory.resolve()
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        info=self.directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.getuid() or info.st_mode & 0o077:
            raise RuntimeError("vault directory must be owner-private (0700)")
        self.db=self.directory/"vault.sqlite3"
        self.key_path=self.directory/"master.key"
        provider=select(key_provider) if isinstance(key_provider,str) else key_provider
        self.key_provider=provider.name
        self._provider=provider
        self.executor=self.executor or LocalExecutor(allow_provider=provider.name!="dev-file" and not getattr(provider,"synthetic_only",False))
        if getattr(provider,"synthetic_only",False) and getattr(self.executor,"allow_provider",True):raise RuntimeError("disposable backend cannot execute providers")
        fd=os.open(self.directory/".init.lock",os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,"rb+") as lock:
            self._check_private_stat(os.fstat(lock.fileno()))
            fcntl.flock(lock,fcntl.LOCK_EX)
            self._initialize(provider)
    @staticmethod
    def _check_ancestry(path):
        # Canonical system aliases (e.g. /var on macOS) are permitted only
        # when their parent chain and resolved target are trusted.
        for ancestor in reversed((path,*path.parents)):
            if not ancestor.exists():continue
            info=ancestor.lstat()
            if stat.S_ISLNK(info.st_mode):
                if info.st_uid!=0:raise RuntimeError("untrusted vault ancestor link")
                Vault._check_ancestry(ancestor.resolve())
                continue
            if not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0,os.getuid()):
                raise RuntimeError("untrusted vault ancestor")
            if info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX:
                raise RuntimeError("writable vault ancestor")
    @staticmethod
    def _check_private_stat(info):
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or info.st_mode&0o077 or info.st_nlink!=1:
            raise RuntimeError("vault state must be owner-private regular file")
    def _check_state(self):
        self._check_ancestry(self.directory.parent)
        info=self.directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.getuid() or info.st_mode&0o077:
            raise RuntimeError("vault directory must be owner-private (0700)")
        for suffix in ("","-journal","-wal","-shm"):
            path=Path(str(self.db)+suffix)
            if path.exists() or path.is_symlink():self._check_private_stat(path.lstat())
    def require_provider_import(self):
        if getattr(self._provider,"synthetic_only",False):raise VaultError("disposable_provider_import_denied",403)
        if self.key_provider=="dev-file" and not self._test_provider_imports:
            raise VaultError("dev_file_provider_import_denied",403)
    def stop(self,owner):
        # Irreversible for this database; new work requires fresh state.
        with self.tx() as c:
            self.owner(c,owner)
            c.execute("insert or ignore into meta values('broker_stopped','1')")
            c.execute("update session set revoked=1")
            recorded=self.safety_audit(c,"broker_stopped")
        return {"status":"stopped","in_flight_may_continue":True,"audit_recorded":recorded}
    def _claim_guard(self,c):
        if c.execute("select 1 from meta where name='broker_stopped'").fetchone():
            raise VaultError("broker_stopped",403)
        if self.key_provider!="dev-file":
            try:
                actual=self._provider.load(self.directory,True)
                if not hmac.compare_digest(actual,self.key):raise ValueError()
            except Exception:raise VaultError("key_unavailable",403) from None
    def _initialize(self,provider):
        self._check_state()
        existing=self.db.exists() or self.db.is_symlink()
        if existing:
            info=self.db.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or info.st_mode&0o077 or info.st_nlink!=1:
                raise RuntimeError("vault database must be owner-private regular file")
        self.key=provider.load(self.directory,existing)
        if not isinstance(self.key,bytes) or len(self.key)!=32:raise RuntimeError("invalid master key")
        # Verify persisted provider and a key check before schema changes or any operation.
        check=hmac.new(self.key,b"mcp-vault-master-check-v1",hashlib.sha256).hexdigest()
        if existing:
            with sqlite3.connect(self.db) as c:
                try: rows=dict(c.execute("select name,value from meta where name in ('key_provider','key_check')"))
                except sqlite3.Error:raise RuntimeError("unrecognized vault database") from None
                if rows:
                    if rows.get("key_provider")!=provider.name or not hmac.compare_digest(rows.get("key_check",""),check):raise RuntimeError("key provider or master key mismatch")
                elif provider.name!="dev-file":raise RuntimeError("legacy database: create a fresh Keychain vault")
                else:
                    # Legacy dev vault must have authentic first audit entry before binding.
                    first=c.execute("select timestamp,actor,event,request_id,detail,previous,mac from audit order by seq limit 1").fetchone()
                    if first:
                        payload=json.dumps(list(first[:6]),separators=(",",":"))
                        mac=hmac.new(self.key,b"audit-v1:"+payload.encode(),hashlib.sha256).hexdigest()
                        if not hmac.compare_digest(first[6],mac):raise RuntimeError("legacy master key mismatch")
        else:
            fd=os.open(self.db,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600);os.close(fd)
        with self.tx() as c:
            c.executescript("""
            create table if not exists meta(name text primary key, value text not null);
            create table if not exists secret(ref text primary key, nonce blob, ciphertext blob);
            create table if not exists campaign_draft(id text primary key,sid text,body text);
            create table if not exists retired_key(provider text,ref text,retired integer, primary key(provider,ref));
            create table if not exists meta_campaign_key(ref text primary key, nonce blob, ciphertext blob);
            create table if not exists meta_campaign_role(sid text primary key,ref text,page text,expires integer,max_reads integer,used integer,revoked integer);
            create table if not exists meta_campaign_read(id text primary key,sid text,page text,status text);
            create table if not exists meta_ads_key(ref text primary key, nonce blob, ciphertext blob);
            create table if not exists meta_ads_role(sid text primary key,ref text,page text,expires integer,max_reads integer,used integer,revoked integer);
            create table if not exists meta_ads_read(id text primary key,sid text,page text,status text);
            create table if not exists instagram_key(ref text primary key, nonce blob, ciphertext blob);
            create table if not exists instagram_role(sid text primary key,ref text,page text,expires integer,max_reads integer,used integer,revoked integer);
            create table if not exists instagram_read(id text primary key,sid text,page text,status text);
            create table if not exists meta_key(ref text primary key, nonce blob, ciphertext blob);
            create table if not exists meta_role(sid text primary key,ref text,page text,expires integer,max_reads integer,used integer,revoked integer);
            create table if not exists meta_read(id text primary key,sid text,page text,status text);
            create table if not exists cloudflare_key(ref text primary key, nonce blob, ciphertext blob);
            create table if not exists cloudflare_role(sid text primary key,ref text,zone text,expires integer,max_reads integer,used integer,revoked integer);
            create table if not exists cloudflare_read(id text primary key,sid text,zone text,status text);
            create table if not exists github_role_expiry(sid text primary key,expires integer);
            create table if not exists github_role_revoked(sid text primary key);
            create table if not exists developer_policy(sid text primary key,policy text not null,used integer not null);
            create table if not exists github_consumed(ref text primary key, request_id text not null);
            create table if not exists github_key(ref text primary key, nonce blob, ciphertext blob);
            create table if not exists session_purpose(id text primary key, purpose text not null);
            create table if not exists github_job(ref text primary key, description text not null);
            create table if not exists agent(id text primary key, revoked integer default 0);
            create table if not exists session(id text primary key, agent text, context text, token_hash text, expires integer, revoked integer default 0);
            create table if not exists grant_rule(agent text, session text, ref text, operation text, primary key(agent,session,ref,operation));
            create table if not exists request(id text primary key, agent text, session text, ref text, operation text, destination text, status text, expires integer, created integer);
            create table if not exists audit(seq integer primary key autoincrement, timestamp integer, actor text, event text, request_id text, detail text, previous text, mac text);
            """)
            c.execute("insert or ignore into meta(name,value) values('key_provider',?)",(provider.name,))
            c.execute("insert or ignore into meta(name,value) values('key_check',?)",(check,))
    @contextmanager
    def tx(self):
        self._check_state()
        c = sqlite3.connect(self.db, isolation_level=None, timeout=15)
        c.row_factory = sqlite3.Row
        try:
            c.execute("BEGIN IMMEDIATE")
            yield c
            if c.in_transaction: c.commit()
        except BaseException:
            if c.in_transaction: c.rollback()
            raise
        finally: c.close()
    def bootstrap(self):
        with self.tx() as c:
            if c.execute("select 1 from meta where name='owner_hash'").fetchone(): raise VaultError("already_initialized", 409)
            value = token()
            c.execute("insert into meta values('owner_hash',?)", (digest(value),))
            self.audit(c,"owner","initialized")
            return value
    def owner(self,c,credential):
        row = c.execute("select value from meta where name='owner_hash'").fetchone()
        if not row or not hmac.compare_digest(row[0],digest(credential)): raise VaultError("unauthorized",401)
    def audit(self,c,actor,event,request_id="",detail=""):
        if c.execute("select coalesce(max(seq),0) from audit").fetchone()[0]>=AUDIT_LIMIT:raise VaultError("audit_capacity",503)
        prev=c.execute("select mac from audit order by seq desc limit 1").fetchone()
        previous=prev[0] if prev else ""
        stamp=now()
        payload=json.dumps([stamp,actor,event,request_id,detail,previous],separators=(",",":"))
        mac=hmac.new(self.key,b"audit-v1:"+payload.encode(),hashlib.sha256).hexdigest()
        c.execute("insert into audit(timestamp,actor,event,request_id,detail,previous,mac) values(?,?,?,?,?,?,?)",(stamp,actor,event,request_id,detail,previous,mac))
    def safety_audit(self,c,event,detail=""):
        """Safety actions commit even at capacity. Persistent alert is not an audit entry."""
        try:self.audit(c,"owner",event,detail=detail);return True
        except VaultError as exc:
            if exc.code!="audit_capacity":raise
            c.execute("insert or ignore into meta values('audit_safety_gap','1')")
            return False
    def verify_audit(self,owner):
        with self.tx() as c:
            self.owner(c,owner); prev=""; expected=1
            if c.execute("select 1 from meta where name='audit_safety_gap'").fetchone():return False
            for row in c.execute("select * from audit order by seq"):
                payload=json.dumps([row["timestamp"],row["actor"],row["event"],row["request_id"],row["detail"],row["previous"]],separators=(",",":"))
                mac=hmac.new(self.key,b"audit-v1:"+payload.encode(),hashlib.sha256).hexdigest()
                if row["seq"]!=expected or row["previous"]!=prev or not hmac.compare_digest(row["mac"],mac): return False
                prev=mac; expected+=1
            return True
    def put(self,owner,ref,value):
        ref=identifier(ref)
        if not isinstance(value,str) or "PRIVATE KEY-----" in value or not 1<=len(value)<=8192: raise VaultError("invalid_secret")
        nonce=os.urandom(12)
        with self.tx() as c:
            self.owner(c,owner)
            if c.execute("select 1 from secret where ref=?",(ref,)).fetchone(): raise VaultError("reference_exists",409)
            c.execute("insert into secret values(?,?,?)",(ref,nonce,AESGCM(self.key).encrypt(nonce,value.encode(),("secret-v1:"+ref).encode())))
            self.audit(c,"owner","secret_created",detail=ref)
    def import_github_key(self,owner,ref,pem):
        self.require_provider_import()
        from cryptography.hazmat.primitives.serialization import load_pem_private_key
        from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
        ref=identifier(ref)
        try:
            k=load_pem_private_key(pem,None)
            if not isinstance(k,RSAPrivateKey) or k.key_size<2048:raise ValueError()
        except Exception:raise VaultError("invalid_github_key") from None
        nonce=os.urandom(12)
        with self.tx() as c:
            self.owner(c,owner)
            if c.execute("select 1 from retired_key where provider='github' and ref=?",(ref,)).fetchone():raise VaultError("retired_reference",409)
            if c.execute("select 1 from github_key where ref=?",(ref,)).fetchone():raise VaultError("reference_exists",409)
            c.execute("insert into github_key values(?,?,?)",(ref,nonce,AESGCM(self.key).encrypt(nonce,pem,("github-key-v1:"+ref).encode())))
            self.audit(c,"owner","github_key_imported",detail=ref)
    def put_github_job(self,owner,ref,job):
        from .github import validate, describe
        try: validate(job); summary=describe(job)
        except Exception:raise VaultError("invalid_github_job")
        ref=identifier(ref); nonce=os.urandom(12)
        with self.tx() as c:
            self.owner(c,owner)
            if c.execute("select 1 from secret where ref=?",(ref,)).fetchone():raise VaultError("reference_exists",409)
            if not c.execute("select 1 from github_key where ref=?",(job["key_ref"],)).fetchone():raise VaultError("key_missing",404)
            ciphertext=AESGCM(self.key).encrypt(nonce,json.dumps(job).encode(),("secret-v1:"+ref).encode())
            c.execute("insert into secret values(?,?,?)",(ref,nonce,ciphertext))
            c.execute("insert into github_job values(?,?)",(ref,json.dumps(summary)))
            self.audit(c,"owner","github_job_staged",detail=ref)
        return summary
    def register(self,owner,agent):
        agent=identifier(agent)
        with self.tx() as c:
            self.owner(c,owner)
            if c.execute("select 1 from agent where id=?",(agent,)).fetchone(): raise VaultError("agent_exists",409)
            c.execute("insert into agent(id) values(?)",(agent,))
            self.audit(c,"owner","agent_registered",detail=agent)
    def open_session(self,owner,agent,context,ttl=3600,purpose="demo.verify"):
        agent=identifier(agent); context=identifier(context)
        if purpose not in OPERATIONS:raise VaultError("invalid_purpose")
        if not 1<=ttl<=86400: raise VaultError("invalid_ttl")
        value=token(); sid=uuid.uuid4().hex
        with self.tx() as c:
            self.owner(c,owner)
            self._claim_guard(c)
            if not c.execute("select 1 from agent where id=? and revoked=0",(agent,)).fetchone(): raise VaultError("agent_missing",404)
            c.execute("insert into session values(?,?,?,?,?,0)",(sid,agent,context,digest(value),now()+ttl))
            c.execute("insert into session_purpose values(?,?)",(sid,purpose))
            self.audit(c,"owner","session_created",detail=sid)
        return {"session_id":sid,"session_token":value,"expires":now()+ttl}
    def session(self,c,credential):
        row=c.execute("select s.* from session s join agent a on a.id=s.agent where s.token_hash=? and s.revoked=0 and a.revoked=0 and s.expires>?",(digest(credential),now())).fetchone()
        if not row: raise VaultError("unauthorized",401)
        self._claim_guard(c)
        return row
    def allow(self,owner,sid,ref,operation):
        sid=identifier(sid); ref=identifier(ref)
        if operation not in OPERATIONS: raise VaultError("unsupported_operation")
        with self.tx() as c:
            self.owner(c,owner)
            s=c.execute("select * from session where id=? and revoked=0 and expires>?",(sid,now())).fetchone()
            if not s or not c.execute("select 1 from secret where ref=?",(ref,)).fetchone(): raise VaultError("scope_missing",404)
            if c.execute("select 1 from developer_policy where sid=?",(sid,)).fetchone():raise VaultError("immutable_policy",403)
            if not self.purpose_allows(c,sid,operation):raise VaultError("purpose_denied",403)
            if operation=="github.publish":
                jobrow=c.execute("select description from github_job where ref=?",(ref,)).fetchone()
                if not jobrow or not c.execute("select 1 from github_key where ref=?",(json.loads(jobrow[0]).get("key_ref"),)).fetchone():raise VaultError("scope_missing",404)
            if operation=="demo.verify" and c.execute("select 1 from github_job where ref=?",(ref,)).fetchone():raise VaultError("scope_missing",404)
            c.execute("insert or ignore into grant_rule values(?,?,?,?)",(s["agent"],sid,ref,operation))
            self.audit(c,"owner","scope_granted",detail=f"{sid}:{ref}:{operation}")
    def revoke(self,owner,sid):
        sid=identifier(sid)
        with self.tx() as c:
            self.owner(c,owner); c.execute("update session set revoked=1 where id=?",(sid,))
            c.execute("update request set status='revoked' where session=? and status in ('pending','approved')",(sid,))
            recorded=self.safety_audit(c,"session_revoked",detail=sid)
        return {"status":"revoked","audit_recorded":recorded}
    def revoke_github_role(self,owner,sid):
        sid=identifier(sid)
        with self.tx() as c:
            self.owner(c,owner);c.execute("insert or ignore into github_role_revoked values(?)",(sid,))
            c.execute("update request set status='revoked' where session=? and operation='github.publish' and status in ('pending','approved')",(sid,))
            recorded=self.safety_audit(c,"github_role_revoked",detail=sid)
        return {"status":"revoked","audit_recorded":recorded}
    def purpose_allows(self,c,sid,operation):
        row=c.execute("select purpose from session_purpose where id=?",(sid,)).fetchone()
        return operation==(row[0] if row else "demo.verify") and not (operation=="github.publish" and (c.execute("select 1 from github_role_revoked where sid=?",(sid,)).fetchone() or c.execute("select 1 from github_role_expiry where sid=? and expires<=?",(sid,now())).fetchone()))
    def permitted(self,c,s,ref,operation):
        return operation in OPERATIONS and self.purpose_allows(c,s["id"],operation) and not (operation=="github.publish" and c.execute("select 1 from github_consumed where ref=?",(ref,)).fetchone()) and c.execute("select 1 from grant_rule where agent=? and session=? and ref=? and operation=?",(s["agent"],s["id"],ref,operation)).fetchone()
    def request(self,credential,ref,operation,request_id):
        ref=identifier(ref); operation=identifier(operation); rid=identifier(request_id)
        with self.tx() as c:
            s=self.session(c,credential)
            if c.execute("select 1 from developer_policy where sid=?",(s["id"],)).fetchone() or not self.permitted(c,s,ref,operation):
                self.audit(c,s["agent"],"denied",rid,"policy_denied"); outcome="denied"
            elif c.execute("select 1 from request where id=?",(rid,)).fetchone():
                self.audit(c,s["agent"],"denied",rid,"duplicate_request"); outcome="duplicate"
            else:
                c.execute("insert into request values(?,?,?,?,?,?,?,?,?)",(rid,s["agent"],s["id"],ref,operation,OPERATIONS[operation],"pending",min(now()+300,s["expires"]),now()))
                self.audit(c,s["agent"],"requested",rid); outcome="pending"
        if outcome!="pending": raise VaultError(outcome,403 if outcome=="denied" else 409)
        return {"request_id":rid,"status":outcome}
    def decide(self,owner,rid,approve):
        rid=identifier(rid)
        with self.tx() as c:
            self.owner(c,owner)
            r=c.execute("select * from request where id=? and status='pending' and expires>?",(rid,now())).fetchone()
            if not r: raise VaultError("request_not_pending",409)
            status="approved" if approve else "denied"
            c.execute("update request set status=? where id=?",(status,rid))
            self.audit(c,"owner",status,rid)
        return {"request_id":rid,"status":status}
    def execute(self,credential,rid):
        rid=identifier(rid); error=None; result=None
        with self.tx() as c:
            s=self.session(c,credential)
            r=c.execute("select * from request where id=? and session=? and agent=?",(rid,s["id"],s["agent"])).fetchone()
            if not r or r["status"]!="approved" or r["expires"]<=now() or not self.permitted(c,s,r["ref"],r["operation"]):
                self.audit(c,s["agent"],"execution_denied",rid); error=VaultError("not_authorized",403)
            else:
                # Consume approval and immutable publication job even if decrypt fails.
                if r["operation"]=="github.publish":c.execute("insert into github_consumed values(?,?)",(r["ref"],rid))
                c.execute("update request set status='consumed' where id=?",(rid,))
                self.audit(c,s["agent"],"consumed",rid)
                c.commit()
                # Durable consume prevents replay on crash; revoke is not retroactive for in-flight requests.
                c.execute("BEGIN IMMEDIATE")
                try:
                    row=c.execute("select * from secret where ref=?",(r["ref"],)).fetchone()
                    plaintext=AESGCM(self.key).decrypt(row["nonce"],row["ciphertext"],("secret-v1:"+r["ref"]).encode())
                    # Demo service verifies that a secret was actually decrypted, but returns no data derived from it.
                    if not plaintext: raise ValueError()
                    if r["operation"]=="github.publish":
                        from .github import publish, describe
                        job=json.loads(plaintext)
                        staged=c.execute("select description from github_job where ref=?",(r["ref"],)).fetchone()
                        if not staged or json.loads(staged[0])!=describe(job):raise ValueError()
                        key=c.execute("select * from github_key where ref=?",(job["key_ref"],)).fetchone()
                        if not key:raise ValueError()
                        pem=AESGCM(self.key).decrypt(key["nonce"],key["ciphertext"],("github-key-v1:"+job["key_ref"]).encode())
                        result=self.executor.publish(job,pem)
                        del pem
                    else:result={"verified":True,"service":"synthetic-local"}
                    del plaintext
                    c.execute("update request set status='succeeded' where id=?",(rid,))
                    self.audit(c,s["agent"],"succeeded",rid,("token_revoked" if result.get("token_revoked") else "token_revocation_unverified") if r["operation"]=="github.publish" else "")
                except Exception as exc:
                    from .github import PublicationUncertain
                    if isinstance(exc,PublicationUncertain):
                        c.execute("update request set status='uncertain' where id=?",(rid,))
                        self.audit(c,s["agent"],"uncertain",rid,"reconcile_provider")
                        error=VaultError("publication_uncertain",502)
                    else:
                        c.execute("update request set status='failed' where id=?",(rid,))
                        self.audit(c,s["agent"],"failed",rid,"connector_failure")
                        error=VaultError("connector_failure",502)
        if error: raise error
        return {"request_id":rid,"status":"succeeded","result":result}
    def overview(self,owner):
        with self.tx() as c:
            self.owner(c,owner)
            def rows(q): return [dict(r) for r in c.execute(q)]
            return {"audit_safety_gap":bool(c.execute("select 1 from meta where name='audit_safety_gap'").fetchone()),"refs":[r["ref"] for r in rows("select ref from secret")],"agents":rows("select id,revoked from agent"),"sessions":rows("select id,agent,context,expires,revoked from session"),"requests":rows("select request.*,session.context from request join session on request.session=session.id order by created desc"),"github_jobs":[{"ref":r["ref"],"description":json.loads(r["description"])} for r in rows("select * from github_job")],"meta_campaign_roles":rows("select sid,page,expires,max_reads,used,revoked from meta_campaign_role"),"meta_ads_roles":rows("select sid,page,expires,max_reads,used,revoked from meta_ads_role"),"instagram_roles":rows("select sid,page,expires,max_reads,used,revoked from instagram_role"),"meta_roles":rows("select sid,page,expires,max_reads,used,revoked from meta_role"),"cloudflare_roles":rows("select sid,zone,expires,max_reads,used,revoked from cloudflare_role"),"github_roles":rows("select s.id as sid,e.expires,p.used,json_extract(p.policy,'$.max_changes') as max_changes,json_extract(p.policy,'$.auto') as auto from session s join developer_policy p on s.id=p.sid left join github_role_expiry e on e.sid=s.id"),"github_role_revoked":rows("select sid from github_role_revoked"),"audit":rows("select seq,timestamp,actor,event,request_id,detail from audit order by seq desc limit 100")}
