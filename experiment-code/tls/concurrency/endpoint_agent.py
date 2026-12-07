"""Owned TLS endpoint service. Inert on import; invoked only by locked root runner.

Never changes network policy, system configuration, existing daemons or libraries.
Owns only children started here and one new /dev/shm directory. EOF cleans children.
"""
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import queue
import re
import subprocess
import sys
import threading
import time

OWN = Path('/dev/shm/clean-tls-concurrent-20261013-v4')
MODES = {'refc': 'liboqs-ref', 'kemneon': 'liboqs-kem-neon', 'fullneon': 'liboqs-neon'}
PORT = 14559


def digest(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def run(argv, **kw):
    p = subprocess.run(argv, capture_output=True, text=True, timeout=30, **kw)
    if p.returncode:
        raise RuntimeError('Command failed: ' + argv[0])
    return p.stdout


def identity(pid):
    proc = Path('/proc') / str(pid)
    stat = (proc / 'stat').read_text().rsplit(')', 1)[1].split()
    return dict(pid=pid, starttime=int(stat[19]), exe=os.readlink(proc / 'exe'),
                argv=(proc / 'cmdline').read_bytes().decode().rstrip('\0').split('\0'),
                affinity=sorted(os.sched_getaffinity(pid)),nice=os.getpriority(os.PRIO_PROCESS,pid))


def network():
    return {name: run(argv) for name, argv in {
        'addresses': ['ip','-o','addr','show','dev','ens160'],
        'link': ['ip','-d','link','show','dev','ens160'],
        'qdisc': ['tc','qdisc','show','dev','ens160'],
        'offloads': ['ethtool','-k','ens160']}.items()}


def same_network(before, after):
    # DHCP countdown is not a configuration change. Preserve both raw snapshots.
    def normalize(value):
        return re.sub(r'(valid_lft|preferred_lft) \d+sec', r'\1 <lease>sec', value)
    return {k:normalize(v) for k,v in before.items()} == {k:normalize(v) for k,v in after.items()}


class Endpoint:
    def __init__(self):
        self.children = {}
        self.initialized = False
        self.disconnected = threading.Event()
        self.reclaimable = {}

    @staticmethod
    def capture_ready(log_text, open_files, destination):
        return bool(re.search(r'listening on ens160,', log_text)) and str(destination) in open_files

    def init(self, req):
        if self.initialized or OWN.exists():
            raise RuntimeError('Exclusive endpoint directory already exists')
        if req['role'] not in ('client', 'server'):
            raise ValueError('Bad endpoint role')
        self.role, self.lock = req['role'], req['lock']
        self.root = Path(self.lock['root'])
        expected = '/dev/shm/tls-clean2-20260923' if self.role == 'client' else '/dev/shm/tls-role-20260923'
        if str(self.root) != expected:
            raise ValueError('Wrong role root')
        self.check_inputs()
        self.before = network()
        stat = os.statvfs('/dev/shm')
        if stat.f_bavail * stat.f_frsize < 32 * 1024 * 1024:
            raise RuntimeError('At least32MiB free tmpfs required before staging')
        stat = os.statvfs('/tmp')
        if stat.f_bavail * stat.f_frsize < 16 * 1024 * 1024:
            raise RuntimeError('At least16MiB ordinary temp disk required')
        if ('mtu 1500 ' not in self.before['link'] or 'netem' in self.before['qdisc']
                or 'generic-receive-offload: off' not in self.before['offloads']):
            raise RuntimeError('Unexpected endpoint network')
        if re.search(r':14559\s', run(['ss','-ltn'])):
            raise RuntimeError('Dedicated TLS port occupied')
        OWN.mkdir()
        self.initialized = True
        allowed = {'handshake_client.c', 'worker_coordinator.py', 'concurrency_contract.py'}
        if set(req['files']) != allowed:
            raise ValueError('Wrong staged files')
        for name, row in req['files'].items():
            raw = base64.b64decode(row['base64'], validate=True)
            if hashlib.sha256(raw).hexdigest() != row['sha256']:
                raise ValueError('Staging identity failed')
            with (OWN / name).open('xb') as stream:
                stream.write(raw)
        compilation = None
        if self.role == 'client':
            for directory, wanted in self.lock['headers'].items():
                root=Path(directory)
                rows={str(p.relative_to(root)):digest(p) for p in sorted(root.rglob('*')) if p.is_file()}
                actual=dict(files=len(rows),sha256=hashlib.sha256(
                    json.dumps(rows,sort_keys=True,separators=(',',':')).encode()).hexdigest())
                if actual!=wanted or not actual['files']:
                    raise RuntimeError('Compiler header inputs changed')
            cmd = ['/usr/bin/aarch64-linux-gnu-gcc-9','-O3','-Wall','-Wextra','-Werror',
                   '-I'+str(self.root/'install/include'),str(OWN/'handshake_client.c'),
                   '-L'+str(self.root/'install/lib'),'-Wl,-rpath,'+str(self.root/'install/lib'),
                   '-lssl','-lcrypto','-o',str(OWN/'handshake_client')]
            compiler_env=dict(PATH='/usr/bin:/bin',LANG='C',LC_ALL='C')
            proc=subprocess.run(cmd,capture_output=True,text=True,timeout=60,env=compiler_env)
            compilation=dict(argv=cmd,environment=compiler_env,returncode=proc.returncode,
                             stdout=proc.stdout,stderr=proc.stderr)
            if proc.returncode:
                error=RuntimeError('Pinned compilation failed')
                error.evidence=compilation
                raise error
            compilation['binary_sha256']=digest(OWN/'handshake_client')
            self.client_sha = compilation['binary_sha256']
            sys.path.insert(0,str(OWN))
            import worker_coordinator
            self.coordinator = worker_coordinator
        return dict(before=self.before, compilation=compilation, identity=identity(os.getpid()),
                    placement_policy='inherited scheduler affinity; no added CPU occupancy or affinity changes',
                    process_inventory=run(['ps','-eww','-o','pid,ppid,ni,psr,comm']))

    def check_inputs(self):
        for row in self.lock['artifacts'].values():
            if row.get('missing') or digest(row['path']) != row['sha256']:
                raise RuntimeError('Pinned endpoint artifact changed')
        for row in self.lock['public_certificates']:
            if not row.get('missing') and digest(row['path']) != row['sha256']:
                raise RuntimeError('Pinned public certificate changed')

    def environment(self, mode):
        return dict(PATH='/usr/bin:/bin',LANG='C',LC_ALL='C',
                    OPENSSL_CONF=str(self.root/'test-env/openssl.cnf'),
                    OPENSSL_MODULES=str(self.root/'install/lib/ossl-modules'),
                    LD_LIBRARY_PATH=str(self.root/'install/lib')+':'+str(self.root/MODES[mode]/'lib'))

    def maps(self, pid, mode, executable, executable_sha):
        ident = identity(pid)
        if ident['exe'] != str(executable) or digest(ident['exe']) != executable_sha:
            raise RuntimeError('Owned executable mismatch')
        rows = (Path('/proc')/str(pid)/'maps').read_text().splitlines()
        paths = sorted({r.split()[-1] for r in rows if '/' in r.split()[-1]})
        expected = {str(Path(self.lock['artifacts'][key]['path']).resolve()):self.lock['artifacts'][key]['sha256']
                    for key in ('libssl','libcrypto','libcrypto_legacy','provider','liboqs_'+mode)}
        actual = {p:digest(p) for p in paths if any(s in Path(p).name for s in
                  ('libssl.so','libcrypto.so','liboqs.so','oqsprovider.so'))}
        if actual != expected:
            raise RuntimeError('Actual mapped library mismatch')
        return dict(valid=True, identity=ident, artifacts=actual)

    def stop_child(self, name):
        child = self.children[name]
        p = child['process']
        # Direct unreaped Popen child ownership prevents PID reuse, even if exited.
        if p.poll() is None:
            p.send_signal(2 if name == 'capture' else 15)
            try:
                p.wait(timeout=8)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait(timeout=3)
        for stream in child['streams']:
            stream.close()
        row = dict(identity=child['identity'], returncode=p.returncode)
        del self.children[name]
        return row

    def server_start(self, req):
        if self.role != 'server' or self.children:
            raise RuntimeError('Wrong server lifecycle')
        self.check_inputs()
        mode, tag = req['mode'], req['tag']
        if mode not in MODES or not re.fullmatch(r'[a-z0-9-]+',tag):
            raise ValueError('Invalid server cell')
        log = (OWN/(tag+'.server.log')).open('xb')
        exe = self.root/'install/bin/openssl'
        argv = [str(exe),'s_server','-accept','192.0.2.130:'+str(PORT),'-tls1_3',
                '-groups','mlkem768','-cert',str(self.root/'server-valid.crt'),
                '-key',str(self.root/'server-valid.key'),'-www','-quiet','-num_tickets','0']
        p = subprocess.Popen(argv,env=self.environment(mode),stdin=subprocess.DEVNULL,
                             stdout=log,stderr=log)
        self.children['server'] = dict(process=p,streams=[log],identity=dict(pid=p.pid),tag=tag)
        try:
            self.children['server']['identity'] = identity(p.pid)
            time.sleep(.5)
            if p.poll() is not None:
                raise RuntimeError('TLS server exited at start')
            result = self.maps(p.pid,mode,exe,self.lock['artifacts']['openssl']['sha256'])
            if not re.search(r'192\.168\.113\.130:14559\s',run(['ss','-ltn'])):
                raise RuntimeError('TLS server not listening')
            return result
        except BaseException as exc:
            self.stop_child('server')
            exc.evidence = dict(server_log=(OWN/(tag+'.server.log')).read_text(),
                                failure_detail=str(exc), argv=argv)
            raise

    def server_stop(self):
        tag=self.children['server']['tag']
        result=self.stop_child('server')
        path=OWN/(tag+'.server.log')
        result['log']=path.read_text()
        result['log_sha256']=digest(path)
        return result

    def capture_start(self, req):
        if 'capture' in self.children:
            raise RuntimeError('Capture already owned')
        stat = os.statvfs(OWN)
        if stat.f_bavail * stat.f_frsize < 32 * 1024 * 1024:
            raise RuntimeError('Insufficient free tmpfs for next capture')
        tag = req['tag']
        if not re.fullmatch(r'[a-z0-9-]+',tag):
            raise ValueError('Invalid capture tag')
        path = OWN/(tag+'.pcap')
        if path.exists():
            raise RuntimeError('Capture exists')
        log = (OWN/(tag+'.capture.log')).open('xb')
        argv=['/usr/sbin/tcpdump','-i','ens160','-s','0','-U','-w',str(path),'tcp','port',str(PORT)]
        p = subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=log,stderr=log)
        self.children['capture'] = dict(process=p,streams=[log],identity=dict(pid=p.pid),tag=tag)
        try:
            # Liveness alone does not mean libpcap has activated the interface
            # and installed its filter. Do not release any worker until tcpdump
            # announces listening and owns the intended dump file descriptor.
            deadline = time.monotonic() + 10
            while True:
                if p.poll() is not None:
                    raise RuntimeError('Capture exited before readiness')
                if self.disconnected.is_set():
                    raise RuntimeError('Control disconnected before capture readiness')
                text = (OWN/(tag+'.capture.log')).read_text()
                opened = []
                for fd in (Path('/proc')/str(p.pid)/'fd').iterdir():
                    try: opened.append(os.readlink(fd))
                    except FileNotFoundError: pass
                if self.capture_ready(text, opened, path):
                    ident = identity(p.pid)
                    if ident['exe'] != '/usr/sbin/tcpdump' or p.poll() is not None:
                        raise RuntimeError('Capture readiness identity mismatch')
                    self.children['capture']['identity'] = ident
                    return dict(ident, ready=True, readiness_log=text,
                                dump_fd_verified=True, ready_raw_ns=time.clock_gettime_ns(time.CLOCK_MONOTONIC_RAW))
                if time.monotonic() >= deadline:
                    raise RuntimeError('Capture readiness timeout')
                time.sleep(.05)
        except BaseException as exc:
            stopped = self.stop_child('capture')
            exc.evidence = dict(stopped=stopped, capture_log=(OWN/(tag+'.capture.log')).read_text(),
                                pcap_bytes=path.stat().st_size if path.exists() else None,
                                failure_detail=str(exc))
            raise

    def capture_stop(self):
        tag = self.children['capture']['tag']
        stopped = self.stop_child('capture')
        log = (OWN/(tag+'.capture.log')).read_text()
        match = re.search(r'(\d+) packets dropped by kernel',log)
        path = OWN/(tag+'.pcap')
        if not match or int(match[1]) != 0 or stopped['returncode'] != 0 or not path.exists() or path.stat().st_size < 24:
            exc = RuntimeError('Capture drop/exit/file gate failed')
            exc.evidence = dict(stopped=stopped,capture_log=log,
                                pcap_bytes=path.stat().st_size if path.exists() else None)
            raise exc
        path.chmod(0o644)
        result = dict(stopped=stopped,stats=log,path=str(path),sha256=digest(path),size=path.stat().st_size)
        self.reclaimable[str(path)] = dict(sha256=result['sha256'],size=result['size'])
        return result

    def capture_reclaim(self, req):
        # Caller requests this only after durable local transfer/hash validation.
        # Only a capture completed by this endpoint session is eligible.
        path=Path(req['path'])
        wanted=self.reclaimable.get(str(path))
        if ('capture' in self.children or path.parent!=OWN or path.is_symlink()
                or not wanted or req.get('sha256')!=wanted['sha256']
                or req.get('size')!=wanted['size']):
            raise RuntimeError('Unauthorized capture reclamation')
        if path.stat().st_size!=wanted['size'] or digest(path)!=wanted['sha256']:
            raise RuntimeError('Capture changed before reclamation')
        path.unlink()
        del self.reclaimable[str(path)]
        stat=os.statvfs(OWN)
        return dict(path=str(path),sha256=wanted['sha256'],size=wanted['size'],
                    removed=not path.exists(),free_bytes=stat.f_bavail*stat.f_frsize)

    def workers(self, req):
        if self.role != 'client':
            raise RuntimeError('Wrong client role')
        self.check_inputs()
        mode, count, c, tag = req['mode'], req['count'], req['concurrency'], req['tag']
        if mode not in MODES or count not in (16,24,200) or not re.fullmatch(r'[a-z0-9-]+',tag):
            raise ValueError('Invalid workload')
        from concurrency_contract import worker_counts
        counts = worker_counts(count,c)
        ca = '/dev/shm/tls-role-creds-valid-20260923/ca.crt'
        name = '192.0.2.130'
        if req.get('negative') == 'hostname':
            name = '192.0.2.1'
        elif req.get('negative') == 'ca':
            ca = '/etc/ssl/certs/ca-certificates.crt'
        elif req.get('negative') is not None:
            raise ValueError('Unknown negative control')
        prefixes = [tag+'-w'+str(i) for i in range(c)]
        exe = OWN/'handshake_client'
        commands = [[str(exe),'192.0.2.130',str(PORT),ca,'mlkem768',name,str(n),'32',prefix]
                    for n,prefix in zip(counts,prefixes)]
        try:
            return self.coordinator.run_workers(commands,count,c,prefixes,
                    lambda index,pid,ready:self.maps(pid,mode,exe,self.client_sha),
                    environments=[self.environment(mode) for _ in range(c)],
                    cancelled=self.disconnected.is_set)
        except self.coordinator.WorkerFailure as exc:
            if req.get('negative'):
                rows=[r for part in exc.evidence['worker_records'].values() for r in part]
                wanted = (64,) if req['negative']=='hostname' else (20,21)
                valid=(len(rows)==1 and rows[0]['status']=='failed'
                       and rows[0]['verify_result'] in wanted and rows[0]['tls_start_raw_ns'] is not None
                       and not exc.evidence.get('cleanup_errors')
                       and len(exc.evidence['maps'])==1
                       and len(exc.evidence['worker_terminals'])==1
                       and all(t['attempts']==1 and t['successes']==0
                               for t in exc.evidence['worker_terminals'].values()))
                return dict(negative_control=True,valid=valid,evidence=exc.evidence)
            raise

    def finish(self):
        errors=[]
        for name in list(self.children):
            try:
                self.stop_child(name)
            except Exception as exc:
                errors.append(dict(child=name,error_type=type(exc).__name__))
        if not self.initialized:
            return dict(restored=not errors,errors=errors)
        after=network()
        self.check_inputs()
        return dict(restored=not errors and same_network(self.before,after),errors=errors,
                    after=after,owned_children_remaining=list(self.children))


def main():
    endpoint=Endpoint()
    requests=queue.Queue()
    def reader():
        try:
            for line in sys.stdin:
                requests.put(line)
        finally:
            endpoint.disconnected.set()
            requests.put(None)
    threading.Thread(target=reader,daemon=True).start()
    print(json.dumps(dict(event='ready',identity=identity(os.getpid()))),flush=True)
    try:
        while not endpoint.disconnected.is_set():
            line=requests.get()
            if line is None: break
            request=json.loads(line)
            op=request['op']
            try:
                if op=='init': result=endpoint.init(request)
                elif not endpoint.initialized: raise RuntimeError('Endpoint not initialized')
                elif op=='server_start': result=endpoint.server_start(request)
                elif op=='server_stop': result=endpoint.server_stop()
                elif op=='server_log_mark':
                    time.sleep(.2)
                    result=dict(bytes=(OWN/(endpoint.children['server']['tag']+'.server.log')).stat().st_size)
                elif op=='capture_start': result=endpoint.capture_start(request)
                elif op=='capture_stop': result=endpoint.capture_stop()
                elif op=='capture_reclaim': result=endpoint.capture_reclaim(request)
                elif op=='workers': result=endpoint.workers(request)
                elif op=='checkpoint':
                    endpoint.check_inputs()
                    result=dict(restored=not endpoint.children and same_network(endpoint.before,network()),
                                owned_children_remaining=list(endpoint.children))
                elif op=='finish':
                    result=endpoint.finish()
                    print(json.dumps(dict(ok=True,op=op,result=result)),flush=True)
                    return
                else: raise ValueError('Unknown endpoint request')
                print(json.dumps(dict(ok=True,op=op,result=result)),flush=True)
            except Exception as exc:
                result=dict(ok=False,op=op,error_type=type(exc).__name__)
                if hasattr(exc,'evidence'): result['evidence']=exc.evidence
                try: result['restoration']=endpoint.finish()
                except Exception as cleanup_exc:
                    result['restoration']=dict(restored=False,error_type=type(cleanup_exc).__name__)
                print(json.dumps(result),flush=True)
                return
    finally:
        endpoint.finish()


if __name__=='__main__':
    main()
