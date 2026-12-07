"""Explicit RPC operations for one isolated Chapter 7 run. Inert on import."""
import base64
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import tarfile
import time

ROOT = Path('/dev/shm/chapter7-fragyes-20261021-v3')
HOSTS = ('192.0.2.129', '192.0.2.130')
FULL = '3127ef3fd59d16ea4f5fd9c452afd5f044de1f43b666a68dfc8c078b03cc0e24'
RESTORE_SOURCES = ['/etc/swanctl/conf.d/mlkem768-slhdsa-frag.conf', '/etc/swanctl/conf.d/mlkem768-slhdsa.conf']

def digest(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()

def query(argv, timeout=20, env=None):
    p=subprocess.run(argv,stdin=subprocess.DEVNULL,capture_output=True,text=True,timeout=timeout,env=env)
    return dict(returncode=p.returncode,stdout=p.stdout,stderr=p.stderr)

def checked(argv, **kw):
    r=query(argv,**kw)
    if r['returncode']:raise RuntimeError('Checked command failed: '+json.dumps(r))
    return r

def identity(pid):
    p=Path('/proc')/str(pid)
    try:
        v=(p/'stat').read_text().rsplit(')',1)[1].split()
        if v[0]=='Z':return None
        return dict(pid=pid,starttime=int(v[19]),cmdline=[x.decode() for x in (p/'cmdline').read_bytes().split(bytes([0])) if x])
    except (FileNotFoundError,ProcessLookupError):return None

def journal(state):
    tmp=ROOT/('state-'+str(os.getpid())+'.next')
    with tmp.open('x') as f:
        json.dump(state,f,indent=2);f.flush();os.fsync(f.fileno())
    os.replace(tmp,ROOT/'state.json')

def settings():
    paths=[Path('/etc/strongswan.conf'),*Path('/etc/strongswan.d').rglob('*.conf'),*Path('/etc/swanctl/conf.d').glob('*.conf')]
    return {str(p):digest(p) for p in paths if p.is_file()}

def network():
    result={k:checked(v)['stdout'] for k,v in [('qdisc',['tc','qdisc','show','dev','ens160']),('offloads',['ethtool','-k','ens160'])]}
    addr=json.loads(checked(['ip','-j','addr','show','dev','ens160'])['stdout'])
    if len(addr)!=1:raise RuntimeError('Ambiguous interface inventory')
    result['topology']=dict(mtu=addr[0]['mtu'],operstate=addr[0]['operstate'],addresses=sorted([a['family'],a['local'],a['prefixlen']] for a in addr[0]['addr_info']))
    return result

def empty_original():
    sas=checked(['/usr/local/sbin/swanctl','--list-sas'])['stdout']
    state=checked(['ip','xfrm','state'])['stdout']
    if sas.strip() or state.strip():raise RuntimeError('Original IKE/XFRM state is not empty')

def stop(state, record, sig):
    current=identity(record['identity']['pid'])
    if current is None:
        record['exited']=True;journal(state);return
    if current['starttime']!=record['identity']['starttime'] or current['cmdline']!=record['argv']:
        raise RuntimeError('Process identity changed; no signal')
    if record.get('signal_sent'):raise RuntimeError('Prior signal unresolved; no repeated signal')
    record['signal_sent']=sig;journal(state)
    try:os.kill(current['pid'],getattr(signal,'SIG'+sig))
    except ProcessLookupError:
        if identity(current['pid']) is not None:raise RuntimeError('PID changed during signal race; exit not proven')
        record['exited']=True;journal(state);return
    deadline=time.monotonic()+10
    while time.monotonic()<deadline:
        if identity(current['pid']) is None:
            record['exited']=True;journal(state);return
        time.sleep(.05)
    raise RuntimeError('Exact process exit unconfirmed')

def start(state, records, key, argv, stdout, env, affinity, append=False, cwd='/'):
    """Register a gated child before it can exec or touch experiment sockets."""
    if key in records:raise RuntimeError('Process name already attempted')
    r,w=os.pipe();pid=os.fork()
    if pid==0:
        os.close(w)
        try:
            if os.read(r,1)!=b'G':os._exit(125)
            os.close(r);os.setsid();os.chdir(cwd);os.sched_setaffinity(0,affinity)
            flags=os.O_WRONLY|os.O_CREAT|(os.O_APPEND if append else os.O_EXCL)
            fd=os.open(str(stdout),flags,0o600);null=os.open('/dev/null',os.O_RDONLY)
            os.dup2(null,0);os.dup2(fd,1);os.dup2(fd,2)
            os.execve(argv[0],argv,env)
        except BaseException:os._exit(126)
    os.close(r)
    try:
        ident=identity(pid)
        if ident is None:raise RuntimeError('Gated process vanished')
        rec=dict(identity=ident,argv=argv,phase='gated',stdout=str(stdout));records[key]=rec;journal(state)
        rec['phase']='released';journal(state);os.write(w,b'G')
    finally:os.close(w)
    deadline=time.monotonic()+5
    while time.monotonic()<deadline:
        ident=identity(pid)
        if ident is None:raise RuntimeError('Owned process exited before ready')
        if ident['cmdline']==argv:
            rec['identity']=ident;rec['phase']='identity_confirmed';journal(state);return rec
        time.sleep(.02)
    raise RuntimeError('Owned process exec identity unconfirmed')

def original_environment(state):
    env=os.environ.copy()
    for k in ('STRONGSWAN_CONF','LD_LIBRARY_PATH','LD_PRELOAD'):
        env.pop(k,None)
    env.update(state['original_env'])
    return env

def initialize(host, expected):
    if ROOT.exists():raise RuntimeError('Run directory exists; no restart')
    if identity(expected['identity']['pid'])!=expected['identity']:raise RuntimeError('Original daemon identity differs')
    empty_original()
    if query(['pgrep','-x','tcpdump'])['returncode']!=1:raise RuntimeError('Other capture present')
    if checked(['pgrep','-x','charon'])['stdout'].split()!=[str(expected['identity']['pid'])]:raise RuntimeError('Other daemon present')
    current=settings()
    if current!=expected['settings_sha256']:raise RuntimeError('Original settings changed since inventory')
    conns=checked(['/usr/local/sbin/swanctl','--list-conns'])['stdout']
    if conns!=expected['connections']['stdout']:raise RuntimeError('Loaded original connections changed')
    for path,info in expected['artifacts'].items():
        if digest(path)!=info['sha256']:raise RuntimeError('Runtime artifact changed')
    if digest('/usr/local/lib/liboqs.so.9')!=FULL:raise RuntimeError('Full-NEON library changed')
    net=network()
    if net['qdisc']!=expected['qdisc']['stdout'] or net['offloads']!=expected['offloads']['stdout']:raise RuntimeError('Network settings changed')
    if net['topology']!=expected['topology'] or net['topology']['mtu']!=1500 or net['topology']['operstate']!='UP':raise RuntimeError('Topology changed')
    if 'generic-receive-offload: off' not in net['offloads']:raise RuntimeError('GRO must be off')
    proc=Path('/proc')/str(expected['identity']['pid'])
    descriptors=[os.readlink(proc/'fd'/str(i)) for i in (1,2)]
    if descriptors!=expected['descriptors'] or descriptors[0]!=descriptors[1]:raise RuntimeError('Original descriptors differ or require unsupported split restore')
    if not descriptors[0].startswith('/') or ' (deleted)' in descriptors[0]:raise RuntimeError('Unrecoverable original descriptor')
    envraw=(proc/'environ').read_bytes().split(bytes([0]));env={}
    for pair in envraw:
        k,sep,v=pair.partition(b'=')
        if sep and k.decode() in ('STRONGSWAN_CONF','LD_LIBRARY_PATH','LD_PRELOAD'):env[k.decode()]=v.decode()
    if env:raise RuntimeError('Original daemon has custom runtime environment; dedicated restore review needed')
    for path in RESTORE_SOURCES:
        if path not in current:raise RuntimeError('Restore connection source missing')
    if shutil.disk_usage('/dev/shm').free<4*1024*1024:raise RuntimeError('Insufficient case staging space')
    state=dict(host=host,expected=expected,original_env=env,original_cwd=os.readlink(proc/'cwd'),
        original=dict(identity=expected['identity'],argv=expected['identity']['cmdline']),
        cases={},restored=None,network=net,initialized=True)
    ROOT.mkdir(mode=0o700);journal(state)
    return dict(initialized=True,host=host)

def pause_original(state):
    empty_original()
    if settings()!=state['expected']['settings_sha256']:raise RuntimeError('Settings drift before pause')
    stop(state,state['original'],'TERM')
    return dict(original_paused=True)

def configuration(host, name, proposal):
    a='a' if host==HOSTS[0] else 'b';b='b' if a=='a' else 'a';peer=HOSTS[1] if a=='a' else HOSTS[0]
    return f'''connections {{
    {name} {{
        version = 2
        unique = never
        fragmentation = yes
        mobike = no
        send_certreq = no
        send_cert = always
        local_addrs = {host}
        remote_addrs = {peer}
        local {{
            auth = pubkey
            certs = /etc/swanctl/x509/site-{a}.pem
            id = "CN=site-{a}"
        }}
        remote {{
            auth = pubkey
            id = "CN=site-{b}"
        }}
        proposals = {proposal}
    }}
}}
'''

def wait_vici(prefix, uri, record, env=None):
    deadline=time.monotonic()+10
    while time.monotonic()<deadline:
        current=identity(record['identity']['pid'])
        if current!=record['identity']:raise RuntimeError('Daemon identity changed while awaiting VICI')
        try:
            result=query([prefix+'/sbin/swanctl','--stats','--uri',uri],timeout=2,env=env)
            if result['returncode']==0:return
        except subprocess.TimeoutExpired:pass
        time.sleep(.05)
    raise RuntimeError('VICI service did not become responsive')

def prepare(state, case):
    tag=case['tag']
    if not re.fullmatch('[a-z0-9-]{1,55}',tag) or tag in state['cases']:raise RuntimeError('Invalid/repeated case')
    if query(['pgrep','-x','charon'])['returncode']!=1:raise RuntimeError('Unexpected daemon before case')
    if network()!=state['network']:raise RuntimeError('Case network differs from original snapshot')
    if shutil.disk_usage('/dev/shm').free<4*1024*1024:raise RuntimeError('Insufficient case staging space')
    directory=ROOT/tag;directory.mkdir(mode=0o700)
    host=state['host'];role='initiator' if host==HOSTS[0] else 'responder'
    prefix='/usr/local' if case['phase']=='byte-count' else '/dev/shm/policy-runtime-'+('init' if role=='initiator' else 'resp')+'-v2'
    name='c7-'+case['config'];uri='unix://'+str(directory/'vici')
    if len(str(directory/'vici'))>=104:raise RuntimeError('VICI socket path too long')
    conf=directory/'strongswan.conf'
    conf.write_text(f'''charon {{
 max_packet = 65536
 max_ike_sa_init_size = {case[role+'_limit']}
 load_modular = yes
 plugins {{
  include /etc/strongswan.d/charon/*.conf
  vici {{ socket = {uri} }}
 }}
 filelog {{
  chapter7 {{
   path = {directory}/charon.log
   default = 1
   ike = 2
   enc = 1
   append = no
   flush_line = yes
   ike_name = yes
  }}
 }}
 syslog {{
  daemon {{ default = -1 }}
  auth {{ default = -1 }}
 }}
}}
''')
    (directory/'connection.conf').write_text(configuration(host,name,case['proposal']))
    c=dict(case=case,directory=str(directory),prefix=prefix,name=name,uri=uri,processes={},finished=False)
    state['cases'][tag]=c;journal(state)
    env=original_environment(state);env['STRONGSWAN_CONF']=str(conf)
    rec=start(state,c['processes'],'daemon',[prefix+'/libexec/ipsec/charon'],directory/'daemon.stdout.log',env,state['expected']['affinity'])
    wait_vici(prefix,uri,rec,env)
    maps=sorted({x.rsplit(maxsplit=1)[-1] for x in (Path('/proc')/str(rec['identity']['pid'])/'maps').read_text().splitlines() if any(t in x for t in ['libcharon.so','libstrongswan-oqs.so','liboqs.so'])})
    wanted=[prefix+'/lib/ipsec/libcharon.so.0.0.0',prefix+'/lib/ipsec/plugins/libstrongswan-oqs.so','/usr/local/lib/liboqs.so.0.15.0.fullneon']
    if maps!=sorted(wanted):raise RuntimeError('Case mapped runtime differs')
    c['maps_sha256']={p:digest(p) for p in maps};c['charon_sha256']=digest(prefix+'/libexec/ipsec/charon');journal(state)
    for path in [prefix+'/libexec/ipsec/charon',*maps]:
        if path not in state['expected']['artifacts'] or digest(path)!=state['expected']['artifacts'][path]['sha256']:raise RuntimeError('Runtime hash drift')
    for action in [ ['--load-creds'],['--load-conns','--file',str(directory/'connection.conf')],['--list-conns'] ]:
        result=checked([prefix+'/sbin/swanctl',*action,'--uri',uri],env=env,timeout=30)
        (directory/(action[0][2:]+'.json')).write_text(json.dumps(result))
    tcpdump=shutil.which('tcpdump')
    if not tcpdump:raise RuntimeError('tcpdump missing')
    peer=HOSTS[1] if host==HOSTS[0] else HOSTS[0]
    start(state,c['processes'],'capture',[tcpdump,'-i','ens160','-s','0','-n','-U','--immediate-mode','-Z','root','-B','4096','-w',str(directory/'capture.pcap'),'ip and host '+peer+' and ip proto 17'],directory/'tcpdump.log',os.environ.copy(),state['expected']['affinity'])
    deadline=time.monotonic()+3
    while time.monotonic()<deadline:
        if 'listening on ens160' in (directory/'tcpdump.log').read_text():break
        time.sleep(.05)
    else:raise RuntimeError('Capture readiness unconfirmed')
    (directory/'runtime.json').write_text(json.dumps(c,indent=2));journal(state)
    return dict(prepared=True,tag=tag,host=host,runtime=c)

def attempt(state,tag):
    if state['host']!=HOSTS[0]:raise RuntimeError('Only initiator attempts')
    c=state['cases'][tag]
    if c.get('attempt_started'):raise RuntimeError('Attempt already issued')
    c['attempt_started']=True;journal(state)
    env=original_environment(state);env['STRONGSWAN_CONF']=c['directory']+'/strongswan.conf'
    try:r=query([c['prefix']+'/sbin/swanctl','--initiate','--ike',c['name'],'--timeout','30','--uri',c['uri']],timeout=40,env=env)
    except subprocess.TimeoutExpired as e:
        r=dict(returncode=124,stdout=(e.stdout or b'').decode() if isinstance(e.stdout,bytes) else e.stdout or '',stderr=(e.stderr or b'').decode() if isinstance(e.stderr,bytes) else e.stderr or '',outer_timeout=True)
    (Path(c['directory'])/'initiate.json').write_text(json.dumps(r,indent=2));c['attempt_result']=r;journal(state)
    return r

def finish(state,tag):
    c=state['cases'][tag];errors=[]
    for key,sig in [('capture','INT'),('daemon','TERM')]:
        if key in c['processes']:
            try:stop(state,c['processes'][key],sig)
            except Exception as e:errors.append(type(e).__name__+': '+str(e))
    c['finished']=not errors;c['finish_errors']=errors;journal(state)
    if errors:raise RuntimeError('Case exit unconfirmed: '+str(errors))
    directory=Path(c['directory'])
    leftover=directory/'vici'
    if leftover.exists():
        if leftover.is_symlink() or not leftover.is_socket():raise RuntimeError('Unexpected VICI leftover type')
        if any(identity(r['identity']['pid']) is not None for r in c['processes'].values()):raise RuntimeError('Process remains; cannot release VICI socket')
        info=leftover.stat()
        evidence=dict(path=str(leftover),inode=info.st_ino,device=info.st_dev,mode=info.st_mode,all_owned_processes_absent=True)
        (directory/'socket-evidence.json').write_text(json.dumps(evidence,indent=2))
        if leftover.stat().st_ino!=info.st_ino:raise RuntimeError('VICI inode changed')
        leftover.unlink()
    manifest={p.name:digest(p) for p in directory.iterdir() if p.is_file() and not p.is_symlink()}
    if any(p.is_symlink() or not p.is_file() for p in directory.iterdir()):raise RuntimeError('Unexpected leftover non-file in case archive')
    c['manifest']=manifest;journal(state)
    data=io.BytesIO()
    with tarfile.open(fileobj=data,mode='w:gz') as tar:
        for name in sorted(manifest):tar.add(directory/name,arcname=name,recursive=False)
    return dict(tag=tag,manifest=manifest,archive_base64=base64.b64encode(data.getvalue()).decode())

def release_case(state,tag,manifest):
    c=state['cases'][tag];directory=Path(c['directory'])
    if not c['finished'] or manifest!=c['manifest']:raise RuntimeError('Case release manifest differs')
    if any(identity(x['identity']['pid']) is not None for x in c['processes'].values()):raise RuntimeError('Case process remains; no release')
    if set(p.name for p in directory.iterdir())!=set(manifest):raise RuntimeError('Case directory differs')
    for name,h in manifest.items():
        if digest(directory/name)!=h:raise RuntimeError('Case source changed')
    for name in manifest:(directory/name).unlink()
    directory.rmdir();c['archived_and_released']=True;journal(state)
    return dict(released=True,tag=tag)

def restore(state):
    if state.get('restore_attempted'):raise RuntimeError('Restore already attempted; independent recovery required')
    state['restore_attempted']=True;journal(state)
    for c in state['cases'].values():
        for key,sig in [('capture','INT'),('daemon','TERM')]:
            if key in c['processes'] and not c['processes'][key].get('exited'):
                stop(state,c['processes'][key],sig)
    if not state['original'].get('signal_sent'):
        if identity(state['original']['identity']['pid'])!=state['original']['identity']:raise RuntimeError('Unmodified original changed')
    else:
        if query(['pgrep','-x','charon'])['returncode']!=1:raise RuntimeError('Unexpected daemon before restore')
        recs={};state['restored_processes']=recs;journal(state)
        rec=start(state,recs,'original',['/usr/local/libexec/ipsec/charon'],state['expected']['descriptors'][0],original_environment(state),state['expected']['affinity'],append=True,cwd=state['original_cwd'])
        wait_vici('/usr/local','unix:///var/run/charon.vici',rec)
        checked(['/usr/local/sbin/swanctl','--load-creds'],timeout=30)
        config=ROOT/'restore.conf';config.write_text(''.join('include '+x+'\n' for x in RESTORE_SOURCES))
        checked(['/usr/local/sbin/swanctl','--load-conns','--file',str(config)],timeout=30)
    empty_original()
    conns=checked(['/usr/local/sbin/swanctl','--list-conns'])['stdout']
    checks=dict(settings=settings()==state['expected']['settings_sha256'],connections=conns==state['expected']['connections']['stdout'],network=network()==state['network'],fullneon=digest('/usr/local/lib/liboqs.so.9')==FULL)
    pid=state.get('restored_processes',{}).get('original',state['original'])['identity']['pid']
    p=Path('/proc')/str(pid)
    checks['affinity']=sorted(os.sched_getaffinity(pid))==state['expected']['affinity']
    checks['descriptors']=[os.readlink(p/'fd'/str(i)) for i in (1,2)]==state['expected']['descriptors']
    checks['mapped_libraries']=sorted({x.rsplit(maxsplit=1)[-1] for x in (p/'maps').read_text().splitlines() if any(t in x for t in ['libcharon.so','libstrongswan-oqs.so','liboqs.so'])})==state['expected']['maps']
    state['restored']=dict(passed=all(checks.values()),checks=checks,identity=identity(pid),independent_fresh_release=False);journal(state)
    return state['restored']

def dispatch_locked(request):
    if os.geteuid()!=0:raise RuntimeError('Root required')
    op=request['op'];host=request['host']
    if host not in HOSTS:raise RuntimeError('Unknown endpoint')
    if op=='initialize':return initialize(host,request['expected'])
    state=json.loads((ROOT/'state.json').read_text())
    if state['host']!=host:raise RuntimeError('Endpoint journal differs')
    if op=='pause':return pause_original(state)
    if op=='prepare':return prepare(state,request['case'])
    if op=='attempt':return attempt(state,request['tag'])
    if op=='finish':return finish(state,request['tag'])
    if op=='release':return release_case(state,request['tag'],request['manifest'])
    if op=='restore':return restore(state)
    if op=='journal':return state
    raise RuntimeError('Unknown operation')

def dispatch(request):
    if request.get('op')=='initialize':return dispatch_locked(request)
    with (ROOT/'rpc.lock').open('a') as lock:
        # Unknown or still-running RPCs never authorize overlapping mutations.
        fcntl.flock(lock.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB)
        return dispatch_locked(request)
