"""One native client per phase; local pipe barriers never inside measured brackets."""
import base64
import hashlib
import json
import os
from pathlib import Path
import select
import subprocess
import time
import runtime as rt

COMPILER='/usr/bin/aarch64-linux-gnu-gcc-9'
COMPILER_SHA='b7572dab602cd7a01a1a5b43dfa41d78a0c3b13e1ee77b21948eedbed0bd3ab1'
BUFFER={}

def record(stream,timeout=45):
    fd=stream.fileno(); buf=BUFFER.setdefault(fd,bytearray()); deadline=time.monotonic()+timeout
    while b'\n' not in buf:
        left=deadline-time.monotonic()
        if left<=0 or not select.select([fd],[],[],left)[0]:raise RuntimeError('Native outer record deadline; infrastructure failure')
        part=os.read(fd,65536)
        if not part:raise RuntimeError('Native incomplete record stream')
        buf.extend(part)
        if len(buf)>1_000_000:raise RuntimeError('Native record bound exceeded')
    line,_,rest=buf.partition(b'\n');BUFFER[fd]=bytearray(rest)
    return json.loads(line)

def tree(path):
    root=Path(path).resolve();rows=[(str(p.relative_to(root)),rt.core.sha256(p)) for p in sorted(root.rglob('*')) if p.is_file()]
    return dict(files=len(rows),sha256=hashlib.sha256(json.dumps(rows,separators=(',',':')).encode()).hexdigest())

def compile_helper(source,work,emit):
    if rt.core.sha256(Path(COMPILER))!=COMPILER_SHA:raise RuntimeError('Compiler drift')
    path=work/'handshake_client.c';path.write_text(source);helper=work/'handshake-client'
    inputs={str(p):tree(p) for p in (rt.ROOT/'install/include',Path('/usr/include'),Path('/usr/lib/gcc/aarch64-linux-gnu/9/include'))}
    args=[COMPILER,'-O3','-Wall','-Wextra','-Werror','-I',str(rt.ROOT/'install/include'),str(path),'-L',str(rt.ROOT/'install/lib'),'-Wl,-rpath,'+str(rt.ROOT/'install/lib'),'-lssl','-lcrypto','-o',str(helper)]
    p=subprocess.run(args,capture_output=True,text=True,timeout=60)
    evidence=dict(argv=args,returncode=p.returncode,stdout=p.stdout,stderr=p.stderr,source_sha256=rt.core.sha256(path),compiler_sha256=COMPILER_SHA,header_trees=inputs)
    emit('compilation',evidence)
    if p.returncode:raise RuntimeError('Native compilation failed')
    if {n:tree(n) for n in inputs}!=inputs:raise RuntimeError('Compilation input drift')
    raw=helper.read_bytes();emit('native_binary',dict(name='handshake-client',size=len(raw),sha256=hashlib.sha256(raw).hexdigest(),base64=base64.b64encode(raw).decode()))
    return helper,rt.core.sha256(helper)

def identity(pid,exe,exe_sha,mode,cpu):
    value=rt.process_identity(pid)
    if value['executable']!=str(Path(exe).resolve()) or rt.core.sha256(Path(exe))!=exe_sha:raise RuntimeError('Process executable drift')
    mapped={}
    paths=[rt.ROOT/'install/lib/libssl.so.3',rt.ROOT/'install/lib/libcrypto.so.3',rt.PROVIDER,rt.ROOT/rt.core.MODE_DIRECTORIES[mode]/'lib/liboqs.so.9']
    for p in paths:
        stem='liboqs.so' if 'liboqs' in p.name else p.name
        actual=rt.core.mapped_library(pid,stem)
        if actual!=p.resolve() or rt.core.sha256(actual)!=rt.ARTIFACTS[str(p)]:raise RuntimeError('Process mapped library drift')
        mapped[str(p)]=rt.ARTIFACTS[str(p)]
    affinity=sorted(os.sched_getaffinity(pid))
    if affinity!=[cpu]:raise RuntimeError('Process affinity mismatch')
    return dict(identity=value,mapped=mapped,affinity=affinity,maps=Path('/proc',str(pid),'maps').read_text(),exe_sha256=exe_sha)

def check_row(row,index,config,prefix,allow_verify_failure=False):
    if row.get('event')!='attempt' or row.get('attempt_index')!=index or row.get('attempt_id')!=prefix+'-%06d'%index:raise RuntimeError('Native attempt identity/order mismatch')
    if row.get('status') not in ('ok','failed','timeout'):raise RuntimeError('Native status invalid')
    if row['observed_elapsed_ns']!=row['finish_raw_ns']-row['start_raw_ns'] or row['observed_elapsed_ns']<=0:raise RuntimeError('Invalid native timing')
    if row['status']=='ok':
        if (row['verify_result']!=0 or row['session_reused']!=0 or str(row.get('negotiated_group','')).lower()!=config['group'].lower() or row['latency_ns']!=row['observed_elapsed_ns'] or row['latency_ns']>32_000_000_000):raise RuntimeError('Successful authentication/group/deadline gate failed')
    elif row['latency_ns'] is not None:raise RuntimeError('Failure assigned successful latency')
    if row['session_reused'] or (row['verify_result']!=0 and not allow_verify_failure):raise RuntimeError('Authentication/session gate failure')
    if row['stage']=='verification' and row['status']!='ok' and row['status']!='timeout':raise RuntimeError('Protocol validation failure')

def attempts(config,credentials,work,helper,helper_sha,env,emit,count,phase,technical=False,ca=None,hostname='server',negative=False,slot_index=None):
    rt.check_interruption()
    prefix=config['cell_id']+'-'+phase
    if slot_index is not None:
        if count!=1 or not isinstance(slot_index,int) or slot_index<0:raise RuntimeError('Invalid isolated slot')
        prefix+='-slot%03d'%slot_index
    args=['ip','netns','exec','tlsc','taskset','-c','1',str(helper),'198.18.0.2','14741',ca or credentials['ca.crt'],config['group'],hostname,str(count),'32',prefix]
    logpath=work/(prefix+'.client.log'); rows=[]; owner=None
    with logpath.open('xb') as err:
        p=subprocess.Popen(args,env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=err)
        try:
            ready=record(p.stdout,10)
            owner=rt.process_identity(p.pid)
            if ready.get('event')!='ready' or ready.get('pid')!=p.pid or ready.get('mode')!='attempts' or ready.get('clock')!='CLOCK_MONOTONIC_RAW' or ready.get('verify_mode')!=1 or ready.get('session_cache_mode')!=0 or not ready.get('openssl','').startswith('OpenSSL 3.2.1 '):raise RuntimeError('Native READY gate failed')
            proof=identity(p.pid,helper,helper_sha,config['build'],1);owner=proof['identity']
            emit('client_identity',dict(cell_id=config['cell_id'],phase=phase,ready=ready,proof=proof))
            p.stdin.write(b'GO\n');p.stdin.flush()
            for index in range(count):
                row=record(p.stdout);row.update(cell_id=config['cell_id'],phase=phase,technical=technical,index=row.get('attempt_index') if slot_index is None else slot_index,native_index=row.get('attempt_index'))
                # Archive every raw terminal result before applying acceptance gates.
                emit('attempt',row);rows.append(row)
                check_row(row,index,config,prefix,negative)
                rt.check_interruption()
                space=os.statvfs(str(work))
                if space.f_bavail*space.f_frsize<16*1024*1024:raise RuntimeError('Working-filesystem headroom below 16MiB; stop without top-up')
                if index+1<count:p.stdin.write(b'NEXT\n');p.stdin.flush()
            complete=record(p.stdout,10)
            p.stdin.close();code=p.wait(timeout=5)
            if code or complete!={'event':'complete','attempts':count,'successes':sum(r['status']=='ok' for r in rows)}:raise RuntimeError('Native fixed-count completion mismatch')
            emit('phase_complete',dict(cell_id=config['cell_id'],phase=phase,technical=technical,summary=complete))
        finally:
            if p.poll() is None:
                if owner is None:
                    owner=rt.process_identity(p.pid)
                rt.stop_owned(p,owner)
            for stream in (p.stdin,p.stdout):
                if stream:
                    BUFFER.pop(stream.fileno(),None) if not stream.closed else None
                    stream.close()
            err.flush();raw=logpath.read_bytes()
            emit('client_log',dict(name=prefix+'.client.log',size=len(raw),sha256=hashlib.sha256(raw).hexdigest(),base64=base64.b64encode(raw).decode()))
    if slot_index is None:logpath.unlink() # Batched slot logs stay until cell-level ACK.
    return rows
