"""Isolated server/client per attempt; all lifecycle work outside native timer."""
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time
import runtime as rt
from runtime import ROOT,OPENSSL,ARTIFACTS,core,check_artifacts,process_identity
import native
from capture import Captures
from netem import Loss

def check_interruption():rt.check_interruption()

def require_released(server):
    if server.poll() is None:raise RuntimeError('Owned server not reaped')
    q=subprocess.run(['ip','netns','exec','tlss','ss','-ltnp','sport = :14741'],capture_output=True,text=True,timeout=3)
    if q.returncode or len(q.stdout.strip().splitlines())!=1:raise RuntimeError('Server listening port not released')

def owned_slot(config,credentials,work,emit,env,phase,index,technical,operation):
    """Validate locally, journal each proof immediately, batch only transport."""
    check_interruption()
    slot_id=config['cell_id']+'-'+phase+'-slot%03d'%index
    def record(kind,value):
        value=dict(value,slot_event=True,slot_id=slot_id,phase=phase,technical=technical,slot_index=index)
        emit(kind,value)
    args=['ip','netns','exec','tlss','taskset','-c','0',str(OPENSSL),'s_server','-cert',credentials['srv.crt'],'-key',credentials['srv.key'],'-CAfile',credentials['ca.crt'],'-port','14741','-tls1_3','-groups',config['group'],'-no_ticket','-www']
    logpath=work/(slot_id+'.server.log');owner=None;server=None;released=False
    with logpath.open('xb') as log:
        try:
            server=subprocess.Popen(args,env=env,stdout=subprocess.DEVNULL,stderr=log)
            deadline=time.monotonic()+5
            while time.monotonic()<deadline:
                if server.poll() is not None:raise RuntimeError('Server startup failed')
                owner=process_identity(server.pid)
                if owner['executable']==str(OPENSSL.resolve()):break
                time.sleep(.02)
            proof=native.identity(server.pid,OPENSSL,ARTIFACTS[str(OPENSSL)],config['build'],0);owner=proof['identity']
            rt.require_listening(server,14741)
            record('server',dict(cell_id=config['cell_id'],proof=proof))
            # Native operation returns only after its client has been reaped.
            result=operation(record)
            if server.poll() is not None or process_identity(server.pid)!=owner:raise RuntimeError('Server exited or identity changed during attempt')
        finally:
            if server is not None:
                if owner is not None:rt.stop_owned(server,owner)
                elif server.poll() is None:raise RuntimeError('Server owner unconfirmed')
                require_released(server);released=True
            log.flush();raw=logpath.read_bytes()
            record('server_log',dict(cell_id=slot_id,size=len(raw),sha256=hashlib.sha256(raw).hexdigest(),base64=base64.b64encode(raw).decode()))
            record('slot_release',dict(cell_id=config['cell_id'],server_exited=released,port_free=released))
    # Keep original log until cell cleanup flush has been durably acknowledged.
    return result

def run_cell(config,credentials,work,emit,helper,helper_sha,*,technical=False,probe=None,wrong_ca=None,controls=False):
    check_interruption();check_artifacts()
    env=core.mode_environment(ROOT,config['build'],config['group'],work)
    if any(k in env for k in ('LD_PRELOAD','OPENSSL_armcap','OPENSSL_ia32cap')):raise RuntimeError('Unapproved runtime override')
    capture=Captures(work,config['cell_id'],emit)
    rows=[];warm=[];all_attempts=[];delay=None;errors=[]
    def one(phase,index,ca=None,hostname='server',negative=False):
        def operation(record):
            rr=native.attempts(config,credentials,work,helper,helper_sha,env,record,1,phase,technical,ca,hostname,negative,slot_index=index)
            all_attempts.extend(rr)
            return rr[0]
        return owned_slot(config,credentials,work,emit,env,phase,index,technical,operation)
    try:
        if technical:
            def probing(record):
                value=probe(config,credentials,env,14741);record('probe',value);return value
            owned_slot(config,credentials,work,emit,env,'probe',0,True,probing)
        capture.start()
        if controls:
            def incomplete_connection(record):
                # A TCP peer which deliberately sends no ClientHello leaves
                # the serial server waiting; release must precede later slots.
                source="import socket,select,json;s=socket.create_connection(('198.18.0.2',14741),timeout=3);r=bool(select.select([s],[],[],0.1)[0]);s.close();print(json.dumps(dict(tcp_connected=True,no_tls_response=not r,client_closed=True)))"
                q=subprocess.run(['ip','netns','exec','tlsc','python3','-B','-c',source],capture_output=True,text=True,timeout=5)
                if q.returncode:raise RuntimeError('Incomplete-connection control failed')
                value=json.loads(q.stdout)
                if value!={'tcp_connected':True,'no_tls_response':True,'client_closed':True}:raise RuntimeError('Unexpected incomplete-connection control')
                record('incomplete_connection_control',dict(cell_id=config['cell_id'],accepted=True,observed=value))
            owned_slot(config,credentials,work,emit,env,'incomplete-connection',0,True,incomplete_connection)
            for label,ca,hostname in [('wrong-ca',wrong_ca,'server'),('wrong-host',credentials['ca.crt'],'wrong.invalid')]:
                row=one(label,0,ca,hostname,True)
                if row['status']!='failed' or row['verify_result']<=0 or row['stage']!='SSL_connect':raise RuntimeError('Native negative authentication control failed')
            delay=Loss(100,emit,diagnostic=True);delay.start()
            row=one('controlled-timeout',0)
            delay.restore();delay=None
            if row['status']!='timeout' or row['observed_elapsed_ns']<32_000_000_000:raise RuntimeError('Native 32-second timeout control failed')
            emit('native_controls_passed',dict(cell_id=config['cell_id'],authentication_negative=2,timeout=1,incomplete_connection_release=1,server_release_after_each_attempt=True))
        delay=Loss(config['loss_pct'],emit);delay.start()
        if not technical:
            for index in range(10):warm.append(one('warmup',index))
        for index in range(2 if technical else 100):rows.append(one('technical' if technical else 'formal',index))
        if technical and any(r['status']!='ok' for r in rows):raise RuntimeError('Technical fixed attempts failed')
    finally:
        errors+=capture.stop()
        if delay is not None and not delay.restore_attempted:
            try:delay.restore()
            except Exception as exc:errors.append(str(exc))
        emit('cell_cleanup',dict(cell_id=config['cell_id'],errors=errors,independent_release=False))
        if errors:raise RuntimeError('Owned process/network cleanup unconfirmed')
        if capture.items:capture.archive(all_attempts)
        # cell_cleanup and capture audit are non-batched ACK barriers.
        for logpath in work.glob(config['cell_id']+'-*.log'):
            if logpath.name.endswith(('.server.log','.client.log')):logpath.unlink()
    return rows,warm
