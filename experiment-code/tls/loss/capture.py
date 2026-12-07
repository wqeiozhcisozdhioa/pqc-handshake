"""Exact child ownership, two local packet traces, chunked durable transport."""
import base64
import hashlib
import os
from pathlib import Path
import re
import signal
import subprocess
import time
import runtime as rt
from pcap import pcap_syns

class Captures:
    def __init__(self,work,cell,emit):self.work=work;self.cell=cell;self.emit=emit;self.items=[]
    def start(self):
        self.emit('capture_intent',dict(cell_id=self.cell,filter='tcp port 14741',scope='TLS namespace experimental TCP flow only; not all host traffic'))
        for side,ns,iface in [('client','tlsc','veth-c'),('server','tlss','veth-s')]:
            stem=self.cell+'-'+side;path=self.work/(stem+'.pcap');log=self.work/(stem+'.capture.log');handle=log.open('xb')
            args=['ip','netns','exec',ns,'tcpdump','-p','--immediate-mode','-n','-U','-B','4096','-s','0','-i',iface,'-w',str(path),'tcp','port','14741']
            p=subprocess.Popen(args,stdout=subprocess.DEVNULL,stderr=handle)
            item=dict(side=side,process=p,handle=handle,path=path,log=log,identity=None);self.items.append(item)
            deadline=time.monotonic()+5
            while time.monotonic()<deadline:
                if p.poll() is not None:raise RuntimeError('Capture exited before readiness')
                item['identity']=rt.process_identity(p.pid)
                if Path(item['identity']['executable']).name=='tcpdump' and path.exists() and 'listening on' in log.read_text():break
                time.sleep(.02)
            else:raise RuntimeError('Capture readiness timeout')
            self.emit('capture_identity',dict(cell_id=self.cell,side=side,identity=item['identity'],pcap_inode=path.stat().st_ino,pcap_path=str(path),exe_sha256=rt.core.sha256(Path(item['identity']['executable']))))
    def stop(self):
        # Native clients are reaped before this point. Drain delivery/file writes
        # outside every timed bracket; immediate mode avoids kernel block buffering.
        if self.items:time.sleep(1.0)
        errors=[]
        for item in self.items:
            p=item['process']
            try:
                if p.poll() is None:
                    identity=rt.process_identity(p.pid)
                    if identity!=item['identity']:raise RuntimeError('Capture identity changed; no signal')
                    p.send_signal(signal.SIGINT);p.wait(timeout=5)
                if p.returncode not in (0,-signal.SIGINT):raise RuntimeError('Capture exit failed')
            except Exception as exc:errors.append(str(exc))
            finally:item['handle'].close()
        return errors
    def archive(self,attempts):
        proofs={};matched={}
        for item in self.items:
            side=item['side'];path=item['path'];log=item['log']
            # Transport originals first, even if audit later fails.
            for file in (path,log):
                if not file.exists():continue
                archive_file(file,self.emit)
            text=log.read_text();drop=re.search(r'(\d+) packets dropped by kernel',text)
            if not drop or int(drop[1])!=0:raise RuntimeError('Capture loss/missing counters')
            syns=pcap_syns(path);pairs={};missing=[]
            for a in attempts:
                hits=[x for x in syns if x['source_ip']=='198.18.0.1' and x['destination_ip']=='198.18.0.2' and x['destination_port']==14741 and x['source_port']==a['local_port'] and a['start_epoch_ns']-1000<=x['epoch_ns']<=a['finish_epoch_ns']+1000]
                pairs[a['attempt_id']]=sorted({x['sequence'] for x in hits})
                if not hits and a['status']=='ok':missing.append(a['attempt_id'])
            matched[side]=pairs
            proofs[side]=dict(sha256=rt.core.sha256(path),kernel_drops=0,syn_records=len(syns),missing_successful_syn=missing,attempt_syn_sequences=pairs)
        disagreements=[a['attempt_id'] for a in attempts if a['status']=='ok' and not set(matched.get('client',{}).get(a['attempt_id'],[]))&set(matched.get('server',{}).get(a['attempt_id'],[]))]
        accepted=len(proofs)==2 and not disagreements and all(not x['missing_successful_syn'] for x in proofs.values())
        self.emit('capture_audit',dict(cell_id=self.cell,accepted=accepted,sides=proofs,successful_syn_disagreements=disagreements,failed_without_syn='allowed under injected loss; terminal attempt retained'))
        if not accepted:raise RuntimeError('Successful attempt / paired SYN evidence mismatch')
        for item in self.items:
            item['path'].unlink();item['log'].unlink()
        return proofs

def archive_file(path,emit):
    digest=rt.core.sha256(path);size=path.stat().st_size;offset=0
    with path.open('rb') as stream:
        while True:
            raw=stream.read(512*1024)
            if not raw:break
            emit('artifact_chunk',dict(name=path.name,offset=offset,size=len(raw),sha256=hashlib.sha256(raw).hexdigest(),base64=base64.b64encode(raw).decode()))
            offset+=len(raw)
    emit('artifact_complete',dict(name=path.name,size=size,sha256=digest))
