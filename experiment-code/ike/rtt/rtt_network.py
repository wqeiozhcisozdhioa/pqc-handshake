"""Delay-only bilateral IKE shaping; owned handle and original default qdisc."""
import json
from decimal import Decimal
import re
from serial_runtime import HOSTS

HANDLE='7e11:'

def observe(campaign,host):
    return campaign.py(host,'''import json,os,subprocess
def q(a):
 p=subprocess.run(a,capture_output=True,text=True,timeout=10)
 if p.returncode:raise RuntimeError('required network query failed')
 return p.stdout
print(json.dumps(dict(qdisc_json=q(['tc','-j','qdisc','show','dev','ens160']),
 qdisc_text=q(['tc','qdisc','show','dev','ens160']),
 link_json=q(['ip','-j','-d','link','show','dev','ens160']),
 namespace_inode=os.stat('/proc/self/ns/net').st_ino)))
''')

def same_endpoint(a,b):
    x=json.loads(a['link_json']);y=json.loads(b['link_json'])
    return a['namespace_inode']==b['namespace_inode'] and len(x)==len(y)==1 and (x[0]['ifindex'],x[0]['ifname'])==(y[0]['ifindex'],y[0]['ifname'])

def plain(row):
    qs=json.loads(row['qdisc_json']);ls=json.loads(row['link_json'])
    return (len(qs)==1 and qs[0]['kind'] in ('fq_codel','pfifo_fast','noqueue')
        and qs[0]['handle']=='0:' and qs[0].get('root') is True
        and len(ls)==1 and ls[0]['ifname']=='ens160' and ls[0]['mtu']==1500 and ls[0]['operstate']=='UP')

def owned(row,rtt):
    qs=json.loads(row['qdisc_json']);ls=json.loads(row['link_json']);text=row['qdisc_text']
    m=re.search(r'\bdelay\s+(\d+(?:\.\d+)?)(us|ms|s)\b',text)
    return (len(qs)==1 and qs[0]['kind']=='netem' and qs[0]['handle']==HANDLE and qs[0].get('root') is True
        and m is not None and not text[m.end():].strip()
        and abs(Decimal(m[1])*dict(us=Decimal(1),ms=Decimal(1000),s=Decimal(1000000))[m[2]]-Decimal(rtt)*500)<=Decimal(1)
        and not re.search(r'\b(loss|rate|corrupt|duplicate|reorder|gap|ecn|slot)\b',text)
        and len(ls)==1 and ls[0]['ifname']=='ens160' and ls[0]['mtu']==1500 and ls[0]['operstate']=='UP')

class BilateralDelay:
    def __init__(self,campaign,rtt):
        if rtt not in (0,1,2,5,10,20,50,100):raise ValueError('Unapproved RTT')
        self.c=campaign;self.rtt=rtt;self.before={};self.attempted=[];self.restored=False;self.restore_attempted=False
    def start(self):
        for h in HOSTS:
            row=observe(self.c,h)
            if not plain(row) or row['qdisc_text']!=self.c.before[h]['topology']['qdisc']:
                raise RuntimeError('Not original default qdisc; no shaping')
            self.before[h]=row
        try:
            for h in HOSTS:
                row=observe(self.c,h)
                if not same_endpoint(row,self.before[h]) or row!=self.before[h]:
                    raise RuntimeError('Endpoint/baseline changed before shaping')
                if self.rtt:
                    self.c.record(dict(kind='rtt_qdisc_intent',host=h,rtt_ms=self.rtt,handle=HANDLE,before=row))
                    self.attempted.append(h)
                    self.c.run(h,'tc qdisc replace dev ens160 root handle '+HANDLE+' netem delay '+str(self.rtt*500)+'us')
                after=observe(self.c,h)
                if not same_endpoint(after,self.before[h]) or not (owned(after,self.rtt) if self.rtt else after==self.before[h]):
                    raise RuntimeError('Actual RTT/interface differs')
                self.c.rtt_expected_qdisc[h]=after['qdisc_text']
                self.c.record(dict(kind='rtt_qdisc_applied',host=h,rtt_ms=self.rtt,observed=after))
        except BaseException:
            self.restore();raise
    def restore(self):
        if self.restored:return
        if self.restore_attempted:raise RuntimeError('Prior IKE restoration failed; no retry')
        self.restore_attempted=True
        receipts={};errors=[]
        for h in reversed(HOSTS):
            try:
                current=observe(self.c,h)
                if not same_endpoint(current,self.before[h]):raise RuntimeError('Endpoint identity drift; no deletion')
                if h in self.attempted:
                    if current!=self.before[h]:
                        if not owned(current,self.rtt):raise RuntimeError('Owned qdisc drift; no deletion')
                        self.c.run(h,'tc qdisc del dev ens160 root handle '+HANDLE)
                    self.attempted.remove(h)
                after=observe(self.c,h)
                if after!=self.before[h]:raise RuntimeError('Default qdisc restoration mismatch')
                self.c.rtt_expected_qdisc[h]=after['qdisc_text']
                receipts[h]=dict(restored=True,observed=after)
            except BaseException as exc:errors.append(dict(host=h,error_type=type(exc).__name__,message=str(exc)))
        self.restored=not errors
        # Every endpoint restore attempt precedes archival. Never retry on errors.
        self.c.record(dict(kind='rtt_qdisc_restore',rtt_ms=self.rtt,receipts=receipts,errors=errors,independent_release=False))
        if errors:raise RuntimeError('Bilateral IKE network restoration unconfirmed')
