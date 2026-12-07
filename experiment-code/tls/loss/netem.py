"""Owned bilateral netem on pre-existing, noqueue-baseline TLS namespaces."""
import json
from decimal import Decimal
import os
import re
import subprocess

ENDPOINTS = (('tlsc','veth-c'),('tlss','veth-s'))
HANDLE = '7e30:'
REPORT_TOLERANCE_US=Decimal('1')

def query(ns, args):
    p=subprocess.run(['ip','netns','exec',ns]+args,capture_output=True,text=True,timeout=10)
    if p.returncode:raise RuntimeError('Network query/mutation failed: '+args[0])
    return p.stdout

def observation(ns, iface):
    return dict(qdisc_json=query(ns,['tc','-j','qdisc','show','dev',iface]),
                qdisc_text=query(ns,['tc','qdisc','show','dev',iface]),
                link_json=query(ns,['ip','-j','-d','link','show','dev',iface]),
                namespace_inode=os.stat('/var/run/netns/'+ns).st_ino)

def same_endpoint(row,before):
    a=json.loads(row['link_json']);b=json.loads(before['link_json'])
    return (row['namespace_inode']==before['namespace_inode'] and len(a)==len(b)==1
            and (a[0]['ifindex'],a[0]['ifname'])==(b[0]['ifindex'],b[0]['ifname']))

def baseline(row):
    qs=json.loads(row['qdisc_json']);links=json.loads(row['link_json'])
    return (len(qs)==1 and qs[0]['kind']=='noqueue' and qs[0].get('root') is True
            and len(links)==1 and links[0]['mtu']==1500 and links[0]['operstate']=='UP')

def owned(row, loss_pct):
    qs=json.loads(row['qdisc_json']);links=json.loads(row['link_json'])
    if len(qs)!=1 or qs[0]['kind']!='netem' or qs[0]['handle']!=HANDLE or qs[0].get('root') is not True:
        return False
    text=row['qdisc_text']
    # iproute2 prints loss as percent in text, fraction in JSON. Account only
    # for UINT32 probability quantization and printed decimal precision.
    match=re.search(r'\bloss(?: random)?\s+(\d+(?:\.\d+)?(?:e[-+]?\d+)?)%\s*$',text)
    if not match or abs(Decimal(match[1])-Decimal(str(loss_pct)))>Decimal('0.00001'):return False
    if not re.search(r'\blimit 100000\b',text):return False
    if re.search(r'\b(delay|rate|corrupt|duplicate|reorder|gap|ecn|slot|overhead|cellsize)\b',text):return False
    options=qs[0].get('options',{})
    if options:
        if set(options)-{'limit','loss-random','ecn','gap'}:return False
        if options.get('limit')!=100000 or options.get('ecn',False) or options.get('gap',0):return False
        loss=options.get('loss-random')
        if not isinstance(loss,dict) or set(loss)-{'loss','correlation'}:return False
        if abs(Decimal(str(loss.get('loss',-1)))*100-Decimal(str(loss_pct)))>Decimal('0.00001'):return False
        if loss.get('correlation',0)!=0:return False
    return len(links)==1 and links[0]['mtu']==1500 and links[0]['operstate']=='UP'

class Loss:
    def __init__(self,loss_pct,emit,*,diagnostic=False):
        from contract import LOSSES
        if loss_pct not in LOSSES and not (diagnostic and loss_pct==100):raise ValueError('Unapproved loss')
        self.loss=loss_pct;self.emit=emit;self.attempted=[];self.before={};self.restore_attempted=False;self.restored=False
    def start(self):
        for ns,iface in ENDPOINTS:
            row=observation(ns,iface)
            if not baseline(row):raise RuntimeError('Non-noqueue baseline; no mutation attempted')
            self.before[ns]=row
        try:
            for ns,iface in ENDPOINTS:
                current=observation(ns,iface)
                if not same_endpoint(current,self.before[ns]) or current!=self.before[ns]:
                    raise RuntimeError('Namespace/interface/baseline changed before add; no mutation')
                if self.loss:
                    self.emit('netem_intent',dict(namespace=ns,interface=iface,
                              loss_pct=self.loss,before=self.before[ns],handle=HANDLE))
                    self.attempted.append((ns,iface))
                    query(ns,['tc','qdisc','add','dev',iface,'root','handle',HANDLE,
                              'netem','limit','100000','loss','random',str(self.loss)+'%'])
                row=observation(ns,iface)
                accepted=same_endpoint(row,self.before[ns]) and (owned(row,self.loss) if self.loss else baseline(row))
                self.emit('netem_observed',dict(namespace=ns,interface=iface,requested_loss_pct=self.loss,accepted=accepted,observed=row))
                if not accepted:raise RuntimeError('Actual loss/interface mismatch; observation retained')
                self.emit('netem_applied',dict(namespace=ns,interface=iface,loss_pct=self.loss,before=self.before[ns],observed=row))
        except BaseException:
            self.restore();raise
    def restore(self):
        if self.restore_attempted:
            if self.restored:return
            raise RuntimeError('Prior restoration attempt failed; independent fresh recovery required')
        self.restore_attempted=True
        receipts={};errors=[]
        for ns,iface in reversed(ENDPOINTS):
            try:
                row=observation(ns,iface)
                if not same_endpoint(row,self.before[ns]):raise RuntimeError('Namespace/interface identity drift; no deletion')
                if (ns,iface) in self.attempted:
                    if row!=self.before[ns]:
                        if not owned(row,self.loss):raise RuntimeError('Owned qdisc identity drift; no deletion')
                        query(ns,['tc','qdisc','del','dev',iface,'root','handle',HANDLE])
                    self.attempted.remove((ns,iface))
                after=observation(ns,iface)
                if after!=self.before[ns]:raise RuntimeError('Baseline restoration mismatch')
                receipts[ns]=dict(restored=True,observed=after)
            except BaseException as exc:
                errors.append(dict(namespace=ns,error_type=type(exc).__name__,message=str(exc)))
        # All restoration attempts precede evidence transport, including failed ACK.
        self.emit('netem_restored',dict(loss_pct=self.loss,receipts=receipts,errors=errors,
                                      independent_release=False))
        if errors:raise RuntimeError('Bilateral restoration unconfirmed')
        self.restored=True
