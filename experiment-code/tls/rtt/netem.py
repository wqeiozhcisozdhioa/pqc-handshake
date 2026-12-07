"""Owned bilateral netem on pre-existing, noqueue-baseline TLS namespaces."""
import json
from decimal import Decimal
import os
import re
import subprocess

ENDPOINTS = (('tlsc','veth-c'),('tlss','veth-s'))
HANDLE = '7e10:'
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

def owned(row, rtt_ms):
    qs=json.loads(row['qdisc_json'])
    if len(qs)!=1 or qs[0]['kind']!='netem' or qs[0]['handle']!=HANDLE or qs[0].get('root') is not True:
        return False
    text=row['qdisc_text']
    match=re.search(r'\bdelay\s+(\d+(?:\.\d+)?)(us|ms|s)\b',text)
    if not match:return False
    if text[match.end():].strip():return False  # no jitter/correlation/distribution or extra impairment
    actual=Decimal(match[1])*dict(us=Decimal(1),ms=Decimal(1000),s=Decimal(1000000))[match[2]]
    if abs(actual-Decimal(rtt_ms)*500)>REPORT_TOLERANCE_US:return False
    options=qs[0].get('options',{})
    if options:
        delay=options.get('delay',{})
        if abs(Decimal(str(delay.get('delay',-1)))*1000000-Decimal(rtt_ms)*500)>REPORT_TOLERANCE_US:return False
        if delay.get('jitter')!=0 or delay.get('correlation')!=0:return False
        if options.get('ecn',False) or options.get('gap',0)!=0:return False
        if set(options)-{'limit','delay','ecn','gap'}:return False
    # New qdisc is delay-only; any unexpected impairment refuses adoption/deletion.
    if re.search(r'\b(loss|rate|corrupt|duplicate|reorder|gap|ecn|slot)\b',text):return False
    links=json.loads(row['link_json'])
    return len(links)==1 and links[0]['mtu']==1500 and links[0]['operstate']=='UP'

class Delay:
    def __init__(self,rtt_ms,emit):
        from contract import RTTS
        if rtt_ms not in RTTS:raise ValueError('Unapproved RTT')
        self.rtt=rtt_ms;self.emit=emit;self.attempted=[];self.before={}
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
                if self.rtt:
                    self.emit('netem_intent',dict(namespace=ns,interface=iface,
                              rtt_ms=self.rtt,before=self.before[ns],handle=HANDLE))
                    self.attempted.append((ns,iface))
                    query(ns,['tc','qdisc','add','dev',iface,'root','handle',HANDLE,
                              'netem','delay',str(self.rtt*500)+'us'])
                row=observation(ns,iface)
                accepted=same_endpoint(row,self.before[ns]) and (owned(row,self.rtt) if self.rtt else baseline(row))
                reported=(json.loads(row['qdisc_json'])[0].get('options',{}).get('delay',{}).get('delay') if self.rtt else 0)
                self.emit('netem_observed',dict(namespace=ns,interface=iface,requested_rtt_ms=self.rtt,requested_one_way_us=self.rtt*500,reported_delay_seconds=reported,report_tolerance_us=1,accepted=accepted,observed=row))
                if not accepted:raise RuntimeError('Actual delay or interface mismatch; observation retained')
                self.emit('netem_applied',dict(namespace=ns,interface=iface,rtt_ms=self.rtt,
                            one_way_us=self.rtt*500,before=self.before[ns],observed=row))
        except BaseException:
            self.restore();raise
    def restore(self):
        receipts={};errors=[]
        for ns,iface in reversed(ENDPOINTS):
            try:
                row=observation(ns,iface)
                if not same_endpoint(row,self.before[ns]):raise RuntimeError('Namespace/interface identity drift; no deletion')
                if (ns,iface) in self.attempted:
                    if row!=self.before[ns]:
                        if not owned(row,self.rtt):raise RuntimeError('Owned qdisc identity drift; no deletion')
                        query(ns,['tc','qdisc','del','dev',iface,'root','handle',HANDLE])
                    self.attempted.remove((ns,iface))
                after=observation(ns,iface)
                if after!=self.before[ns]:raise RuntimeError('Baseline restoration mismatch')
                receipts[ns]=dict(restored=True,observed=after)
            except BaseException as exc:
                errors.append(dict(namespace=ns,error_type=type(exc).__name__,message=str(exc)))
        # All restoration attempts precede evidence transport, including failed ACK.
        self.emit('netem_restored',dict(rtt_ms=self.rtt,receipts=receipts,errors=errors,
                                      independent_release=False))
        if errors:raise RuntimeError('Bilateral restoration unconfirmed')
