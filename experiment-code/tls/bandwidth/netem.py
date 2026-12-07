"""Owned bilateral netem on pre-existing, noqueue-baseline TLS namespaces."""
import json
from decimal import Decimal
import os
import re
import subprocess

ENDPOINTS = (('tlsc','veth-c'),('tlss','veth-s'))
HANDLE = '7e20:'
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

def owned(row, rate_mbps):
    qs=json.loads(row['qdisc_json']);links=json.loads(row['link_json'])
    if len(qs)!=1 or qs[0]['kind']!='netem' or qs[0]['handle']!=HANDLE or qs[0].get('root') is not True:
        return False
    text=row['qdisc_text']
    match=re.search(r'\brate\s+(\d+(?:\.\d+)?)([KMG]?bit)\b',text)
    if not match or text[match.end():].strip():return False
    factor={'bit':1,'Kbit':1000,'Mbit':1000000,'Gbit':1000000000}[match[2]]
    if Decimal(match[1])*factor!=Decimal(str(rate_mbps))*1000000:return False
    if not re.search(r'\blimit 100000\b',text):return False
    if re.search(r'\b(delay|loss|corrupt|duplicate|reorder|gap|ecn|slot|overhead|cellsize)\b',text):return False
    options=qs[0].get('options',{})
    if options:
        if set(options)-{'limit','rate','ecn','gap'}:return False
        if options.get('limit')!=100000 or options.get('ecn',False) or options.get('gap',0):return False
        rate=options.get('rate')
        if not isinstance(rate,dict) or set(rate)-{'rate','packetoverhead','cellsize','celloverhead'}:return False
        if Decimal(str(rate.get('rate',-1)))*8!=Decimal(str(rate_mbps))*1000000:return False
        if any(rate.get(k,0)!=0 for k in ('packetoverhead','cellsize','celloverhead')):return False
    return len(links)==1 and links[0]['mtu']==1500 and links[0]['operstate']=='UP'

class Rate:
    def __init__(self,rate_mbps,emit):
        from contract import RATES
        if rate_mbps not in RATES:raise ValueError('Unapproved bandwidth')
        self.rate=rate_mbps;self.emit=emit;self.attempted=[];self.before={}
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
                if self.rate:
                    self.emit('netem_intent',dict(namespace=ns,interface=iface,
                              rate_mbps=self.rate,before=self.before[ns],handle=HANDLE))
                    self.attempted.append((ns,iface))
                    query(ns,['tc','qdisc','add','dev',iface,'root','handle',HANDLE,
                              'netem','limit','100000','rate',str(self.rate)+'mbit'])
                row=observation(ns,iface)
                accepted=same_endpoint(row,self.before[ns]) and (owned(row,self.rate) if self.rate else baseline(row))
                self.emit('netem_observed',dict(namespace=ns,interface=iface,requested_rate_mbps=self.rate,accepted=accepted,observed=row))
                if not accepted:raise RuntimeError('Actual bandwidth/interface mismatch; observation retained')
                self.emit('netem_applied',dict(namespace=ns,interface=iface,rate_mbps=self.rate,before=self.before[ns],observed=row))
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
                        if not owned(row,self.rate):raise RuntimeError('Owned qdisc identity drift; no deletion')
                        query(ns,['tc','qdisc','del','dev',iface,'root','handle',HANDLE])
                    self.attempted.remove((ns,iface))
                after=observation(ns,iface)
                if after!=self.before[ns]:raise RuntimeError('Baseline restoration mismatch')
                receipts[ns]=dict(restored=True,observed=after)
            except BaseException as exc:
                errors.append(dict(namespace=ns,error_type=type(exc).__name__,message=str(exc)))
        # All restoration attempts precede evidence transport, including failed ACK.
        self.emit('netem_restored',dict(rate_mbps=self.rate,receipts=receipts,errors=errors,
                                      independent_release=False))
        if errors:raise RuntimeError('Bilateral restoration unconfirmed')
