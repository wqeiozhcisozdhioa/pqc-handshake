"""Owned rate-only shaping of bilateral peer UDP; management TCP bypasses it."""
import ipaddress
import json
from decimal import Decimal
import re
from serial_runtime import HOSTS

ROOT='7e30:'
CHILD='7e31:'
RATES=(None,1000,100,10,5,1,0.5)

def observe(campaign,host):
    return campaign.py(host,'''import json,os,subprocess
def q(a):
 p=subprocess.run(a,capture_output=True,text=True,timeout=10)
 if p.returncode:raise RuntimeError('required network query failed')
 return p.stdout
print(json.dumps(dict(qdisc_json=q(['tc','-j','qdisc','show','dev','ens160']),
 qdisc_text=q(['tc','qdisc','show','dev','ens160']),
 filters=q(['tc','filter','show','dev','ens160']),
 link_json=q(['ip','-j','-d','link','show','dev','ens160']),
 namespace_inode=os.stat('/proc/self/ns/net').st_ino)))
''')

def same_endpoint(a,b):
    x=json.loads(a['link_json']);y=json.loads(b['link_json'])
    return a['namespace_inode']==b['namespace_inode'] and len(x)==len(y)==1 and (x[0]['ifindex'],x[0]['ifname'])==(y[0]['ifindex'],y[0]['ifname'])

def link_ok(row):
    ls=json.loads(row['link_json'])
    return len(ls)==1 and ls[0]['ifname']=='ens160' and ls[0]['mtu']==1500 and ls[0]['operstate']=='UP'

def plain(row):
    qs=json.loads(row['qdisc_json'])
    return (len(qs)==1 and qs[0]['kind'] in ('fq_codel','pfifo_fast','noqueue')
        and qs[0]['handle']=='0:' and qs[0].get('root') is True
        and not row['filters'].strip() and link_ok(row))

def filter_ok(text,host):
    peer=next(h for h in HOSTS if h!=host)
    lines=[x.strip() for x in text.splitlines() if x.strip()]
    lines=[x.replace('filter parent 7e30: ', 'filter ', 1) if x.startswith('filter parent 7e30: ') else x for x in lines]
    if len(lines)!=6:return False
    if lines[0]!='filter protocol ip pref 1 u32 chain 0':return False
    if not re.fullmatch(r'filter protocol ip pref 1 u32 chain 0 fh [0-9a-f]+: ht divisor 1',lines[1]):return False
    if not re.fullmatch(r'filter protocol ip pref 1 u32 chain 0 fh [0-9a-f]+::[0-9a-f]+ order \d+ key ht [0-9a-f]+ bkt 0 flowid 7e30:1 not_in_hw',lines[2]):return False
    wanted={'match '+format(int(ipaddress.IPv4Address(host)),'08x')+'/ffffffff at 12',
            'match '+format(int(ipaddress.IPv4Address(peer)),'08x')+'/ffffffff at 16',
            'match 00110000/00ff0000 at 8'}
    return set(lines[3:])==wanted

def owned_stage(row,rate,host):
    """Return exact applied stage 1/2/3, or zero for unknown/foreign state."""
    if not link_ok(row):return 0
    qs=json.loads(row['qdisc_json']);text=row['qdisc_text']
    root=[q for q in qs if q.get('root') is True]
    if len(root)!=1 or root[0]['kind']!='prio' or root[0]['handle']!=ROOT:return 0
    options=root[0].get('options',{})
    if options and (options.get('bands')!=3 or options.get('priomap')!=[2]*16 or options.get('multiqueue',False) not in (False,0) or set(options)-{'bands','priomap','multiqueue'}):return 0
    lines=[x.strip() for x in text.splitlines() if x.strip()]
    root_line=[x for x in lines if x.startswith('qdisc prio '+ROOT+' root ')]
    if len(root_line)!=1 or not re.fullmatch(r'qdisc prio 7e30: root(?: refcnt \d+)? bands 3 priomap'+r' 2'*16,root_line[0]):return 0
    if len(qs)==1 and len(lines)==1 and not row['filters'].strip():return 1
    child=[q for q in qs if q.get('handle')==CHILD]
    if len(qs)!=2 or len(lines)!=2 or len(child)!=1 or child[0]['kind']!='netem' or child[0].get('parent')!='7e30:1':return 0
    rate_line=[x for x in lines if x.startswith('qdisc netem '+CHILD+' parent 7e30:1 ')]
    if len(rate_line)!=1:return 0
    m=re.fullmatch(r'qdisc netem 7e31: parent 7e30:1(?: refcnt \d+)? limit 100000 rate (\d+(?:\.\d+)?)([KMG]?bit)',rate_line[0])
    if not m or Decimal(m[1])*{'bit':1,'Kbit':1000,'Mbit':1000000,'Gbit':1000000000}[m[2]]!=Decimal(str(rate))*1000000:return 0
    options=child[0].get('options',{})
    if options:
        if set(options)-{'limit','rate','ecn','gap'} or options.get('limit')!=100000 or options.get('ecn',False) or options.get('gap',0):return 0
        r=options.get('rate')
        if not isinstance(r,dict) or set(r)-{'rate','packetoverhead','cellsize','celloverhead'}:return 0
        if Decimal(str(r.get('rate',-1)))*8!=Decimal(str(rate))*1000000:return 0
        if any(r.get(k,0)!=0 for k in ('packetoverhead','cellsize','celloverhead')):return 0
    if not row['filters'].strip():return 2
    return 3 if filter_ok(row['filters'],host) else 0

class BilateralRate:
    def __init__(self,campaign,rate):
        if rate not in RATES:raise ValueError('Unapproved bandwidth')
        self.c=campaign;self.rate=rate;self.before={};self.attempted=[];self.stage_intent={};self.restored=False;self.restore_attempted=False
    def expected(self,h,row):
        self.c.bandwidth_expected_qdisc[h]=row['qdisc_text']
        self.c.bandwidth_expected_filters[h]=row['filters']
    def start(self):
        for h in HOSTS:
            row=observe(self.c,h)
            if not plain(row) or row['qdisc_text']!=self.c.before[h]['topology']['qdisc'] or row['filters']!=self.c.before[h]['topology']['filter_settings']:
                raise RuntimeError('Not original default qdisc/filter; no shaping')
            self.before[h]=row
        try:
            for h in HOSTS:
                row=observe(self.c,h)
                if not same_endpoint(row,self.before[h]) or row!=self.before[h]:raise RuntimeError('Endpoint/baseline changed before shaping')
                if self.rate is not None:
                    peer=next(x for x in HOSTS if x!=h)
                    commands=[
                        'tc qdisc add dev ens160 root handle '+ROOT+' prio bands 3 priomap '+' '.join(['2']*16),
                        'tc qdisc add dev ens160 parent 7e30:1 handle '+CHILD+' netem limit 100000 rate '+str(self.rate)+'mbit',
                        'tc filter add dev ens160 parent '+ROOT+' protocol ip pref 1 u32 match ip src '+h+'/32 match ip dst '+peer+'/32 match ip protocol 17 0xff flowid 7e30:1']
                    self.attempted.append(h)
                    for stage,command in enumerate(commands,1):
                        self.c.record(dict(kind='bandwidth_qdisc_intent',host=h,rate_mbps=self.rate,stage=stage,command=command,before=row))
                        self.stage_intent[h]=stage
                        self.c.run(h,command)
                        row=observe(self.c,h)
                        if not same_endpoint(row,self.before[h]) or owned_stage(row,self.rate,h)!=stage:raise RuntimeError('Actual bandwidth topology differs')
                after=observe(self.c,h)
                if not same_endpoint(after,self.before[h]) or not (owned_stage(after,self.rate,h)==3 if self.rate is not None else after==self.before[h]):raise RuntimeError('Actual rate/interface differs')
                self.expected(h,after)
                self.c.record(dict(kind='bandwidth_qdisc_applied',host=h,rate_mbps=self.rate,observed=after))
        except BaseException:
            self.restore();raise
    def restore(self):
        if self.restored:return
        if self.restore_attempted:raise RuntimeError('Prior IKE restoration failed; no retry')
        self.restore_attempted=True;receipts={};errors=[]
        for h in reversed(HOSTS):
            try:
                current=observe(self.c,h)
                if not same_endpoint(current,self.before[h]):raise RuntimeError('Endpoint identity drift; no deletion')
                if h in self.attempted:
                    if current!=self.before[h]:
                        stage=owned_stage(current,self.rate,h)
                        # A failed checked command can have applied or not applied.
                        if stage not in (self.stage_intent.get(h,0),self.stage_intent.get(h,0)-1) or stage<1:raise RuntimeError('Owned qdisc drift; no deletion')
                        self.c.run(h,'tc qdisc del dev ens160 root handle '+ROOT)
                    self.attempted.remove(h)
                after=observe(self.c,h)
                if after!=self.before[h]:raise RuntimeError('Original qdisc/filter restoration mismatch')
                self.expected(h,after);receipts[h]=dict(restored=True,observed=after)
            except BaseException as exc:errors.append(dict(host=h,error_type=type(exc).__name__,message=str(exc)))
        self.restored=not errors
        self.c.record(dict(kind='bandwidth_qdisc_restore',rate_mbps=self.rate,receipts=receipts,errors=errors,independent_release=False))
        if errors:raise RuntimeError('Bilateral IKE network restoration unconfirmed')
