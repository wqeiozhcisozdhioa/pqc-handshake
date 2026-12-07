"""Scoped packetization settings for random packet loss; exact original restore."""
import re
from netem import ENDPOINTS,query,observation,same_endpoint

FLAGS={'gro':'generic-receive-offload','gso':'generic-segmentation-offload','tso':'tcp-segmentation-offload'}

def values(text):
    result={}
    for key,name in FLAGS.items():
        found=re.search(r'^'+name+r': (on|off)(?: \[fixed\])?$',text,re.M)
        if not found:raise RuntimeError('Offload state unavailable')
        result[key]=found[1]
    return result

def read(ns,iface):return dict(network=observation(ns,iface),offloads=query(ns,['ethtool','-k',iface]))

def unchanged_network(a,b):return a['network']==b['network'] and same_endpoint(a['network'],b['network'])

ALLOWED_CLOSE=set(FLAGS.values())|{'tx-tcp-segmentation','tx-tcp-ecn-segmentation','tx-tcp-mangleid-segmentation','tx-tcp6-segmentation'}

def owned_closure(actual,before):
    """Permit only a subset of our requested on->off feature transitions."""
    if not unchanged_network(actual,before):return False
    a=actual['offloads'].splitlines();b=before['offloads'].splitlines()
    if len(a)!=len(b):return False
    for new,old in zip(a,b):
        if new==old:continue
        x=re.fullmatch(r'(\s*)([a-z0-9-]+): (on|off)(.*)',new)
        y=re.fullmatch(r'(\s*)([a-z0-9-]+): (on|off)(.*)',old)
        if not x or not y or x[2] not in ALLOWED_CLOSE or (x[1],x[2],x[4])!=(y[1],y[2],y[4]) or (y[3],x[3])!=('on','off') or '[fixed]' in y[4]:return False
    return True

class Offloads:
    def __init__(self,emit):
        self.emit=emit;self.before={};self.after={};self.attempted=[];self.restore_attempted=False;self.restored=False
    def start(self):
        for ns,iface in ENDPOINTS:
            self.before[ns]=read(ns,iface);values(self.before[ns]['offloads'])
        try:
            for ns,iface in ENDPOINTS:
                before=self.before[ns]
                if read(ns,iface)!=before:raise RuntimeError('Offload baseline drift before mutation')
                self.emit('offload_intent',dict(namespace=ns,interface=iface,before=before,requested=dict(gro='off',gso='off',tso='off')))
                self.attempted.append((ns,iface))
                query(ns,['ethtool','-K',iface,'gro','off','gso','off','tso','off'])
                actual=read(ns,iface);self.after[ns]=actual
                accepted=owned_closure(actual,before) and values(actual['offloads'])==dict(gro='off',gso='off',tso='off')
                self.emit('offload_applied',dict(namespace=ns,interface=iface,accepted=accepted,observed=actual))
                if not accepted:raise RuntimeError('Packetization change rejected')
        except BaseException:
            self.restore();raise
    def restore(self):
        if self.restore_attempted:
            if self.restored:return
            raise RuntimeError('Previous offload restoration failed; fresh independent recovery required')
        self.restore_attempted=True;errors=[];receipts={}
        for ns,iface in reversed(self.attempted):
            try:
                before=self.before[ns];actual=read(ns,iface)
                if not unchanged_network(actual,before):raise RuntimeError('Network identity/state drift before offload restore')
                if actual!=before:
                    if not owned_closure(actual,before) or (ns in self.after and actual!=self.after[ns]):raise RuntimeError('Applied offload identity unconfirmed; no overwrite')
                    original=values(before['offloads']);args=['ethtool','-K',iface]
                    for key in ('gro','gso','tso'):args.extend([key,original[key]])
                    query(ns,args)
                after=read(ns,iface)
                if after!=before:raise RuntimeError('Original complete offload state not restored')
                receipts[ns]=dict(restored=True,observed=after)
            except BaseException as exc:errors.append(dict(namespace=ns,error_type=type(exc).__name__,message=str(exc)))
        self.emit('offload_restored',dict(receipts=receipts,errors=errors,independent_release=False))
        if errors:raise RuntimeError('Packetization restoration unconfirmed')
        self.restored=True
