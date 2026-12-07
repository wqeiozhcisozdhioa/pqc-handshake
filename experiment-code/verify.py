"""Recompute results offline. Run with Python 3.9+; do not use -O."""
import argparse,csv,hashlib,itertools,json,math,sys
from collections import Counter,defaultdict
from statistics import median
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];D=ROOT/'experimental-data'
def rows(name):
    with (D/name).open(newline='') as f:yield from csv.DictReader(f)
def eq(a,b,tol=1e-7):
    if abs(float(a)-float(b))>tol:raise ValueError((a,b))
def group(data,keys,val):
    result=defaultdict(list)
    for x in data:result[tuple(x[k] for k in keys.split())].append(val(x))
    return result
def pct(v):
    s=sorted(v);i=.95*(len(s)-1);return s[int(i)]+(s[math.ceil(i)]-s[int(i)])*(i-int(i))
def main():
    if not __debug__:raise RuntimeError('Do not run with -O')
    out={};ref=json.loads((D/'reference-results.json').read_text())
    builds=list(rows('build-control/refc-target.csv'))
    assert len(builds)==2 and builds[0]['sha256']==builds[1]['sha256'] and builds[0]['target']!=builds[1]['target']
    for manifest in ROOT.glob('*/SHA256SUMS'):
        entries=manifest.read_text().splitlines()
        for row in entries:
            h,n=row.split('  ',1);assert h==hashlib.sha256((manifest.parent/n).read_bytes()).hexdigest(),n
    obs=defaultdict(list)
    for x in rows('algorithm-sweep/tls-windows.csv'):
        t=float(x['elapsed_ns'])/1e6/int(x['connections']);eq(t,x['cost_ms'])
        obs[x['cell_id'].split('-',2)[2]].append(t)
    assert len(obs)==24 and all(len(v)==80 for v in obs.values())
    for k,v in obs.items():eq(median(v),ref['tls_sweep_ms'][k])
    ike=group(rows('algorithm-sweep/ike-attempts.csv'),'configuration',lambda x:int(x['latency_ns'])/1e6)
    assert len(ike)==19 and all(len(v)==200 for v in ike.values())
    for (k,),v in ike.items():eq(median(v),ref['ike_sweep_ms'][k])
    out['algorithm_sweep']={'tls_windows':1920,'ike_attempts_including_one_raw_only_control':3800}
    ops=group(rows('primitives/formal.csv'),'algorithm operation mode',lambda x:float(x['mean_us']))
    assert all(len(v)==6 for v in ops.values())
    out['primitive_timings']=[{'algorithm':k,'operation':op,'refc_us':median(v),'neon_us':median(ops[k,op,'neon']),'speedup':median(v)/median(ops[k,op,'neon'])} for (k,op,m),v in sorted(ops.items()) if m=='refc']
    apr={}
    for proto,file,key,fn in [('TLS','low-load/tls-windows.csv','mode',lambda x:float(x['wall_elapsed_ms'])/int(x['connections'])),('IKEv2/IPsec','low-load/ike-attempts.csv','build',lambda x:int(x['latency_ns'])/1e6)]:
        groups=group(rows(file),'configuration '+key,fn)
        for (c,m),v in groups.items():eq(median(v),ref['low_load'][proto][c]['medians'][m])
        for c in sorted({k[0] for k in groups}):
            apr[proto+' / '+c]=100*(1-median(groups[c,'neon' if proto=='TLS' else 'fullneon'])/median(groups[c,'refc']))
    out['low_load_APR_percent']=apr
    g=group(rows('concurrency/handshakes.csv'),'protocol concurrency build block',lambda x:int(x['latency_ns'])/1e6)
    assert len(g)==144 and all(len(v)==200 for v in g.values())
    for proto,records in ref['concurrency'].items():
        for rec in records:
            c=str(rec['concurrency']);p=lambda m:[median(g[proto,c,m,str(b)]) for b in range(1,7)]
            meds=rec.get('medians_ms') or rec['build_medians_ms']
            for k,v in meds.items():eq(median(p(k)),v)
            e=rec if 'saving_ms' in rec else rec['effects']['fullneon']
            eq(median(x-y for x,y in zip(p('refc'),p('fullneon'))),e['saving_ms'])
            eq(100*(1-median(y/x for x,y in zip(p('refc'),p('fullneon')))),e['reduction_pct'])
    out['formal_concurrent_handshakes_per_protocol']=14400
    modes=lambda m:'fullneon' if m=='neon' else m
    loss={};effects={}
    for scope,f,condition,proto,expected_n in [('rtt','tls-windows','added_rtt_ms','TLS',3840),('rtt','ike-attempts','added_rtt_ms','IKEv2/IPsec',38400),('bandwidth','tls-windows','bandwidth_mbps','TLS',3360),('bandwidth','ike-attempts','bandwidth_mbps','IKEv2/IPsec',33600),('loss','attempts','loss_pct',None,67200)]:
        g=defaultdict(list);blocks=defaultdict(list);counts=Counter();n=0
        for a in rows(scope+'/'+f+'.csv'):
            n+=1;protocol=proto or a['protocol'];k=(protocol,a['configuration'],float(a[condition] or -1),modes(a['build']));counts[k]+=1
            if a.get('outcome','ok')!='ok':continue
            value=float(a['latency_ms']);g[k].append(value)
            if 'block' in a:blocks[k+(int(a['block']),)].append(value)
        assert n==expected_n
        if scope=='loss':
            loss=g;assert set(counts.values())=={800}
            assert sum(len(v) for k,v in g.items() if k[0]=='IKEv2/IPsec')==33439
        for a in rows(scope+'/plotted-points.csv'):
            if proto and ('TLS' if a['protocol']=='TLS' else 'IKEv2/IPsec')!=proto:continue
            if scope=='loss' and a.get('metric') not in ('median_ms','median'):continue
            k=(proto or a['protocol'],a['configuration'],float(a[condition] or -1),modes(a['build']));eq(median(g[k]),a.get('median_ms') or a['value'])
        if blocks:
            path={'rtt':'tls-build-effects','bandwidth':'bandwidth-build-effects','loss':'loss-build-effects'}[scope]
            for a in rows(scope+'/'+path+'.csv'):
                protocol=a.get('protocol','TLS')
                if proto and protocol!=proto:continue
                cfg=a['configuration'];cond=float(a[condition] or -1)
                pairs=[(median(blocks[protocol,cfg,cond,'refc',b]),median(blocks[protocol,cfg,cond,'fullneon',b])) for b in range(1,9)]
                v=median(100*(1-y/x) for x,y in pairs);eq(v,a['neon_reduction_percent'])
                if cfg=='pure-mldsa' and cond in (-1,0):effects[scope+'/'+protocol]=v
        out[scope+'/'+(proto or 'both')+'_formal']=n
    for a in rows('loss/appendix-p95-completion.csv'):
        for b in ('refc','fullneon'):
            v=loss[a['protocol'],a['configuration'],float(a['loss_pct']),b]
            eq(pct(v),a[b+'_p95_ms']);eq(len(v),a[b+'_completed'])
    out['zero_stress_within_block_reductions_percent']=effects
    wires=defaultdict(list)
    for w in rows('ike-placement-and-policy-wire.csv'):
        wires[w['campaign'],w['case'],w['capture_role']].append(w)
    captures=list(rows('ike-placement-and-policy-captures.csv'))
    assert len(captures)==len({(c['campaign'],c['case'],c['capture_role']) for c in captures})==84
    for c in captures:eq(len(wires[c['campaign'],c['case'],c['capture_role']]),c['ike_datagrams'])
    for a in rows('ike-placement/handshakes.csv'):
        for role in ('initiator','responder'):
            v=wires['placement','b-'+a['config']+'-r'+a['replicate'],role]
            for typ,send in [('request','initiator'),('response','responder')]:
                x=next(x for x in v if x['exchange']=='34' and x['sender_role']==send)
                eq(x['ike_bytes'],a[typ+'_bytes']);eq(x['ip_fragments'],a[typ+'_ip_fragments'])
    cases=list(rows('ike-policy/cases.csv'));assert len(cases)==9 and all(x['passed']=='True' and x['authenticated']==x['expected_success'] for x in cases)
    for a in cases:
        for role in ('initiator','responder'):
            for which,send in [('request','initiator'),('response','responder')]:
                s={int(x['ike_bytes']) for x in wires['policy','p-'+a['name'],role] if x['exchange']=='34' and x['sender_role']==send}
                expected=a['observed_'+which+'_bytes'];assert s==({int(expected)} if expected else set())
    out['ike_policy_cases_passed']=9
    print(json.dumps(out,indent=2))
if __name__=='__main__':main()
