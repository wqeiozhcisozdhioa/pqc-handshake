"""Bound, minimal adaptation of the archived, exit-safe case helper."""
from pathlib import Path
HERE=Path(__file__).resolve().parent
OLD=HERE.parent/'placement'
LIB='/home/benchmark/c7-budget-fix-20261027-v2/lib'

def source():
    text=(OLD/'remote_case.py').read_text()
    replacements={
        "ROOT = Path('/dev/shm/chapter7-fragyes-20261021-v3')":"ROOT = Path('/dev/shm/c7bf27')",
        "env=original_environment(state);env['STRONGSWAN_CONF']=str(conf)":
            "env=original_environment(state);env['STRONGSWAN_CONF']=str(conf);env['LD_LIBRARY_PATH']="+repr(LIB)+"+':'+prefix+'/lib/ipsec'",
        "env=original_environment(state);env['STRONGSWAN_CONF']=c['directory']+'/strongswan.conf'":
            "env=original_environment(state);env['STRONGSWAN_CONF']=c['directory']+'/strongswan.conf';env['LD_LIBRARY_PATH']="+repr(LIB)+"+':'+c['prefix']+'/lib/ipsec'",
        "wanted=[prefix+'/lib/ipsec/libcharon.so.0.0.0',":
            "wanted=["+repr(LIB+'/libcharon.so.0.0.0')+",",
    }
    for before,after in replacements.items():
        assert text.count(before)==1,before
        text=text.replace(before,after)
    return text+EXTRA

EXTRA=r'''
def inventory(host, expected):
    # Reuse the previously verified original environment only if still identical.
    empty_original()
    if identity(expected['identity']['pid'])!=expected['identity']:raise RuntimeError('Original identity changed')
    if checked(['pgrep','-x','charon'])['stdout'].split()!=[str(expected['identity']['pid'])]:raise RuntimeError('Other daemon exists')
    if query(['pgrep','-x','tcpdump'])['returncode']!=1:raise RuntimeError('Other capture exists')
    if settings()!=expected['settings_sha256']:raise RuntimeError('Settings changed')
    if checked(['/usr/local/sbin/swanctl','--list-conns'])['stdout']!=expected['connections']['stdout']:raise RuntimeError('Connections changed')
    net=network()
    if net['qdisc']!=expected['qdisc']['stdout'] or net['offloads']!=expected['offloads']['stdout'] or net['topology']!=expected['topology']:raise RuntimeError('Network changed')
    for path,info in expected['artifacts'].items():
        if digest(path)!=info['sha256']:raise RuntimeError('Runtime artifact changed: '+path)
    proc=Path('/proc')/str(expected['identity']['pid'])
    if sorted(os.sched_getaffinity(expected['identity']['pid']))!=expected['affinity']:raise RuntimeError('Affinity changed')
    if [os.readlink(proc/'fd'/str(i)) for i in (1,2)]!=expected['descriptors']:raise RuntimeError('Descriptors changed')
    return dict(passed=True,expected=expected,network=net,readonly=True)

def independent_release(host):
    state=json.loads((ROOT/'state.json').read_text())
    expected=state['expected'];rec=state['restored']['identity']
    if state['host']!=host or not state['restored']['passed']:raise RuntimeError('Restoration not recorded')
    expected=dict(expected,identity=rec)
    result=inventory(host,expected)
    proc=Path('/proc')/str(rec['pid'])
    mapped=sorted({x.rsplit(maxsplit=1)[-1] for x in (proc/'maps').read_text().splitlines() if any(t in x for t in ['libcharon.so','libstrongswan-oqs.so','liboqs.so'])})
    if mapped!=expected['maps']:raise RuntimeError('Original mapped libraries differ')
    for case in state['cases'].values():
        for record in case['processes'].values():
            if identity(record['identity']['pid']) is not None:raise RuntimeError('Test process remains')
    return dict(passed=True,identity=rec,settings=True,connections=True,network=True,artifacts=True,affinity=True,descriptors=True,maps=True,no_owned_processes=True,readonly=True)

_case_dispatch=dispatch
def dispatch(request):
    if request['op']=='inventory':return inventory(request['host'],request['expected'])
    if request['op']=='independent_release':return independent_release(request['host'])
    return _case_dispatch(request)
'''
