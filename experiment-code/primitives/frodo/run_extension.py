#!/usr/bin/env python3
"""Isolated NTRU NEON extension: never changes installed protocol libraries."""
import hashlib
import json
import os
from pathlib import Path
import statistics
import subprocess
import time

BASE=Path(__file__).resolve().parent
ROOT=Path('/home/benchmark/oqs-tls')
PREFIX=ROOT/'liboqs-ref'
LIB=PREFIX/'lib/liboqs.so.0.15.0'
SPEED=ROOT/'liboqs-src/build-ref/tests/speed_kem'
SOURCES=('cmov.c','crypto_sort_int32.c','kem.c','owcpa.c','pack3.c','packq.c',
         'poly.c','neon_poly_lift.c','neon_poly_mod.c','poly_r2_inv.c',
         'neon_batch_multiplication.c','neon_matrix_transpose.c',
         'neon_poly_rq_mul.c','poly_s3_inv.c','sample.c','sample_iid.c')
def sha(path): return hashlib.sha256(Path(path).read_bytes()).hexdigest()
def command(args, name, env=None):
    result=subprocess.run(args,cwd=BASE,env=env,text=True,capture_output=True)
    (BASE/(name+'.stdout')).write_text(result.stdout)
    (BASE/(name+'.stderr')).write_text(result.stderr)
    with (BASE/'commands.jsonl').open('a') as f:
        f.write(json.dumps(dict(command=args,returncode=result.returncode))+'\n')
    if result.returncode: raise RuntimeError(name+' failed: '+result.stderr[-2500:])
    return result
def measure(algorithm, plugin, mode, block, position):
    name=f'{algorithm}-b{block}-p{position}-{mode}'
    env=dict(os.environ,LD_LIBRARY_PATH=str(LIB.parent))
    env.pop('LD_PRELOAD',None)
    if plugin: env['LD_PRELOAD']=str(plugin)
    args=['taskset','-c','0',str(SPEED),'-d','1','-i',algorithm]
    with (BASE/(name+'.stdout')).open('w') as out,(BASE/(name+'.stderr')).open('w') as err:
        p=subprocess.Popen(args,env=env,stdout=out,stderr=err)
        try:
            maps=''
            deadline=time.monotonic()+1
            while time.monotonic()<deadline:
                maps=Path(f'/proc/{p.pid}/maps').read_text()
                if str(LIB) in maps and (not plugin or str(plugin) in maps): break
                time.sleep(.005)
            if str(LIB) not in maps or (plugin and str(plugin) not in maps):
                raise RuntimeError('loaded mapping mismatch')
            code=p.wait(timeout=120)
        except BaseException:
            if p.poll() is None: p.kill();p.wait()
            raise
    (BASE/(name+'.maps')).write_text(maps)
    stderr=(BASE/(name+'.stderr')).read_text()
    marker=('NEON' if mode=='neon' else 'REFERENCE')+'_EXTENSION_DISPATCH='+algorithm
    if code or (plugin and marker not in stderr):
        raise RuntimeError('dispatch or returncode failure')
    operations={}
    for line in (BASE/(name+'.stdout')).read_text().splitlines():
        fields=[s.strip() for s in line.split('|')]
        if fields[0] in ('keygen','encaps','decaps'):
            operations[fields[0]]=dict(iterations=int(fields[1]),mean_us=float(fields[3]))
    if len(operations)!=3: raise RuntimeError('missing operation')
    record=dict(algorithm=algorithm,mode=mode,block=block,position=position,
                warmup=block==0,command=args,returncode=code,operations=operations,
                library_sha256=sha(LIB),plugin_sha256=sha(plugin) if plugin else None,
                executable_sha256=sha(SPEED),stdout_sha256=sha(BASE/(name+'.stdout')))
    with (BASE/'records.jsonl').open('a') as f: f.write(json.dumps(record)+'\n')
    return record
def main():
    if (BASE/'status.json').exists(): raise RuntimeError('campaign already exists')
    state=dict(status='running',started_epoch=time.time(),cpu_affinity=[0],
               repeats=6,operation_seconds=1,keepalive=False,source_commit='eac920400c21925b146e3e0d0c45e85f2334a92d')
    def save(): (BASE/'status.json').write_text(json.dumps(state,indent=2)+'\n')
    save()
    try:
        common=['gcc','-O3','-DNDEBUG','-fPIC','-mcpu=native','-I'+str(PREFIX/'include')]
        hash_src=BASE/'vendor/neon/ntru/neon-hps2048677'
        command(common+['-I'+str(hash_src),'compatibility.c',str(hash_src/'fips202.c'),'-L'+str(LIB.parent),'-Wl,-rpath,'+str(LIB.parent),'-loqs','-ldl','-o','compatibility'],'build-compatibility')
        formal=[]
        for n in (509,677):
            alg=f'NTRU-HPS-2048-{n}'
            src=BASE/f'vendor/neon/ntru/neon-hps2048{n}'
            plugin=BASE/f'libntru{n}-neon.so'
            args=common+['-shared','-Wl,-z,defs','-DCRYPTO_NAMESPACE(s)=ntru_##s',
                  '-DTARGET_ALGORITHM="'+alg+'"','-I'+str(src)]+[str(src/('neon_sample_iid.c' if n==509 and s=='sample_iid.c' else s)) for s in SOURCES]+[
                  str(hash_src/'fips202.c'),'bridge.c','hook.c','-L'+str(LIB.parent),'-Wl,-rpath,'+str(LIB.parent),'-loqs','-ldl','-o',str(plugin)]
            command(args,f'build-{n}')
            command(['objdump','-d',str(plugin)],f'disassembly-{n}')
            dis=(BASE/f'disassembly-{n}.stdout').read_text()
            if not any(x in dis for x in ('.8h','.4s','.16b')): raise RuntimeError('no SIMD vector operands found')
            command([str(BASE/'compatibility'),alg,str(plugin)],f'compatibility-{n}')
            refsrc=BASE/f'reference/src/kem/ntru/pqclean_ntruhps2048{n}_clean'
            refplugin=BASE/f'libntru{n}-reference.so'
            refargs=common+['-shared','-Wl,-z,defs','-DREFERENCE_BACKEND',
                     '-DTARGET_ALGORITHM="'+alg+'"','-I'+str(refsrc),'-I'+str(hash_src)]
            if n==509: refargs.append('-DPARAMETER_509')
            command(refargs+[str(p) for p in sorted(refsrc.glob('*.c'))]+[
                    str(hash_src/'fips202.c'),'bridge.c','hook.c','-L'+str(LIB.parent),
                    '-Wl,-rpath,'+str(LIB.parent),'-loqs','-ldl','-o',str(refplugin)],f'build-ref-{n}')
            for pos,mode in enumerate(('refc','neon'),1): measure(alg,refplugin if mode=='refc' else plugin,mode,0,pos)
            for block in range(1,7):
                modes=('refc','neon') if block%2 else ('neon','refc')
                for position,mode in enumerate(modes,1): formal.append(measure(alg,refplugin if mode=='refc' else plugin,mode,block,position))
                print(alg,'block',block,'complete',flush=True)
            state.setdefault('completed',[]).append(alg);save()
        summary=[]
        for alg in sorted({r['algorithm'] for r in formal}):
            for op in ('keygen','encaps','decaps'):
                med={m:statistics.median(r['operations'][op]['mean_us'] for r in formal if r['algorithm']==alg and r['mode']==m) for m in ('refc','neon')}
                summary.append(dict(algorithm=alg,operation=op,**med,speedup=med['refc']/med['neon']))
        (BASE/'summary.json').write_text(json.dumps(summary,indent=2)+'\n')
        state['status']='complete'
    except BaseException as e:
        state.update(status='failed',error=repr(e));raise
    finally:
        state['ended_epoch']=time.time();save()
if __name__=='__main__': main()
