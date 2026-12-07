#!/usr/bin/env python3
"""Attempt remaining compatible C backends, recording all failed gates."""
import json
import os
from pathlib import Path
import statistics
import time
import run_extension as bench
BASE=Path(__file__).resolve().parent
def main():
    if (BASE/'candidate-status.json').exists(): raise RuntimeError('existing attempt')
    state=dict(status='running',results=[],started_epoch=time.time())
    common=['gcc','-O3','-DNDEBUG','-fPIC','-mcpu=native','-I'+str(bench.PREFIX/'include')]
    end=['-L'+str(bench.LIB.parent),'-Wl,-rpath,'+str(bench.LIB.parent),'-loqs','-ldl']
    hashdir=BASE/'vendor/neon/ntru/neon-hps2048677'
    bench.command(common+['-I'+str(hashdir),'compatibility.c',str(hashdir/'fips202.c')]+end+['-o','compatibility'],'build-compatibility')
    for alg in os.environ.get('CANDIDATES','sntrup761,FrodoKEM-640-AES').split(','):
        entry=dict(algorithm=alg,status='running');state['results'].append(entry)
        def save(): (BASE/'candidate-status.json').write_text(json.dumps(state,indent=2)+'\n')
        save()
        try:
            plugin=BASE/('lib'+alg+'-neon.so');refplugin=None
            if alg=='sntrup761':
                root=BASE/'sntrup';src=root/'sntrup761/aarch64_gt_rader_bruun'
                csrc=('Decode.c','Encode.c','kem.c','sntrup_core.c','hash.c','type/int32.c','type/uint32.c',
                      'poly_mulmod.c','poly_mask.c','poly_encode_decode.c','poly_arith.c','poly_recip.c',
                      'polymul/poly_basic.c','polymul/poly_vec.c','polymul/polymul.c','polymul/rader.c')
                asm=('divstep_utils.S','polymul/Bruun_GF_mul.S','polymul/iNTT.S','polymul/NTT.S',
                     'polymul/mul.S','polymul/rader.S','polymul/radix3.S')
                cmd=common+['-shared','-Wl,-z,defs','-DTARGET_ALGORITHM="sntrup761"']
                cmd+=['-I'+str(p) for p in (src,root/'hash',root/'sort',root/'randombytes')]
                cmd+=[str(src/s) for s in csrc+asm]+[str(root/'sort/crypto_sort.c'),'sntrup_sampling.c','sntrup_api.c','bridge.c','hook.c']+end+['-lcrypto','-o',str(plugin)]
                bench.command(cmd,'build-sntrup')
            else:
                root=BASE/'frodo';src=root/'PQCrypto-LWEKE/FrodoKEM/src';hashsrc=root/'neon-ntt/common'
                # Source-only instantiation: explicitly select scalar vs vector
                # sampling; never use artifact's automatic-NEON "ref" target.
                original=(src/'frodo640.c').read_text()
                modified=original.replace('#elif defined(__ARM_NEON)','#elif defined(OPT_NEON)')
                if modified==original: raise RuntimeError('sampling selector not found')
                generated=BASE/'frodo640-adapted.c';generated.write_text(modified)
                noise=src/'noise_neon.c'
                original_noise=noise.read_text()
                patched_noise=original_noise.replace('cmtst.8h %0, %1, %2','cmtst %0.8h, %1.8h, %2.8h').replace('bsl.16b %0, %1, %2','bsl %0.16b, %1.16b, %2.16b')
                if patched_noise==original_noise: raise RuntimeError('assembler portability selectors not found')
                (BASE/'noise_neon.original.c').write_text(original_noise)
                noise.write_text(patched_noise)
                for mode in ('refc','neon'):
                    target=plugin if mode=='neon' else BASE/'libFrodoKEM-640-AES-reference.so'
                    defs=['-DNIX','-D_ARM_','-D_FAST_GENERIC_','-D_AES128_FOR_A_','-DALLOC_STACK','-DTARGET_ALGORITHM="FrodoKEM-640-AES"']
                    # Use competitive generic matrix arithmetic in the C
                    # baseline, not the artifact's separate naive reference.
                    defs+=['-DOPT_NEON'] if mode=='neon' else ['-DREFERENCE_BACKEND','-DGENERIC_REFERENCE']
                    cmd=common+['-march=armv8-a+crypto','-shared','-Wl,-z,defs']+defs
                    cmd+=['-I'+str(p) for p in (src,hashsrc,root/'amx')]
                    cmd+=[str(generated),str(src/'util.c'),str(root/'aes/aes_armv8.c'),str(hashsrc/'fips202.c'),
                          'frodo_api.c','hook.c']+end+['-o',str(target)]
                    bench.command(cmd,'build-frodo-'+mode)
                    if mode=='refc': refplugin=target
            bench.command(['objdump','-d',str(plugin)],'disassembly-'+alg)
            text=(BASE/('disassembly-'+alg+'.stdout')).read_text()
            if not any(x in text for x in ('.8h','.4s','.16b')): raise RuntimeError('vector code not established')
            bench.command([str(BASE/'compatibility'),alg,str(plugin)]+(['--cross-only'] if alg=='sntrup761' else []),'compatibility-'+alg)
            if refplugin: bench.command([str(BASE/'compatibility'),alg,str(refplugin)],'compatibility-ref-'+alg)
            for pos,mode in enumerate(('refc','neon'),1): bench.measure(alg,refplugin if mode=='refc' else plugin,mode,0,pos)
            formal=[]
            for block in range(1,7):
                for pos,mode in enumerate(('refc','neon') if block%2 else ('neon','refc'),1):
                    formal.append(bench.measure(alg,refplugin if mode=='refc' else plugin,mode,block,pos))
                print(alg,'block',block,'complete',flush=True)
            summary=[]
            for op in ('keygen','encaps','decaps'):
                med={m:statistics.median(r['operations'][op]['mean_us'] for r in formal if r['mode']==m) for m in ('refc','neon')}
                summary.append(dict(algorithm=alg,operation=op,**med,speedup=med['refc']/med['neon']))
            (BASE/('summary-'+alg+'.json')).write_text(json.dumps(summary,indent=2)+'\n')
            entry.update(status='complete',summary=summary)
        except Exception as error:
            entry.update(status='failed-gate',error=repr(error));print(alg,'gate failed',error,flush=True)
        save()
    state.update(status='complete',ended_epoch=time.time());save()
if __name__=='__main__': main()
