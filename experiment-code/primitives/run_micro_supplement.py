#!/usr/bin/env python3
"""Three-build microbench: six position-balanced repeats, 50-byte SIG messages.

Uses identical test executables across build contrasts and checks mapped liboqs.
No external NEON backend is introduced; shared-build speedups do not prove one.
HQC O3 measurements live in correctness-micro and are not relabelled as NEON.
"""
import datetime
import json
import os
from pathlib import Path
import subprocess
import time
import run_tls_latin as tls

BASE=Path('/home/benchmark/hqc-o3-20261008')
ROOT=Path('/home/benchmark/oqs-tls')
OUT=BASE/'micro-supplement'
MODES=('refc','kem-neon','neon')
KEMS=('ML-KEM-512','ML-KEM-768','ML-KEM-1024','NTRU-HPS-2048-509','NTRU-HPS-2048-677',
      'NTRU-HPS-4096-1229','sntrup761','FrodoKEM-640-AES')
SIGS=('ML-DSA-44','ML-DSA-65','ML-DSA-87','Falcon-512','Falcon-1024',
      'SLH_DSA_PURE_SHA2_128F','SLH_DSA_PURE_SHA2_192F','SLH_DSA_PURE_SHA2_256F')


def run(tool,alg,mode,block,position):
    expected,digest=tls.expected_library(ROOT,mode)
    executable=ROOT/'liboqs-src/build-ref/tests'/tool
    command=['taskset','-c','0',str(executable),'-d','1','-i',alg]
    env=dict(os.environ,LD_LIBRARY_PATH=str(expected.parent))
    name=f'b{block}-p{position}-{mode}-{alg}'
    with (OUT/(name+'.stdout')).open('w') as stdout,(OUT/(name+'.stderr')).open('w') as stderr:
        process=subprocess.Popen(command,env=env,stdout=stdout,stderr=stderr)
        try:
            actual=tls.mapped_library(process.pid,'liboqs.so')
            if actual!=expected or tls.sha256(actual)!=digest: raise RuntimeError('Library identity mismatch')
            code=process.wait(timeout=120)
        except BaseException:
            if process.poll() is None: process.kill();process.wait()
            raise
    text=(OUT/(name+'.stdout')).read_text()
    expected_ops=('keygen','encaps','decaps') if tool=='speed_kem' else ('keypair','sign','verify')
    parsed={}
    for line in text.splitlines():
        fields=[x.strip() for x in line.split('|')]
        if fields[0] in expected_ops and len(fields)>=5:
            parsed[fields[0]]=dict(iterations=int(fields[1]),total_seconds=float(fields[2]),mean_us=float(fields[3]),population_sd_us=float(fields[4]))
    record=dict(algorithm=alg,mode=mode,block=block,position=position,warmup=block==0,
                command=command,returncode=code,mapped_library=str(actual),library_sha256=digest,
                executable_sha256=tls.sha256(executable),operations=parsed,
                stdout_sha256=tls.sha256(OUT/(name+'.stdout')))
    with (OUT/'records.jsonl').open('a') as stream: stream.write(json.dumps(record)+'\n')
    if code or set(parsed)!=set(expected_ops): raise RuntimeError(f'Invalid microbench: {record}')


def main():
    OUT.mkdir(exist_ok=False)
    state=dict(status='running',started_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
               algorithms=list(KEMS+SIGS),builds=list(MODES),blocks=6,operation_duration_s=1,
               sig_message_bytes=50,cpu_affinity=[0],keepalive=False,
               endpoint='operation means reported by locked upstream speed_kem/speed_sig')
    def save(): (OUT/'status.json').write_text(json.dumps(state,indent=2)+'\n')
    save()
    try:
        for alg in KEMS+SIGS:
            tool='speed_kem' if alg in KEMS else 'speed_sig'
            for position,mode in enumerate(MODES,1): run(tool,alg,mode,0,position)
            for block in range(1,7):
                for position in range(1,4):
                    mode=MODES[(block+position-2)%3]
                    run(tool,alg,mode,block,position)
                state.update(current_algorithm=alg,completed_blocks=block)
                save()
                print(f'Micro {alg}: block {block}/6',flush=True)
            state.setdefault('completed_algorithms',[]).append(alg)
            save()
        state['status']='complete'
    except BaseException as error:
        state.update(status='failed',error=repr(error));raise
    finally:
        state['ended_utc']=datetime.datetime.now(datetime.timezone.utc).isoformat();save()


if __name__=='__main__': main()
