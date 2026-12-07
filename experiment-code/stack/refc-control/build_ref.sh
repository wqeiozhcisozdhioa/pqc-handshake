#!/usr/bin/env bash
set -euo pipefail
umask 077
base=/run/user/1000/oqs-target-20261130-v4
src=/home/benchmark/oqs-tls/liboqs-src
old="$src/build-ref"
[[ $(id -u) == 1000 && $(uname -m) == aarch64 ]]
[[ $(< /sys/class/net/ens160/address) == 00:0c:29:f5:20:3b ]]
[[ $(git -C "$src" rev-parse HEAD) == f28cef1199553a71264269c86f0d13f90906e51f ]]
git -C "$src" diff --quiet HEAD --
[[ $(sha256sum /home/benchmark/oqs-tls/liboqs-ref/lib/liboqs.so.0.15.0 | cut -d' ' -f1) == 37cb4910e5b80768c5028df90d49f4927f04044a1baa7b3c6e969bcaeb644d40 ]]
[[ $(df -Pk "/run/user/$(id -u)" | awk 'END {print $4}') -ge 300000 ]]
[[ $(awk '/MemAvailable/ {print $2}' /proc/meminfo) -ge 350000 ]]
if ps -eo comm= | grep -Eq '^(openssl|speed_kem|speed_sig|swanctl|tcpdump|cc1|make)$'; then
  echo 'Active benchmark or compiler; refusing to compete'; exit 3
fi
mkdir -m 700 "$base"
python3 - "$src" "$old" "$base" <<'PY'
import json, os, shlex, subprocess, sys
from collections import Counter
from pathlib import Path

src, old, base = map(Path, sys.argv[1:])
build = base/'build'
def cache(path):
    out = {}
    for line in path.read_text().splitlines():
        if line.startswith(('#', '//')) or '=' not in line or ':' not in line.split('=',1)[0]:
            continue
        head, value = line.split('=',1)
        key, typ = head.split(':',1)
        if typ != 'INTERNAL' or key=='CMAKE_GENERATOR':
            out[key] = value
    return out
old_cache = cache(old/'CMakeCache.txt')
keys={'CMAKE_C_COMPILER','CMAKE_ASM_COMPILER','CMAKE_C_FLAGS','CMAKE_ASM_FLAGS',
      'CMAKE_C_FLAGS_RELEASE','CMAKE_ASM_FLAGS_RELEASE','CMAKE_BUILD_TYPE',
      'BUILD_SHARED_LIBS','OPENSSL_CRYPTO_LIBRARY','OPENSSL_INCLUDE_DIR','OPENSSL_SSL_LIBRARY'}
options={k:v for k,v in old_cache.items() if (k.startswith('OQS_') or k in keys) and not v.endswith('-NOTFOUND')}
assert options['OQS_OPT_TARGET']=='auto' and options['OQS_DIST_BUILD']=='OFF'
options['OQS_OPT_TARGET']='generic'
# The new target makes CMake's build-time probes enable these two macros
# automatically. Keep the actual historical backend choices frozen.
for alg in ('AES','SHA2'):
    k='OQS_USE_ARM_'+alg+'_INSTRUCTIONS'
    assert '/* #undef '+k+' */' in (old/'include/oqs/oqsconfig.h').read_text()
    options[k]='OFF'
env=dict(os.environ)
for k in ('CFLAGS','CPPFLAGS','CXXFLAGS','LDFLAGS','ASMFLAGS','LD_PRELOAD','LD_LIBRARY_PATH'):
    env.pop(k,None)
configure=['cmake','-S',str(src),'-B',str(build),'-G',old_cache['CMAKE_GENERATOR'],
           '-DCMAKE_EXPORT_COMPILE_COMMANDS=ON','-DCMAKE_INSTALL_PREFIX='+str(base/'unused-install')]
configure += ['-D'+k+'='+v for k,v in sorted(options.items())]
(base/'configure-argv.json').write_text(json.dumps(configure,indent=2)+'\n')
with (base/'configure.log').open('w') as f:
    subprocess.run(configure,env=env,stdout=f,stderr=subprocess.STDOUT,check=True)
new_cache=cache(build/'CMakeCache.txt')
for k,v in options.items():
    assert new_cache.get(k)==v,(k,v,new_cache.get(k))
hdr='include/oqs/oqsconfig.h'
def macros(p):
    return [l for l in p.read_text().splitlines() if not l.startswith('#define OQS_OPT_TARGET ')]
assert macros(old/hdr)==macros(build/hdr), 'Generated feature/backend configuration differs'
def commands(path, historical=False):
    rows = Counter()
    for row in json.loads(path.read_text()):
        if not row['file'].startswith(str(src/'src')+'/'):
            continue  # Test harnesses are the original executables, not rebuilt.
        argv=shlex.split(row['command'])
        if historical:
            assert argv.count('-mcpu=native')==1, row['file']
            argv=[x.replace(str(old),str(build)) if x!='-mcpu=native' else '-march=armv8-a+crypto' for x in argv]
        rows[row['file'],tuple(argv)]+=1
    return rows
old_cmd=commands(old/'compile_commands.json', True)
new_cmd=commands(build/'compile_commands.json')
assert old_cmd and old_cmd==new_cmd,(list((old_cmd-new_cmd).elements())[:1],list((new_cmd-old_cmd).elements())[:1])
print('BUILD_GATE PASS: complete library compile command and generated feature comparison,',sum(new_cmd.values()),'source entries',flush=True)
with (base/'build.log').open('w') as f:
    subprocess.run(['cmake','--build',str(build),'--target','oqs','--parallel','1'],env=env,stdout=f,stderr=subprocess.STDOUT,check=True)
PY
sha256sum "$base/build/lib/liboqs.so.0.15.0"
echo REF_GENERIC_READY
