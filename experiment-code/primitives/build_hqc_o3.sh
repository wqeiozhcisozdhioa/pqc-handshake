#!/usr/bin/env bash
# Isolated research build. No install into /usr/local and no original source edits.
set -euo pipefail
BASE=/home/benchmark/hqc-o3-20261008
ORIGINAL=/home/benchmark/oqs-tls/liboqs-src
COMMIT=f28cef1199553a71264269c86f0d13f90906e51f
test "$(git -C "$ORIGINAL" rev-parse HEAD)" = "$COMMIT"
test -z "$(git -C "$ORIGINAL" status --porcelain)"
test -f "$BASE/hqc-remove-o0.patch"
test "$(df --output=avail -k / | tail -1)" -gt 200000
mkdir -p "$BASE/evidence"
if test -e "$BASE/src"; then
  test "${1:-}" = --resume
else
  mkdir -p "$BASE/src"
  git -C "$ORIGINAL" archive "$COMMIT" | tar -x -C "$BASE/src"
  (cd "$BASE/src" && patch -p1 < "$BASE/hqc-remove-o0.patch")
fi
cp "$ORIGINAL/build-ref/CMakeCache.txt" "$BASE/evidence/original-ref-cache.txt"
gcc --version > "$BASE/evidence/compiler.txt"
diff -u "$ORIGINAL/src/kem/hqc/CMakeLists.txt" "$BASE/src/src/kem/hqc/CMakeLists.txt" > "$BASE/evidence/hqc-source.diff" || test "$?" = 1
cmake -S "$BASE/src" -B "$BASE/build-ref" \
  -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_COMPILER=/usr/bin/cc \
  -DCMAKE_C_FLAGS_RELEASE='-O3 -DNDEBUG' \
  -DCMAKE_INSTALL_PREFIX="$BASE/install-ref" \
  -DCMAKE_INSTALL_LIBDIR=lib -DCMAKE_EXPORT_COMPILE_COMMANDS=ON \
  -DBUILD_SHARED_LIBS=ON -DOQS_DIST_BUILD=OFF -DOQS_ENABLE_KEM_HQC=ON \
  -DOQS_USE_ARM_NEON_INSTRUCTIONS=OFF -DOQS_USE_OPENSSL=ON \
  -DOQS_USE_AES_OPENSSL=ON -DOQS_USE_SHA2_OPENSSL=ON \
  -DOQS_USE_SHA3_OPENSSL=OFF > "$BASE/evidence/configure.log" 2>&1
python3 - "$ORIGINAL/build-ref/CMakeCache.txt" "$BASE/build-ref/CMakeCache.txt" <<'PY'
import pathlib,sys
def cache(path):
    out={}
    for line in pathlib.Path(path).read_text().splitlines():
        if line.startswith(('#','//')) or '=' not in line or ':' not in line: continue
        name_type,value=line.split('=',1); name,kind=name_type.split(':',1)
        if kind=='INTERNAL': continue
        if name.startswith('OQS_') or name in ('BUILD_SHARED_LIBS','CMAKE_C_FLAGS','CMAKE_C_FLAGS_RELEASE','CMAKE_BUILD_TYPE','CMAKE_C_COMPILER','OPENSSL_CRYPTO_LIBRARY','OPENSSL_INCLUDE_DIR'):
            out[name]=value
    return out
old,new=map(cache,sys.argv[1:]); changes={k:(old.get(k),new.get(k)) for k in old.keys()|new.keys() if old.get(k)!=new.get(k)}
if changes: raise SystemExit(f'Unexpected reference build-option drift: {changes}')
print('Reference cache options identical (source/build/install paths excluded)')
PY
cmake --build "$BASE/build-ref" --target oqs test_kem speed_kem kat_kem -- -j2 VERBOSE=1 > "$BASE/evidence/build-verbose.log" 2>&1
cmake --install "$BASE/build-ref" > "$BASE/evidence/install.log" 2>&1
python3 - "$BASE/build-ref/compile_commands.json" <<'PY'
import json,pathlib,re,sys
rows=json.loads(pathlib.Path(sys.argv[1]).read_text()); hqc=[r for r in rows if '/src/kem/hqc/' in r['file']]
source=pathlib.Path(sys.argv[1]).parent.parent/'src/src/kem/hqc/CMakeLists.txt'
expected=[]
for group in re.findall(r'add_library\(hqc_(?:128|192|256)_clean OBJECT ([^\)]+)\)',source.read_text()):
    expected.extend(str((source.parent / name).resolve()) for name in group.split())
assert len(expected)==39 and len(hqc)==len(expected), (len(expected),len(hqc))
assert sorted(r['file'] for r in hqc)==sorted(expected), 'HQC source coverage mismatch'
for r in hqc:
    flags=re.findall(r'(?<!\S)-O(?:[0-3sgz]|fast)(?!\S)',r['command'])
    assert flags and flags[-1]=='-O3', (r['file'],flags)
print(f'All {len(hqc)} HQC compilation commands end in -O3')
PY
sha256sum "$BASE/install-ref/lib/liboqs.so.0.15.0" "$BASE/build-ref/tests/test_kem" "$BASE/build-ref/tests/speed_kem" > "$BASE/evidence/artifacts.sha256"
df -h / > "$BASE/evidence/space_after.txt"
printf 'HQC O3 isolated reference build complete\n'
