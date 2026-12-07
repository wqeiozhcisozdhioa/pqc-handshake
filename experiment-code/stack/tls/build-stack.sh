#!/usr/bin/env bash
set -euo pipefail

ROOT=${ROOT:-$PWD/oqs-tls}
JOBS=${JOBS:-$(getconf _NPROCESSORS_ONLN)}
KEEP_BUILD_DIRS=${KEEP_BUILD_DIRS:-0}
LIBOQS_SOURCE_CACHE=${LIBOQS_SOURCE_CACHE:-}
PROVIDER_SOURCE_CACHE=${PROVIDER_SOURCE_CACHE:-}
OPENSSL_ARCHIVE_CACHE=${OPENSSL_ARCHIVE_CACHE:-}
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)

LIBOQS_COMMIT=f28cef1199553a71264269c86f0d13f90906e51f
PROVIDER_COMMIT=5fd81fb47a277d827d9a1a6ee27a12af5c1b1a6e
OPENSSL_VERSION=3.2.1
OPENSSL_SHA256=83c7329fe52c850677d75e5d0b0ca245309b97e8ecbcfdc1dfdc4ab9fac35b39
OPENSSL_ARCHIVE="openssl-${OPENSSL_VERSION}.tar.gz"
OPENSSL_URL="https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}/${OPENSSL_ARCHIVE}"

mkdir -p "$ROOT/src" "$ROOT/test-env"

clone_commit() {
  local url=$1
  local commit=$2
  local destination=$3
  local cache=${4:-}
  if [[ ! -d "$destination/.git" ]]; then
    if [[ -n "$cache" ]]; then
      git clone --no-hardlinks "$cache" "$destination"
    else
      git init "$destination"
      git -C "$destination" remote add origin "$url"
    fi
  fi
  if ! git -C "$destination" cat-file -e "${commit}^{commit}" 2>/dev/null; then
    git -C "$destination" fetch --depth 1 origin "$commit"
  fi
  git -C "$destination" checkout --detach "$commit"
  test "$(git -C "$destination" rev-parse HEAD)" = "$commit"
}

clone_commit https://github.com/open-quantum-safe/liboqs.git \
  "$LIBOQS_COMMIT" "$ROOT/src/liboqs" "$LIBOQS_SOURCE_CACHE"
clone_commit https://github.com/open-quantum-safe/oqs-provider.git \
  "$PROVIDER_COMMIT" "$ROOT/src/oqs-provider" "$PROVIDER_SOURCE_CACHE"

if [[ ! -f "$ROOT/src/$OPENSSL_ARCHIVE" ]]; then
  if [[ -n "$OPENSSL_ARCHIVE_CACHE" ]]; then
    cp "$OPENSSL_ARCHIVE_CACHE" "$ROOT/src/$OPENSSL_ARCHIVE"
  else
    curl --fail --location "$OPENSSL_URL" --output "$ROOT/src/$OPENSSL_ARCHIVE"
  fi
fi
printf '%s  %s\n' "$OPENSSL_SHA256" "$ROOT/src/$OPENSSL_ARCHIVE" | sha256sum --check --status
if [[ ! -d "$ROOT/src/openssl-$OPENSSL_VERSION" ]]; then
  tar -C "$ROOT/src" -xzf "$ROOT/src/$OPENSSL_ARCHIVE"
fi

rm -rf "$ROOT/build-openssl"
mkdir -p "$ROOT/build-openssl"
cp -a "$ROOT/src/openssl-$OPENSSL_VERSION/." "$ROOT/build-openssl/"
(
  cd "$ROOT/build-openssl"
  ./Configure linux-aarch64 --prefix="$ROOT/install" --libdir=lib shared
  make -j"$JOBS"
  make install_sw
)
if [[ "$KEEP_BUILD_DIRS" != 1 ]]; then
  rm -rf "$ROOT/build-openssl"
fi

build_liboqs() {
  local mode=$1
  local prefix=$2
  shift 2
  rm -rf "$ROOT/build-liboqs-$mode" "$prefix"
  cmake -S "$ROOT/src/liboqs" -B "$ROOT/build-liboqs-$mode" \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX="$prefix" \
    -DCMAKE_INSTALL_LIBDIR=lib \
    -DBUILD_SHARED_LIBS=ON \
    -DOQS_USE_OPENSSL=ON \
    -DOQS_ENABLE_KEM_HQC=ON \
    "$@"
  cmake --build "$ROOT/build-liboqs-$mode" -j"$JOBS"
  cmake --install "$ROOT/build-liboqs-$mode"
  if [[ "$KEEP_BUILD_DIRS" != 1 ]]; then
    rm -rf "$ROOT/build-liboqs-$mode"
  fi
}

build_liboqs ref "$ROOT/liboqs-ref" \
  -DOQS_DIST_BUILD=OFF \
  -DOQS_USE_ARM_NEON_INSTRUCTIONS=OFF

build_liboqs kem-neon "$ROOT/liboqs-kem-neon" \
  -DOQS_DIST_BUILD=ON \
  -DOQS_OPT_TARGET=auto \
  -DOQS_ENABLE_SIG_ml_dsa_44_aarch64=OFF \
  -DOQS_ENABLE_SIG_ml_dsa_65_aarch64=OFF \
  -DOQS_ENABLE_SIG_ml_dsa_87_aarch64=OFF \
  -DOQS_ENABLE_SIG_falcon_512_aarch64=OFF \
  -DOQS_ENABLE_SIG_falcon_1024_aarch64=OFF \
  -DOQS_ENABLE_SIG_falcon_padded_512_aarch64=OFF \
  -DOQS_ENABLE_SIG_falcon_padded_1024_aarch64=OFF

build_liboqs neon "$ROOT/liboqs-neon" \
  -DOQS_DIST_BUILD=ON \
  -DOQS_OPT_TARGET=auto

git -C "$ROOT/src/oqs-provider" reset --hard "$PROVIDER_COMMIT"
git -C "$ROOT/src/oqs-provider" clean -fdx
git -C "$ROOT/src/oqs-provider" apply "$SCRIPT_DIR/oqs-provider-modified.patch"
rm -rf "$ROOT/build-provider"
cmake -S "$ROOT/src/oqs-provider" -B "$ROOT/build-provider" \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_INSTALL_PREFIX="$ROOT/install" \
  -DCMAKE_INSTALL_LIBDIR=lib \
  -DOPENSSL_ROOT_DIR="$ROOT/install" \
  -DCMAKE_PREFIX_PATH="$ROOT/liboqs-neon" \
  -Dliboqs_DIR="$ROOT/liboqs-neon/lib/cmake/liboqs"
cmake --build "$ROOT/build-provider" -j"$JOBS"
cmake --install "$ROOT/build-provider"
if [[ "$KEEP_BUILD_DIRS" != 1 ]]; then
  rm -rf "$ROOT/build-provider"
fi

install -m 0644 "$SCRIPT_DIR/openssl.cnf" "$ROOT/test-env/openssl.cnf"

{
  printf 'liboqs_commit=%s\n' "$LIBOQS_COMMIT"
  printf 'oqs_provider_commit=%s\n' "$PROVIDER_COMMIT"
  printf 'openssl_version=%s\n' "$OPENSSL_VERSION"
  sha256sum "$ROOT/install/bin/openssl"
  sha256sum "$ROOT/install/lib/libssl.so.3"
  sha256sum "$ROOT/install/lib/libcrypto.so.3"
  sha256sum "$ROOT/install/lib/ossl-modules/oqsprovider.so"
  for mode in ref kem-neon neon; do
    sha256sum "$ROOT/liboqs-$mode/lib/liboqs.so.0.15.0"
  done
} > "$ROOT/build-manifest.txt"

printf 'TLS stack built under %s\n' "$ROOT"
printf 'Manifest: %s\n' "$ROOT/build-manifest.txt"
