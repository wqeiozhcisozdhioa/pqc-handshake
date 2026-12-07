#!/bin/sh
set -eu

if [ "$#" -ne 2 ]; then
    echo "usage: $0 initiator|responder /path/to/clean/strongswan" >&2
    exit 2
fi

role=$1
src=$2
case "$role" in
    initiator|responder) ;;
    *) echo "role must be initiator or responder" >&2; exit 2 ;;
esac

bundle=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
expected=f79504994ae210904f5517abe195cccfa44843ba
archive="$bundle/strongswan-f7950499.tar.gz"
archive_sha256=9bce0a5ac1a54ff5b169c9b717d579dd085a0353081fe70594a34d53aeb642ef

if [ ! -e "$src" ]; then
    test -f "$archive" || {
        echo "missing frozen upstream archive: $archive" >&2
        exit 1
    }
    actual_archive_sha=$(sha256sum "$archive" | awk '{print $1}')
    test "$actual_archive_sha" = "$archive_sha256" || {
        echo "upstream archive SHA-256 mismatch" >&2
        exit 1
    }
    mkdir -p "$src"
    tar -xzf "$archive" --strip-components=1 -C "$src"
    source_mode=archive
elif [ -d "$src/.git" ]; then
    actual=$(git -C "$src" rev-parse HEAD)
    test "$actual" = "$expected" || {
        echo "expected strongSwan $expected, found $actual" >&2
        exit 1
    }
    test -z "$(git -C "$src" status --porcelain)" || {
        echo "source checkout must be clean before applying the release patch" >&2
        exit 1
    }
    source_mode=git
else
    echo "destination exists but is not a clean Git checkout: $src" >&2
    exit 1
fi

patch="$bundle/../../../chapter7-patches/patches/$role/strongswan-modified.patch"
(cd "$src" && git apply --check "$patch")
(cd "$src" && git apply "$patch")
policy_patch="$bundle/../../../chapter7-patches/patches/oversized-primary-policy.patch"
(cd "$src" && git apply --check "$policy_patch")
(cd "$src" && git apply "$policy_patch")
fragment_policy_patch="$bundle/../../../chapter7-patches/patches/oversized-primary-policy-fragment-path.patch"
(cd "$src" && git apply --check "$fragment_policy_patch")
(cd "$src" && git apply "$fragment_policy_patch")
tar -xzf "$bundle/oqs-plugin-source.tar.gz" -C "$src"

cd "$src"
autoreconf -i
prefix=${PREFIX:-/usr/local}
./configure \
    --prefix="$prefix" \
    --sysconfdir=/etc \
    --enable-oqs \
    --enable-swanctl \
    --enable-openssl \
    --enable-pem \
    --enable-pkcs8 \
    --enable-pki
make -j"${JOBS:-2}"

echo "built $role from strongSwan $expected ($source_mode source, prefix=$prefix)"
