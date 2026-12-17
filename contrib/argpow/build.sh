#!/bin/sh
# Build libargpow.so from argentum's source (https://github.com/argentum925/argentum), for electrum/argpow.py.
# Use: contrib/argpow/build.sh <argentum source folder> <output folder, normally electrum/>
# -fno-strict-aliasing is required: without it gcc 13 -O2 gives a wrong lyra2re2 hash (argentum's src/Makefile.am sets it too).
set -e
SRC="${1:?argentum source folder}/src"
OUT="${2:?output folder}"
HERE="$(dirname "$0")"
C="$SRC/crypto"
${CXX:-g++} -std=c++17 -O2 -fno-strict-aliasing -fPIC -shared -w -DARGON2_NO_THREADS -I"$SRC" -I"$C" \
    -o "$OUT/libargpow.so" "$HERE/argpow.cpp" \
    "$C/lyra2/lyra2.cpp" "$C/lyra2/lyra2RE.cpp" "$C/lyra2/sponge.cpp" \
    "$C/blake.cpp" "$C/bmw.cpp" "$C/cubehash.cpp" "$C/groestl.cpp" "$C/keccak.cpp" "$C/skein.cpp" "$C/sha256_Y.cpp" \
    "$C/argon2/argon2.cpp" "$C/argon2/best.cpp" "$C/argon2/blake2b.cpp" "$C/argon2/core.cpp" "$C/argon2/encoding.cpp" \
    "$C/argon2/thread.cpp" "$C/yescrypt-best.cpp" "$C/yescryptcommon.cpp" -Wl,--no-undefined
echo "built $OUT/libargpow.so"
# A library can build and still hash wrongly (see above): run argentum's six known answers on this file, or remove it.
ROOT="$(dirname "$(dirname "$HERE")")"
if ! ${PYTHON:-python3} -I -B "$ROOT/electrum/argpow.py" "$OUT/libargpow.so"; then
    rm -f "$OUT/libargpow.so"
    echo "REMOVED $OUT/libargpow.so: it does not give argentum's known answers" >&2
    exit 1
fi
