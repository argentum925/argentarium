#!/bin/sh
# Build libargpow, the hash library of electrum/argpow.py, from argentum's own code (src/crypto of its repository, at the
# commit ARGENTUM_VERSION below), then run argentum's six known answers on the file built. A file that fails them is removed.
# Use: contrib/argpow/build.sh [output folder, default the electrum/ package folder]
#   The source is fetched into contrib/argentum, as contrib/make_libsecp256k1.sh fetches libsecp256k1. To build from a
#   source folder you already have, name it in ARGENTUM_SRC: it is used as it is, and nothing is fetched.
#   Linux: libargpow.so, with the system's g++ (CXX to choose another).
#   64-bit Windows: GCC_TRIPLET_HOST=x86_64-w64-mingw32 contrib/argpow/build.sh [folder] gives libargpow.dll; its known
#   answers run under wine (WINE to choose another), through dll_runner.cpp and check_dll.py.
#   Android: contrib/android/p4a_recipes/libargpow runs this script with GCC_TRIPLET_HOST set to the target and the NDK's
#   clang++ in CXX. That library cannot run on the build machine, so it is not checked here; the wallet runs the known
#   answers at start (electrum/argentum_warnings.py) and warns when they fail.
#   macOS and 32-bit Windows are not built yet: the script stops rather than give a library never checked there.
# -fno-strict-aliasing is required: without it gcc 13 -O2 gives a wrong lyra2re2 hash (argentum's src/Makefile.am sets it too).
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$(dirname "$HERE")")"
mkdir -p "${1:-$ROOT/electrum}"
OUT="$(cd "${1:-$ROOT/electrum}" && pwd)"
ARGENTUM_VERSION="2182167b5f81d40bd129bd86449f709aca1e30d4"  # argentum 5.26.2 (tag v5.26.2)
SRC="${ARGENTUM_SRC:-}"
if [ -z "$SRC" ]; then
    SRC="$ROOT/contrib/argentum"
    [ -d "$SRC/.git" ] || git init -q "$SRC"
    if [ "$(git -C "$SRC" rev-parse -q --verify HEAD 2>/dev/null)" != "$ARGENTUM_VERSION" ]; then
        git -C "$SRC" fetch -q --depth 1 https://github.com/argentum925/argentum.git "$ARGENTUM_VERSION"
    fi
    git -C "$SRC" checkout -q --detach "$ARGENTUM_VERSION^{commit}"
    git -C "$SRC" reset -q --hard
fi
cd "$HERE"
C="$SRC/src/crypto"
SOURCES="argpow.cpp $C/lyra2/lyra2.cpp $C/lyra2/lyra2RE.cpp $C/lyra2/sponge.cpp
    $C/blake.cpp $C/bmw.cpp $C/cubehash.cpp $C/groestl.cpp $C/keccak.cpp $C/skein.cpp $C/sha256_Y.cpp
    $C/argon2/argon2.cpp $C/argon2/best.cpp $C/argon2/blake2b.cpp $C/argon2/core.cpp $C/argon2/encoding.cpp
    $C/argon2/thread.cpp $C/yescrypt-best.cpp $C/yescryptcommon.cpp"
FLAGS="-std=c++17 -O2 -fno-strict-aliasing -shared -w -DARGON2_NO_THREADS -I$SRC/src -I$C"
case "${GCC_TRIPLET_HOST:-}" in
    "")
        if [ "$(uname -s)" != Linux ]; then
            echo "build.sh: on this system only cross-builds are supported so far (GCC_TRIPLET_HOST)" >&2
            exit 2
        fi
        LIB="$OUT/libargpow.so"
        ${CXX:-g++} $FLAGS -fPIC -o "$LIB" $SOURCES -Wl,--no-undefined
        ;;
    x86_64-w64-mingw32)
        LIB="$OUT/libargpow.dll"
        # Windows defines from argentum's configure.ac: yescrypt-platform.c tests WIN32, which strict -std=c++17 does not
        # define (without it: sys/mman.h not found). Static runtime: no MinGW DLL for the installer to carry.
        "$GCC_TRIPLET_HOST-g++" $FLAGS -D_MT -DWIN32 -D_WINDOWS -D_WIN32_WINNT=0x0601 -DWIN32_LEAN_AND_MEAN \
            -o "$LIB" $SOURCES -static -static-libgcc -static-libstdc++ -Wl,--no-undefined -Wl,--no-insert-timestamp
        ;;
    *-linux-android*)
        LIB="$OUT/libargpow.so"
        # the C++ runtime linked in: the APK needs no libc++_shared.so for this library
        $CXX $FLAGS -fPIC -o "$LIB" $SOURCES -static-libstdc++ -Wl,--no-undefined
        echo "built $LIB (Android: not run here)"
        exit 0
        ;;
    *)
        echo "build.sh: no libargpow build for $GCC_TRIPLET_HOST yet" >&2
        exit 2
        ;;
esac
echo "built $LIB"
# A library can build and still hash wrongly (see above): check this very file, or remove it.
if [ -z "${GCC_TRIPLET_HOST:-}" ]; then
    CHECK="${PYTHON:-python3} -I -B $ROOT/electrum/argpow.py $LIB"
else
    RUNNER="$OUT/argpow-check-runner.exe"
    "$GCC_TRIPLET_HOST-g++" -O2 -o "$RUNNER" dll_runner.cpp -static -static-libgcc -static-libstdc++
    CHECK="${PYTHON:-python3} -I -B $HERE/check_dll.py $ROOT/electrum/argpow.py $RUNNER $LIB"
fi
if ! $CHECK; then
    rm -f "$LIB" "${RUNNER:-}"
    echo "REMOVED $LIB: it does not give argentum's known answers" >&2
    exit 1
fi
rm -f "${RUNNER:-}"
