// Proof-of-work hashes of argentum that Python does not have: lyra2re2, groestl, argon2d, yescrypt.
// Built against argentum's own src/crypto by contrib/argpow/build.sh. One C function, used by electrum/argpow.py.
#include <cstdint>
#include "crypto/lyra2/lyra2RE.h"
#include "crypto/sph_groestl.h"
#include "crypto/argon2/argon2.h"
#include "crypto/yescrypt.h"

// Writes 32 bytes for algorithms 2, 4 and 5, and 64 bytes for 3 (groestl512; the caller applies sha256).
// Returns 0, or -1 for an algorithm that this library does not have.
extern "C" int argpow_hash(int algo, const unsigned char* header80, unsigned char* out64)
{
    switch (algo) {
    case 2: lyra2re2_hash(reinterpret_cast<const char*>(header80), reinterpret_cast<char*>(out64)); return 0;
    case 3: {
        sph_groestl512_context ctx;
        sph_groestl512_init(&ctx);
        sph_groestl512(&ctx, header80, 80);
        sph_groestl512_close(&ctx, out64);
        return 0;
    }
    case 4: return argon2d_hash_raw(1, 4096, 1, header80, 80, header80, 80, out64, 32) == ARGON2_OK ? 0 : -1;
    case 5: yescrypt_hash(reinterpret_cast<const char*>(header80), reinterpret_cast<char*>(out64)); return 0;
    }
    return -1;
}
