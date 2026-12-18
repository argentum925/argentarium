// Loads a built libargpow.dll as ctypes does (LoadLibrary + GetProcAddress) and prints the raw output of argpow_hash for
// algorithms 2 to 6 on one 80-byte header given in hex: "<algo> <return code> <64 bytes in hex>". Algorithm 6 is not in
// the library and must return -1. check_dll.py runs it under wine and compares with electrum/argpow.py's known answers.
// Use: argpow-check-runner.exe <path of libargpow.dll> <160 hex characters>
#include <windows.h>
#include <cstdio>
#include <cstring>

typedef int (*argpow_hash_fn)(int, const unsigned char*, unsigned char*);

int main(int argc, char** argv)
{
    if (argc != 3 || strlen(argv[2]) != 160) { fprintf(stderr, "use: argpow-check-runner <dll> <160 hex>\n"); return 2; }
    HMODULE lib = LoadLibraryA(argv[1]);
    if (!lib) { fprintf(stderr, "LoadLibrary failed: %lu\n", GetLastError()); return 3; }
    argpow_hash_fn fn = (argpow_hash_fn)GetProcAddress(lib, "argpow_hash");
    if (!fn) { fprintf(stderr, "argpow_hash not exported\n"); return 4; }
    unsigned char header[80];
    for (int i = 0; i < 80; i++) sscanf(argv[2] + 2 * i, "%2hhx", &header[i]);
    for (int algo = 2; algo <= 6; algo++) {
        unsigned char out[64] = {0};
        int rc = fn(algo, header, out);
        printf("%d %d ", algo, rc);
        for (int i = 0; i < 64; i++) printf("%02x", out[i]);
        printf("\n");
    }
    return 0;
}
