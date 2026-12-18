"""Check a cross-built libargpow.dll against argentum's known answers, from the build machine (build.sh calls it).

The DLL cannot be loaded here, so dll_runner.cpp loads it under wine and prints its raw outputs; this script applies the
steps of argpow.pow_hash (groestl: sha256 of the 64 bytes; the others: the first 32 bytes; shown as a big-endian number)
and compares them with argpow.KNOWN_ANSWERS. sha256d and scrypt are not in the library. Controls: algorithm 6 must be
refused, and a header with one byte changed must change every answer.
Use: python3 -I -B check_dll.py <electrum/argpow.py> <argpow-check-runner.exe> <libargpow.dll>   (WINE: the wine command)
"""
import hashlib
import importlib.util
import os
import subprocess
import sys

argpow_path, runner, dll = sys.argv[1:4]
spec = importlib.util.spec_from_file_location('argpow_for_check', argpow_path)
argpow = importlib.util.module_from_spec(spec)
spec.loader.exec_module(argpow)  # imports only the standard library
LIBRARY_ALGOS = (argpow.LYRA2RE2, argpow.GROESTL, argpow.ARGON2D, argpow.YESCRYPT)


def run(header: bytes) -> dict:
    res = subprocess.run([os.environ.get('WINE', 'wine'), runner, dll, header.hex()], capture_output=True, text=True,
                         timeout=300)
    if res.returncode != 0:
        sys.exit(f'runner exit {res.returncode}: {res.stderr[-500:]}')
    rows = {}
    for line in res.stdout.strip().splitlines():
        algo, rc, out = line.split()
        rows[int(algo)] = (int(rc), bytes.fromhex(out))
    return rows


def answer(algo: int, raw: bytes) -> str:
    h = hashlib.sha256(raw).digest() if algo == argpow.GROESTL else raw[:32]
    return h[::-1].hex()


failures = 0
rows = run(argpow.KNOWN_ANSWER_HEADER)
for algo in LIBRARY_ALGOS:
    rc, raw = rows[algo]
    got = answer(algo, raw)
    ok = rc == 0 and got == argpow.KNOWN_ANSWERS[algo]
    failures += not ok
    print(f'{argpow.ALGO_NAMES[algo]}: {"MATCH" if ok else "DIFFERENT"} (rc {rc}) {got}')
failures += rows[6][0] != -1
print(f'algorithm 6: rc {rows[6][0]} (must be -1)')
changed = run(argpow.KNOWN_ANSWER_HEADER[:-1] + b'\x00')
for algo in LIBRARY_ALGOS:
    if answer(algo, changed[algo][1]) == argpow.KNOWN_ANSWERS[algo]:
        failures += 1
        print(f'control {argpow.ALGO_NAMES[algo]}: one changed byte gives the same answer')
if failures:
    sys.exit(f'{dll}: {failures} failure(s)')
print(f'{dll}: 4 of 4 known answers of the library, controls good')
