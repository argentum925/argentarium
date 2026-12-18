"""Proof-of-work hashes of argentum's six algorithms (src/primitives/pureheader.cpp, GetPoWHash).

sha256d and scrypt come from hashlib. The other four come from libargpow, built from argentum's own source by
contrib/argpow/build.sh. Without that library those four cannot be checked: the caller must not go on without the check.
"""
import ctypes
import hashlib
import os
import struct
import sys
from dataclasses import dataclass
from typing import Optional, Sequence, Tuple

SCRYPT, SHA256D, LYRA2RE2, GROESTL, ARGON2D, YESCRYPT = range(6)  # nVersion bits 9-11
ALGO_NAMES = {SCRYPT: 'scrypt', SHA256D: 'sha256d', LYRA2RE2: 'lyra2re2', GROESTL: 'groestl', ARGON2D: 'argon2d',
              YESCRYPT: 'yescrypt'}

def library_name() -> str:
    """The file contrib/argpow/build.sh makes on this system."""
    if sys.platform == 'win32':
        return 'libargpow.dll'
    if sys.platform == 'darwin':
        return 'libargpow.dylib'
    return 'libargpow.so'


def _default_library_paths() -> list:
    name = library_name()
    return [p for p in (
        os.environ.get('ELECTRUM_ARGPOW_LIBRARY'),
        os.path.join(os.path.dirname(os.path.abspath(__file__)), name),  # from source: build.sh's default output
        # a PyInstaller app (Windows, macOS): its spec puts electrum/*.dll and *.dylib in the bundle's top folder
        os.path.join(sys._MEIPASS, name) if getattr(sys, 'frozen', False) and hasattr(sys, '_MEIPASS') else None,
        name,  # the system's search path: the AppImage's usr/lib (LD_LIBRARY_PATH), an Android package
    ) if p]


LIBRARY_PATHS = _default_library_paths()

_lib = None  # type: Optional[ctypes.CDLL]


class ArgpowLibraryMissing(Exception):
    pass


class ArgpowWrongHash(Exception):
    pass


# src/test/algo_hash_tests.cpp in argentum's source: one header and the hash of each algorithm (shown as a big-endian number)
KNOWN_ANSWER_HEADER = (
    struct.pack("<I", 0x20000000)
    + bytes.fromhex("00000000000000000001a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f7")[::-1]
    + bytes.fromhex("0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0")[::-1]
    + struct.pack("<III", 1700000000, 0x1e0fffff, 2083236893))
KNOWN_ANSWERS = {
    SHA256D: "d842972bea31c6f4ff3c159a59d323d65628e9c1062183e669ba6b7f411408ed",
    SCRYPT: "6f71ddb42cfade1560774e8f947c3bc21e1b3d074d4aa361be134955b608323c",
    LYRA2RE2: "9d7ff4203fef8c671a1d2ea40216a2aef640182a50eb6581c5ed49e2e02c44b3",
    GROESTL: "0b79af4e9f23e7b48c8dea87da82ca03147094af85a668d054058c20b8c6d583",
    ARGON2D: "afe1902c0ca77b2962f209ba52eb297684714fb27456b0246cac2a84a667c487",
    YESCRYPT: "f795207dcd74f57107f9afa0c8304bb4d60757ab7529024d35b2b4fcda45c499",
}


def algo_of(version: int) -> int:
    """argentum's GetAlgo: values 6 and 7 are reserved and read as scrypt."""
    algo = version >> 9 & 7
    return algo if algo in ALGO_NAMES else SCRYPT


def _library() -> ctypes.CDLL:
    global _lib
    if _lib is None:
        for path in LIBRARY_PATHS:
            try:
                lib = ctypes.CDLL(path)
            except OSError:
                continue
            lib.argpow_hash.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_char_p]
            lib.argpow_hash.restype = ctypes.c_int
            _lib = lib
            break
        else:
            raise ArgpowLibraryMissing(
                'libargpow is missing, so blocks of lyra2re2, groestl, argon2d and yescrypt cannot be checked. '
                'Build it with contrib/argpow/build.sh')
    return _lib


def pow_hash(algo: int, header: bytes) -> bytes:
    """The proof-of-work hash of an 80-byte header, in the byte order of the header (little-endian number)."""
    if len(header) != 80:
        raise ValueError(f'expected an 80-byte header, got {len(header)} bytes')
    if algo == SHA256D:
        return hashlib.sha256(hashlib.sha256(header).digest()).digest()
    if algo == SCRYPT:
        if not hasattr(hashlib, 'scrypt'):  # hashlib.py: "OpenSSL's scrypt requires OpenSSL 1.1+"
            raise ArgpowLibraryMissing('this Python has no hashlib.scrypt (it needs OpenSSL 1.1 or newer), so scrypt '
                                       'blocks cannot be checked. Use a Python built with OpenSSL 1.1 or newer')
        return hashlib.scrypt(header, salt=header, n=1024, r=1, p=1, dklen=32)
    if algo not in ALGO_NAMES:
        raise ValueError(f'no proof-of-work hash for algorithm {algo}')
    out = ctypes.create_string_buffer(64)
    if _library().argpow_hash(algo, header, out) != 0:
        raise ValueError(f'libargpow could not hash algorithm {algo}')
    if algo == GROESTL:
        return hashlib.sha256(out.raw).digest()  # argentum's HashGroestl: groestl512, then sha256
    return out.raw[:32]


M256 = (1 << 256) - 1  # arith_uint256 keeps 256 bits: every multiply drops what is above


@dataclass(frozen=True)
class DigiShieldParams:
    """argentum's DigiShield values for one network (src/kernel/chainparams.cpp), before the algorithm swap."""
    pow_limit: int  # powLimit
    max_adjust_up: int  # nMaxAdjustUpV2, percent
    max_adjust_down: int  # nMaxAdjustDown, percent
    local_adjustment: int  # nLocalDifficultyAdjustment, percent per block of distance
    cap_easier_steps_at_pow_limit: bool  # fCapEasierStepsAtPowLimit (false unless set; testnet sets it)
    spacing: int = 45  # nPowTargetSpacingV2, seconds
    averaging_interval: int = 10  # nAveragingInterval, blocks
    n_algos: int = 6  # NUM_ALGOS2
    start_height: int = 0  # nBIP146Height: DigiShield decides the block after it, and every later one
    allow_min_difficulty_blocks: bool = False  # fPowAllowMinDifficultyBlocks (testnet, regtest)
    target_spacing: int = 45  # nTargetSpacing: a block more than twice this after the last may have powLimit


def set_compact(bits: int) -> int:
    """arith_uint256::SetCompact without its flags: the sign bit is dropped, bits shifted past 256 are lost."""
    size, word = bits >> 24, bits & 0x007fffff
    if size <= 3:
        return word >> 8 * (3 - size)
    return word << 8 * (size - 3) & M256


def get_compact(target: int) -> int:
    """arith_uint256::GetCompact for a non-negative number below 2^256."""
    assert 0 <= target <= M256, target
    size = (target.bit_length() + 7) // 8
    compact = target << 8 * (3 - size) if size <= 3 else target >> 8 * (size - 3)
    if compact & 0x00800000:
        compact >>= 8
        size += 1
    return compact | size << 24


def median_time_past(times: Sequence[int]) -> int:
    """src/chain.h GetMedianTimePast: the times of a block and up to 10 before it, sorted, element count / 2."""
    if not 1 <= len(times) <= 11:
        raise ValueError(f'expected 1 to 11 block times, got {len(times)}')
    return sorted(times)[len(times) // 2]


def _int64_div(a: int, b: int) -> int:
    """C++ integer division: toward zero (Python's // rounds down)."""
    q = abs(a) // abs(b)
    return q if (a < 0) == (b < 0) else -q


def digishield_bits(params: DigiShieldParams, *, last_height: int, mtp_last: int, mtp_first: Optional[int],
                    prev_algo: Optional[Tuple[int, int]]) -> int:
    """The bits that the block after last_height must have (src/pow.cpp DigiShield), as argentum's node computes them.

    mtp_last: median time past of the last block; mtp_first: of the block 60 below it (nAlgos x nAveragingInterval).
    prev_algo: (height, bits) of the last block of the new block's algorithm, at or below last_height.
    None means that block does NOT EXIST (then powLimit, as the node). It must never stand for a block that is only
    not stored here: a caller that cannot find a block must stop, or a server could choose the lowest difficulty.
    """
    p = params
    limit_bits = get_compact(p.pow_limit)
    averaging_timespan = p.averaging_interval * p.spacing * p.n_algos
    min_timespan = averaging_timespan * (100 - p.max_adjust_up) // 100
    max_timespan = averaging_timespan * (100 + p.max_adjust_down) // 100
    if prev_algo is None or mtp_first is None:
        return limit_bits
    prev_height, prev_bits = prev_algo
    # time-warp limit: medians, and a quarter of the difference
    timespan = averaging_timespan + _int64_div(mtp_last - mtp_first - averaging_timespan, 4)
    timespan = max(min_timespan, min(max_timespan, timespan))
    target = set_compact(prev_bits)
    target = (target * timespan & M256) // averaging_timespan
    # per-algorithm step for each block of distance from the last block of this algorithm
    adjustments = prev_height + p.n_algos - 1 - last_height
    for _ in range(adjustments):
        target = (target * 100 & M256) // (100 + p.local_adjustment)
    for _ in range(-adjustments):
        target = (target * (100 + p.local_adjustment) & M256) // 100
        if p.cap_easier_steps_at_pow_limit and target > p.pow_limit:
            target = p.pow_limit
            break
    return get_compact(min(target, p.pow_limit))


def self_test() -> None:
    """Raise ArgpowWrongHash unless all six algorithms give argentum's known answers.

    A library can load and still hash wrongly: built without -fno-strict-aliasing, gcc 13 -O2 gives a wrong lyra2re2 hash.
    """
    for algo, want in KNOWN_ANSWERS.items():
        got = pow_hash(algo, KNOWN_ANSWER_HEADER)[::-1].hex()
        if got != want:
            raise ArgpowWrongHash(f'{ALGO_NAMES[algo]} gives {got}, argentum gives {want}')


def library_problem() -> Optional[str]:
    """None when all six algorithms give argentum's known answers here; otherwise why not, in words for the user."""
    try:
        self_test()
    except ArgpowLibraryMissing as e:
        return str(e)
    except ArgpowWrongHash as e:
        return f'libargpow gives wrong hashes ({e}). Rebuild it with contrib/argpow/build.sh'
    except ValueError as e:  # the library refused an algorithm it must have
        return f'{e}. Rebuild it with contrib/argpow/build.sh'
    return None


PREV_WORK_DECAY_BLOCKS = 100  # src/chain.h


def block_proof_base(bits: int) -> int:
    """src/chain.cpp GetBlockProofBase: 2^256 / (target + 1), and 0 when SetCompact flags the bits negative or
    overflowing, or the target is 0 (set_compact drops those flags)."""
    size, word = bits >> 24, bits & 0x007fffff
    if size <= 3:
        word >>= 8 * (3 - size)  # SetCompact tests the shifted word
    negative = word != 0 and bits & 0x00800000
    overflow = word != 0 and (size > 34 or (word > 0xff and size > 33) or (word > 0xffff and size > 32))
    target = set_compact(bits)
    if negative or overflow or target == 0:
        return 0
    return (~target & M256) // (target + 1) + 1


def _nth_root_floor(x: int, n: int) -> int:
    """The floor of the n-th root of x >= 0, exactly, as NthRootOfProduct (arith_uint256.cpp) gives it. Newton's integer
    method from above the root: each step stays at or above the floor until it stops decreasing."""
    if x < 2:
        return x
    root = 1 << (x.bit_length() + n - 1) // n  # 2^ceil(bits/n) > the root
    while True:
        smaller = ((n - 1) * root + x // root ** (n - 1)) // n
        if smaller >= root:
            return root
        root = smaller


def chain_work_of_block(window: Sequence[Tuple[int, int]]) -> int:
    """src/chain.cpp GetGeometricMeanPrevWork2, the chain work of one block from nBIP146Height (below nVerusSwapHeight,
    which is not set). window: (algo, bits) of the block, then of the blocks below it, newest first, at least up to
    PREV_WORK_DECAY_BLOCKS back or to genesis. Factors: the block's own work, and for each other algorithm the work of
    its last block d back (d < 100), times (100 - d), floor-divided by 100 (zeros left out). The 6th root of the exact
    product is taken (always the 6th, whatever the number of factors), then shifted left by 8, within 256 bits."""
    own_algo, own_bits = window[0]
    product = block_proof_base(own_bits)
    for algo in ALGO_NAMES:  # NUM_ALGOS_IMPL is 8, but GetAlgo never returns values 6 and 7: their factors are 0
        if algo == own_algo:
            continue
        for distance, (a, bits) in enumerate(window[:PREV_WORK_DECAY_BLOCKS + 1]):
            if a == algo:
                work = (block_proof_base(bits) * (PREV_WORK_DECAY_BLOCKS - distance) & M256) // PREV_WORK_DECAY_BLOCKS
                if work:
                    product *= work
                break
    return (_nth_root_floor(product, 6) & M256) << 8 & M256

if __name__ == '__main__':
    # contrib/argpow/build.sh: check the library that was just built, and only that file
    LIBRARY_PATHS[:] = sys.argv[1:2]
    if not LIBRARY_PATHS:
        sys.exit('use: argpow.py <path of the built libargpow>')
    self_test()
    print(f'{LIBRARY_PATHS[0]}: 6 of 6 known answers')
