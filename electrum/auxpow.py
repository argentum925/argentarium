"""argentum's merge-mining proof, checked when a merge-mined header arrives.

Written from argentum's source: src/auxpow.h (layout), src/auxpow.cpp (CAuxPow::check, CheckMerkleBranch,
getExpectedIndex), src/primitives/transaction.h (UnserializeTransaction), src/serialize.h (ReadCompactSize),
src/validation.cpp (CheckAuxPowProofOfWork, CheckStrictChainIdProof). The header is stored without the proof.

Not here, because fStrictChainId is false on every argentum network (src/kernel/chainparams.cpp): the two chain-ID
compares that it gates (the parent's in CAuxPow::check, the block's in CheckAuxPowProofOfWork). The strict rule of
argentum is nStrictChainIdHeight: CheckStrictChainIdProof is here; the block's own chain ID is a rule on the header.
"""
import hashlib
import struct
from dataclasses import dataclass
from typing import List, Optional

from . import argpow
from . import constants

MERGED_MINING_HEADER = b"\xfa\xbemm"  # pchMergedMiningHeader
MAX_CHAIN_MERKLE_BRANCH = 30
MAX_SIZE = 0x04000000  # src/serialize.h
VERSION_AUXPOW = 1 << 8
VERSION_CHAIN_START = 1 << 16


class AuxPowError(Exception):
    pass


def _sha256d(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def strict_chain_id_field() -> int:
    """StrictChainIdField (validation.cpp): nAuxpowChainId | (VERSIONBITS_TOP_BITS >> 16). Mainnet and testnet 0x24A3,
    regtest 0x205A."""
    return constants.net.AUXPOW_CHAIN_ID | 0x20000000 >> 16


def chain_id_of(version: int) -> int:
    """GetChainId: nVersion / VERSION_CHAIN_START on a signed 32-bit number, divided toward zero as in C++."""
    v = struct.unpack("<i", struct.pack("<I", version & 0xffffffff))[0]
    q = abs(v) // VERSION_CHAIN_START
    return q if v >= 0 else -q


def merkle_root(leaf: bytes, branch: List[bytes], index: int) -> bytes:
    """CheckMerkleBranch, internal byte order. An index of -1 gives the zero hash."""
    if index == -1:
        return bytes(32)
    for entry in branch:
        leaf = _sha256d(entry + leaf) if index & 1 else _sha256d(leaf + entry)
        index >>= 1
    return leaf


def expected_index(nonce: int, chain_id: int, height: int) -> int:
    """getExpectedIndex: uint32 arithmetic that wraps, one modulo at the end."""
    rand = (nonce * 1103515245 + 12345) & 0xffffffff
    rand = (rand + chain_id) & 0xffffffff
    rand = (rand * 1103515245 + 12345) & 0xffffffff
    return rand % (1 << height)


class _Reader:
    def __init__(self, data: bytes):
        self.data, self.pos = data, 0

    def take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise AuxPowError("the proof ends early")
        out = self.data[self.pos:self.pos + n]
        self.pos += n
        return out

    def u8(self) -> int:
        return self.take(1)[0]

    def u32(self) -> int:
        return struct.unpack("<I", self.take(4))[0]

    def i32(self) -> int:
        return struct.unpack("<i", self.take(4))[0]

    def compact_size(self) -> int:
        """ReadCompactSize with range_check: canonical, and at most MAX_SIZE."""
        first = self.u8()
        if first < 253:
            n = first
        elif first == 253:
            n = struct.unpack("<H", self.take(2))[0]
            if n < 253:
                raise AuxPowError("non-canonical ReadCompactSize()")
        elif first == 254:
            n = self.u32()
            if n < 0x10000:
                raise AuxPowError("non-canonical ReadCompactSize()")
        else:
            n = struct.unpack("<Q", self.take(8))[0]
            if n < 0x100000000:
                raise AuxPowError("non-canonical ReadCompactSize()")
        if n > MAX_SIZE:
            raise AuxPowError("ReadCompactSize(): size too large")
        return n

    def var_bytes(self) -> bytes:
        return self.take(self.compact_size())

    def hashes(self) -> List[bytes]:
        n = self.compact_size()
        if n * 32 > len(self.data) - self.pos:
            raise AuxPowError("the proof ends early")
        return [self.take(32) for _ in range(n)]


@dataclass
class AuxPow:
    coinbase_txid: bytes  # internal byte order, without any witness
    coinbase_inputs: int
    script_sig: bytes  # of the coinbase's first input (empty if it has none)
    merkle_branch: List[bytes]
    chain_branch: List[bytes]
    chain_index: int
    parent_header: bytes  # 80 bytes
    length: int  # bytes read: the whole proof
    # where the parts are, for tests that change one of them
    script_offset: int
    script_length: int
    hash_block_offset: int
    index_offset: int
    chain_branch_offset: int
    chain_index_offset: int
    parent_offset: int


def _read_inputs(r: _Reader, first: List[Optional[int]]) -> int:
    n = r.compact_size()
    for i in range(n):
        r.take(36)  # prevout
        length = r.compact_size()
        if i == 0:
            first[:] = [r.pos, length]
        r.take(length)
        r.take(4)  # nSequence
    return n


def _read_outputs(r: _Reader) -> None:
    for _ in range(r.compact_size()):
        r.take(8)
        r.var_bytes()


def _read_coinbase(r: _Reader):
    """UnserializeTransaction with witness allowed, as a block's transactions are read. Returns the txid (over the
    serialization without witness), the input count and where the first input's scriptSig is."""
    start = r.pos
    r.take(4)  # nVersion
    first = [None, 0]
    inputs_start = r.pos
    n_in = _read_inputs(r, first)
    flags = 0
    if n_in == 0:
        flags = r.u8()  # a dummy, or the output count of a transaction without inputs and outputs
        if flags != 0:
            inputs_start = r.pos
            n_in = _read_inputs(r, first)
            _read_outputs(r)
        body = r.data[inputs_start:r.pos] if flags else b"\x00\x00"
    else:
        _read_outputs(r)
        body = r.data[inputs_start:r.pos]
    if flags & 1:
        flags ^= 1
        has_witness = False  # HasWitness: some input has a witness stack with at least one item
        for _ in range(n_in):
            items = r.compact_size()
            has_witness |= items > 0
            for _ in range(items):
                r.var_bytes()
        if not has_witness:
            raise AuxPowError("Superfluous witness record")
    if flags:
        raise AuxPowError("Unknown transaction optional data")
    lock_time = r.take(4)
    txid = _sha256d(r.data[start:start + 4] + body + lock_time)
    return txid, n_in, first


def parse(proof: bytes) -> AuxPow:
    """Read a merge-mining proof (the bytes after the 80-byte header) as CAuxPow's serializer does. All of it must be
    used."""
    r = _Reader(proof)
    txid, n_in, (script_offset, script_length) = _read_coinbase(r)
    hash_block_offset = r.pos
    r.take(32)  # hashBlock: read, never used
    merkle_branch = r.hashes()
    index_offset = r.pos
    r.i32()  # nIndex: read, never used (the coinbase is at index 0)
    chain_branch_offset = r.pos
    chain_branch = r.hashes()
    chain_index_offset = r.pos
    chain_index = r.i32()
    parent_offset = r.pos
    parent = r.take(80)
    if r.pos != len(proof):
        raise AuxPowError(f"{len(proof) - r.pos} bytes left over after the proof")
    script = proof[script_offset:script_offset + script_length] if script_offset is not None else b""
    return AuxPow(coinbase_txid=txid, coinbase_inputs=n_in, script_sig=script, merkle_branch=merkle_branch,
                  chain_branch=chain_branch, chain_index=chain_index, parent_header=parent, length=r.pos,
                  script_offset=script_offset, script_length=script_length, hash_block_offset=hash_block_offset,
                  index_offset=index_offset, chain_branch_offset=chain_branch_offset,
                  chain_index_offset=chain_index_offset, parent_offset=parent_offset)


def check(aux: AuxPow, block_hash: bytes, chain_id: int) -> None:
    """CAuxPow::check (fStrictChainId false). block_hash in internal byte order."""
    if len(aux.chain_branch) > MAX_CHAIN_MERKLE_BRANCH:
        raise AuxPowError("Aux POW chain merkle branch too long")
    root = merkle_root(block_hash, aux.chain_branch, aux.chain_index)[::-1]  # byte-reversed for the search
    if merkle_root(aux.coinbase_txid, aux.merkle_branch, 0) != aux.parent_header[36:68]:
        raise AuxPowError("Aux POW merkle root incorrect")
    if aux.coinbase_inputs == 0:
        raise AuxPowError("Aux POW coinbase has no inputs")
    script = aux.script_sig
    head = script.find(MERGED_MINING_HEADER)
    pc = script.find(root)
    if pc == -1:
        raise AuxPowError("Aux POW missing chain merkle root in parent coinbase")
    if head != -1:
        if script.find(MERGED_MINING_HEADER, head + 1) != -1:
            raise AuxPowError("Multiple merged mining headers in coinbase")
        if head + len(MERGED_MINING_HEADER) != pc:
            raise AuxPowError("Merged mining header is not just before chain merkle root")
    elif pc > 20:
        raise AuxPowError("Aux POW chain merkle root must start in the first 20 bytes of the parent coinbase")
    pc += len(root)
    if len(script) - pc < 8:
        raise AuxPowError("Aux POW missing chain merkle tree size and nonce in parent coinbase")
    size, nonce = struct.unpack("<II", script[pc:pc + 8])
    height = len(aux.chain_branch)
    if size != 1 << height:
        raise AuxPowError("Aux POW merkle branch size does not match parent coinbase")
    if aux.chain_index != expected_index(nonce, chain_id, height):
        raise AuxPowError("Aux POW wrong index")


def check_merge_mined(header80: bytes, height: int, proof: bytes) -> None:
    """The work of a merge-mined block (CheckAuxPowProofOfWork and CheckStrictChainIdProof), for a header whose bits
    are already checked: the proof is valid and its parent header meets the block's target under the block's
    algorithm. Raises AuxPowError."""
    assert len(header80) == 80, len(header80)
    version = int.from_bytes(header80[:4], "little")
    if not version & VERSION_AUXPOW:
        raise AuxPowError("auxpow data present but auxpow flag not set")
    aux = parse(proof)
    parent_version = int.from_bytes(aux.parent_header[:4], "little")
    if parent_version & VERSION_AUXPOW:
        raise AuxPowError("auxpow parent block has auxpow version")
    check(aux, _sha256d(header80), chain_id_of(version))
    algo = argpow.algo_of(version)
    if algo not in (argpow.SHA256D, argpow.SCRYPT):  # AlgoAllowsMergeMining
        raise AuxPowError("AUX POW is not allowed on this algo")
    if height >= constants.net.AUXPOW_STRICT_CHAIN_ID_HEIGHT and chain_id_of(parent_version) == strict_chain_id_field():
        raise AuxPowError("merge-mining proof carries our chain ID")
    target = argpow.set_compact(int.from_bytes(header80[72:76], "little"))
    if target == 0 or int.from_bytes(argpow.pow_hash(algo, aux.parent_header), "little") > target:
        raise AuxPowError("AUX proof of work failed")
