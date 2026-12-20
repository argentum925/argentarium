# Electrum - lightweight Bitcoin client
# Copyright (C) 2012 thomasv@ecdsa.org
#
# Permission is hereby granted, free of charge, to any person
# obtaining a copy of this software and associated documentation files
# (the "Software"), to deal in the Software without restriction,
# including without limitation the rights to use, copy, modify, merge,
# publish, distribute, sublicense, and/or sell copies of the Software,
# and to permit persons to whom the Software is furnished to do so,
# subject to the following conditions:
#
# The above copyright notice and this permission notice shall be
# included in all copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
# EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
# MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
# NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS
# BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN
# ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
# CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.
import collections
import os
import threading
import time
from typing import Optional, Dict, Mapping, Sequence, TYPE_CHECKING
from pathlib import Path

from . import util
from . import argpow
from . import auxpow
from .bitcoin import hash_encode
from .crypto import sha256d
from . import constants
from .util import bfh, with_lock
from .logging import Logger

if TYPE_CHECKING:
    from .simple_config import SimpleConfig


HEADER_SIZE = 80  # bytes
EQUIHASH_HEADER_SIZE = 241  # bytes, see argentum src/primitives/pureheader.h
EQUIHASH_SOLUTION_SIZE = 100  # bytes
ALGO_VERSION_BITS = 7 << 9  # all three set: Equihash
AUXPOW_VERSION_BIT = 1 << 8
CHUNK_SIZE = 2016  # num headers in a difficulty retarget period

# see https://github.com/bitcoin/bitcoin/blob/feedb9c84e72e4fff489810a2bbeec09bcda5763/src/chainparams.cpp#L76
MAX_TARGET = 0x00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff  # compact: 0x1d00ffff


class MissingHeader(Exception):
    pass


class InvalidHeader(Exception):
    pass


def get_header_size(version: int, height: int) -> int:
    """Size of a header without merge-mining data. The block hash is over all of it."""
    start_height = constants.net.EQUIHASH_START_HEIGHT
    if start_height is not None and height >= start_height and version & ALGO_VERSION_BITS == ALGO_VERSION_BITS:
        return EQUIHASH_HEADER_SIZE
    return HEADER_SIZE


def pad_header(raw_header: bytes) -> bytes:
    """Fill a header up to the fixed size that it has in the headers file."""
    return raw_header.ljust(constants.net.HEADER_RECORD_SIZE, b'\x00')


def unpad_header(record: bytes, height: int) -> bytes:
    return record[:get_header_size(int.from_bytes(record[0:4], byteorder='little'), height)]


def serialize_header(header_dict: dict) -> bytes:
    if equihash := header_dict.get('equihash'):
        return (
            int.to_bytes(header_dict['version'], length=4, byteorder="little", signed=False)
            + bfh(header_dict['prev_block_hash'])[::-1]
            + bfh(header_dict['merkle_root'])[::-1]
            + int.to_bytes(int(header_dict['block_height']), length=4, byteorder="little", signed=False)
            + bytes(28)  # reserved
            + int.to_bytes(int(header_dict['timestamp']), length=4, byteorder="little", signed=False)
            + int.to_bytes(int(header_dict['bits']), length=4, byteorder="little", signed=False)
            + int.to_bytes(int(header_dict['nonce']), length=32, byteorder="little", signed=False)
            + bytes([EQUIHASH_SOLUTION_SIZE])
            + bfh(equihash['solution']))
    s = (
        int.to_bytes(header_dict['version'], length=4, byteorder="little", signed=False)
        + bfh(header_dict['prev_block_hash'])[::-1]
        + bfh(header_dict['merkle_root'])[::-1]
        + int.to_bytes(int(header_dict['timestamp']), length=4, byteorder="little", signed=False)
        + int.to_bytes(int(header_dict['bits']), length=4, byteorder="little", signed=False)
        + int.to_bytes(int(header_dict['nonce']), length=4, byteorder="little", signed=False))
    return s


def deserialize_header(s: bytes, height: int) -> dict:
    if not s:
        raise InvalidHeader('Invalid header: {}'.format(s))
    version = int.from_bytes(s[0:4], byteorder='little')
    if len(s) != get_header_size(version, height):
        raise InvalidHeader('Invalid header length: {}'.format(len(s)))
    if len(s) == EQUIHASH_HEADER_SIZE:
        return _deserialize_equihash_header(s, height)
    h = {}
    h['version'] = version
    h['prev_block_hash'] = hash_encode(s[4:36])
    h['merkle_root'] = hash_encode(s[36:68])
    h['timestamp'] = int.from_bytes(s[68:72], byteorder='little')
    h['bits'] = int.from_bytes(s[72:76], byteorder='little')
    h['nonce'] = int.from_bytes(s[76:80], byteorder='little')
    h['block_height'] = height
    return h


def _deserialize_equihash_header(s: bytes, height: int) -> dict:
    h = {}
    h['version'] = int.from_bytes(s[0:4], byteorder='little')
    h['prev_block_hash'] = hash_encode(s[4:36])
    h['merkle_root'] = hash_encode(s[36:68])
    # s[68:72] is the block's own height, s[72:100] is reserved: consensus fixes both
    if int.from_bytes(s[68:72], byteorder='little') != height or s[72:100] != bytes(28):
        raise InvalidHeader('Equihash header with a wrong height or reserved field')
    h['timestamp'] = int.from_bytes(s[100:104], byteorder='little')
    h['bits'] = int.from_bytes(s[104:108], byteorder='little')
    h['nonce'] = int.from_bytes(s[108:140], byteorder='little')
    if s[140] != EQUIHASH_SOLUTION_SIZE:
        raise InvalidHeader('Equihash header with a wrong solution size')
    if h['version'] & AUXPOW_VERSION_BIT:
        raise InvalidHeader('Equihash header that claims to be merge-mined')
    h['equihash'] = {'solution': s[141:241].hex()}
    h['block_height'] = height
    return h


def hash_header(header: Optional[dict]) -> str:
    if header is None:
        return '0' * 64
    if header.get('prev_block_hash') is None:
        header['prev_block_hash'] = '00'*32
    return hash_raw_header(serialize_header(header))


def hash_raw_header(header: bytes) -> str:
    assert isinstance(header, bytes)
    return hash_encode(sha256d(header))


pow_hash_header = hash_header


class MissingPowContext(Exception):
    """A header that argentum's difficulty rule needs is not stored here.

    This says nothing against the header being checked: fetch the missing group and check again. Never read it as
    "invalid" (callers delete headers files on that), and never as "no such block" (that gives powLimit, so a server
    could choose the lowest difficulty).
    """
    def __init__(self, height: int):
        super().__init__(f"header {height} is needed to check the difficulty and is not stored")
        self.height = height


class argentumRuleMissing(MissingPowContext):
    """argentum: this wallet has no rule for the height (below nBIP146Height, 2,977,000 on mainnet: the older difficulty
    and chain work rules are not built). Only a run without checkpoints reaches it, and such runs are not supported:
    the interface refuses them (Interface._fetch_pow_context). It is "cannot tell", never
    "invalid", so that no headers file is deleted on it."""
    def __init__(self, height: int, what: str):
        Exception.__init__(self, f"no {what} rule for block {height} on {constants.net.NET_NAME}: a run without "
                                 f"checkpoints at or above block {constants.net.DIGISHIELD.start_height} is not supported")
        self.height = height


def check_native_work(header: dict, bits: int) -> None:
    """argentum's CheckProofOfWork for a block that is not merge-mined: the hash of its algorithm meets its target."""
    target = argpow.set_compact(bits)
    if target == 0:
        raise InvalidHeader("target is zero")
    raw = serialize_header(header)
    assert len(raw) == HEADER_SIZE, len(raw)  # Equihash blocks have no rule here (the swap is not scheduled)
    pow_hash = int.from_bytes(argpow.pow_hash(argpow.algo_of(header['version']), raw), 'little')
    if pow_hash > target:
        raise InvalidHeader(f"insufficient proof of work: {pow_hash} vs target {target}")


def check_auxpow_work(header: dict) -> None:
    """The work of a merge-mined block is in its merge-mining proof (electrum/auxpow.py), which comes from the server
    with the header (header['auxpow_proof']). The header is stored without it. No proof: refused."""
    proof = header.get('auxpow_proof')
    if not proof:
        raise InvalidHeader("merge-mined header without its merge-mining proof")
    try:
        auxpow.check_merge_mined(serialize_header(header), header['block_height'], proof)
    except auxpow.AuxPowError as e:
        raise InvalidHeader(f"merge-mining proof: {e}") from e


def deserialize_server_header(raw: bytes, height: int) -> dict:
    """deserialize_header for a header from a server: keeps the merge-mining proof that came with it
    (interface.ServerHeader). serialize_header never reads it, so it is neither hashed nor stored."""
    header = deserialize_header(raw, height)
    proof = getattr(raw, 'auxpow_proof', None)
    if proof:
        header['auxpow_proof'] = proof
    return header


# block hash -> chain work; up to and including that block
_CHAINWORK_CACHE = {
    "0000000000000000000000000000000000000000000000000000000000000000": 0,  # virtual block at height -1
}  # type: Dict[str, int]
# argentum: block hash -> chain work from the block after the last checkpoint up to and including that block
_ARGENTUM_CHAINWORK_CACHE = {}  # type: Dict[str, int]


class BlockchainManager(Logger):

    def __init__(self, *, headers_dir: Path):
        Logger.__init__(self)
        self.headers_dir = headers_dir
        self.forks_dir = headers_dir / 'forks'
        util.make_dir(self.forks_dir)

        # key: blockhash hex at forkpoint
        # the chain at some key is the best chain that includes the given hash
        self.blockchains = {}  # type: Dict[str, Blockchain]
        self.blockchains_lock = threading.RLock()  # lock order: take this last; so after Blockchain.lock

        self._read_blockchains()
        self._init_headers_file_for_best_chain()
        self.logger.info(f"blockchains {list(map(lambda b: b.forkpoint, self.blockchains.values()))}")

    @classmethod
    def from_config(cls, config: 'SimpleConfig') -> 'BlockchainManager':
        headers_dir = util.get_headers_dir(config)
        return cls(headers_dir=Path(headers_dir))

    def _read_blockchains(self):
        best_chain = Blockchain(
            bc_mgr=self,
            forkpoint=0,
            parent=None,
            forkpoint_hash=constants.net.GENESIS,
            prev_hash=None,
        )
        self.blockchains[constants.net.GENESIS] = best_chain

        # consistency checks
        if best_chain.height() > constants.net.max_checkpoint():
            header_after_cp = best_chain.read_header(constants.net.max_checkpoint()+1)
            try:  # a stored header: its merge-mining proof is not kept, so no work check
                connects = header_after_cp and best_chain.can_connect(header_after_cp, check_height=False, check_work=False)
            except MissingPowContext as e:
                self.logger.info(f"[blockchain] keeping best chain: cannot check it yet ({e})")
                connects = True  # the interface fetches the group below the checkpoint before it syncs
            if not connects:
                self.logger.warning("[blockchain] deleting best chain. cannot connect header after last cp to last cp.")
                best_chain.path().unlink()
                best_chain.update_size()

        # forks
        # files are named as: fork2_{forkpoint}_{prev_hash}_{first_hash}
        l = filter(lambda x: x.startswith('fork2_') and '.' not in x, os.listdir(self.forks_dir))
        l = sorted(l, key=lambda x: int(x.split('_')[1]))  # sort by forkpoint

        for filename in l:
            self._instantiate_chain(filename)

    def _instantiate_chain(self, filename: str):
        __, forkpoint, prev_hash, first_hash = filename.split('_')
        forkpoint = int(forkpoint)
        prev_hash = (64-len(prev_hash)) * "0" + prev_hash  # left-pad with zeroes
        first_hash = (64-len(first_hash)) * "0" + first_hash
        # forks below the max checkpoint are not allowed
        if forkpoint <= constants.net.max_checkpoint():
            self._delete_chain(filename, "deleting fork below max checkpoint")
            return
        # find parent (sorting by forkpoint guarantees it's already instantiated)
        for parent in self.blockchains.values():
            if parent.check_hash(forkpoint - 1, prev_hash):
                break
        else:
            self._delete_chain(filename, "cannot find parent for chain")
            return
        b = Blockchain(
            bc_mgr=self,
            forkpoint=forkpoint,
            parent=parent,
            forkpoint_hash=first_hash,
            prev_hash=prev_hash,
        )
        # consistency checks
        h = b.read_header(b.forkpoint)
        if first_hash != hash_header(h):
            self._delete_chain(filename, "incorrect first hash for chain")
            return
        try:
            connects = b.parent.can_connect(h, check_height=False, check_work=False)
        except MissingPowContext as e:
            self.logger.info(f"keeping fork {filename}: cannot check it yet ({e})")
            connects = True
        if not connects:
            self._delete_chain(filename, "cannot connect chain to parent")
            return
        chain_id = b.get_id()
        assert first_hash == chain_id, (first_hash, chain_id)
        self.blockchains[chain_id] = b

    def _delete_chain(self, filename: str, reason: str):
        self.logger.info(f"[blockchain] deleting chain {filename}: {reason}")
        file = self.forks_dir / filename
        file.unlink()

    def _init_headers_file_for_best_chain(self):
        b = self.get_best_chain()
        filename = b.path()
        length = constants.net.HEADER_RECORD_SIZE * len(constants.net.CHECKPOINTS) * CHUNK_SIZE
        if not filename.exists() or filename.stat().st_size < length:
            # keep full chunks if they match the checkpoints. a partial chunk may have a stale tip
            num_chunks = b.size() // CHUNK_SIZE
            if num_chunks > 0:
                header = b.read_header(num_chunks * CHUNK_SIZE - 1)
                if hash_header(header) != constants.net.CHECKPOINTS[num_chunks - 1][0]:
                    num_chunks = 0
            with open(filename, 'r+b' if filename.exists() else 'wb') as f:
                f.truncate(num_chunks * CHUNK_SIZE * constants.net.HEADER_RECORD_SIZE)
                if length > 0:
                    f.seek(length - 1)
                    f.write(b'\x00')
            util.ensure_sparse_file(filename)
        with b.lock:
            b.update_size()

    def get_best_chain(self) -> 'Blockchain':
        return self.blockchains[constants.net.GENESIS]

    def check_header(self, header: dict) -> Optional['Blockchain']:
        """Returns the most-work Blockchain that contains header, or None."""
        if type(header) is not dict:
            return None
        with self.blockchains_lock:
            chains = list(self.blockchains.values())
        for b in chains:
            if b.forkpoint > header['block_height']:
                # Chains that fork off at greater-height-than the header also contain it,
                # via their parent. In that case we want to return the parent instead!
                continue
            if b.check_header(header):
                return b
        return None

    def can_connect(self, header: dict) -> Optional['Blockchain']:
        """Returns the Blockchain that has a tip that directly links up
        with header, or None.
        """
        with self.blockchains_lock:
            chains = list(self.blockchains.values())
        for b in chains:
            if b.can_connect(header):
                return b
        return None

    def get_chains_that_contain_header(self, height: int, header_hash: str) -> Sequence['Blockchain']:
        """Returns a list of Blockchains that contain header, best chain first."""
        with self.blockchains_lock:
            chains = list(self.blockchains.values())
        chains = [chain for chain in chains
                  if chain.check_hash(height=height, header_hash=header_hash)]
        def work(chain: 'Blockchain'):
            try:
                return True, chain.get_chainwork()
            except MissingPowContext:  # argentum: cannot count yet; after every chain that can be counted
                return False, 0
        chains = sorted(chains, key=work, reverse=True)
        return chains


class Blockchain(Logger):
    """
    Manages blockchain headers and their verification
    """

    def __init__(
        self,
        *,
        bc_mgr: 'BlockchainManager',
        forkpoint: int,
        parent: Optional['Blockchain'],
        forkpoint_hash: str,
        prev_hash: Optional[str],
    ):
        assert isinstance(forkpoint_hash, str) and len(forkpoint_hash) == 64, forkpoint_hash
        assert (prev_hash is None) or (isinstance(prev_hash, str) and len(prev_hash) == 64), prev_hash
        # assert (parent is None) == (forkpoint == 0)
        if 0 < forkpoint <= constants.net.max_checkpoint():
            raise Exception(f"cannot fork below max checkpoint. forkpoint: {forkpoint}")
        Logger.__init__(self)
        self.bc_mgr = bc_mgr
        if parent is not None:
            assert bc_mgr is parent.bc_mgr
        self.forkpoint = forkpoint  # height of first header
        self.parent = parent
        self._forkpoint_hash = forkpoint_hash  # blockhash at forkpoint. "first hash"
        self._prev_hash = prev_hash  # blockhash immediately before forkpoint
        self.lock = threading.RLock()
        self.update_size()

    @property
    def checkpoints(self):
        return constants.net.CHECKPOINTS

    def get_max_child(self) -> Optional[int]:
        children = self.get_direct_children()
        return max([x.forkpoint for x in children]) if children else None

    def get_max_forkpoint(self) -> int:
        """Returns the max height where there is a fork
        related to this chain.
        """
        mc = self.get_max_child()
        return mc if mc is not None else self.forkpoint

    def get_direct_children(self) -> Sequence['Blockchain']:
        with self.bc_mgr.blockchains_lock:
            return list(filter(lambda y: y.parent==self, self.bc_mgr.blockchains.values()))

    def get_parent_heights(self) -> Mapping['Blockchain', int]:
        """Returns map: (parent chain -> height of last common block)"""
        with self.lock, self.bc_mgr.blockchains_lock:
            result = {self: self.height()}
            chain = self
            while True:
                parent = chain.parent
                if parent is None: break
                result[parent] = chain.forkpoint - 1
                chain = parent
            return result

    def get_height_of_last_common_block_with_chain(self, other_chain: 'Blockchain') -> int:
        last_common_block_height = 0
        our_parents = self.get_parent_heights()
        their_parents = other_chain.get_parent_heights()
        for chain in our_parents:
            if chain in their_parents:
                h = min(our_parents[chain], their_parents[chain])
                last_common_block_height = max(last_common_block_height, h)
        return last_common_block_height

    @with_lock
    def get_branch_size(self) -> int:
        return self.height() - self.get_max_forkpoint() + 1

    def get_name(self) -> str:
        return self.get_hash(self.get_max_forkpoint()).lstrip('0')[0:10]

    def check_header(self, header: dict) -> bool:
        header_hash = hash_header(header)
        height = header['block_height']
        return self.check_hash(height, header_hash)

    def check_hash(self, height: int, header_hash: str) -> bool:
        """Returns whether the hash of the block at given height
        is the given hash.
        """
        assert isinstance(header_hash, str) and len(header_hash) == 64, header_hash  # hex
        try:
            return header_hash == self.get_hash(height)
        except Exception:
            return False

    def fork(parent, header: dict) -> 'Blockchain':
        if not parent.can_connect(header, check_height=False):
            raise Exception("forking header does not connect to parent chain")
        forkpoint = header['block_height']
        self = Blockchain(
            bc_mgr=parent.bc_mgr,
            forkpoint=forkpoint,
            parent=parent,
            forkpoint_hash=hash_header(header),
            prev_hash=parent.get_hash(forkpoint-1),
        )
        self.assert_headers_file_available(parent.path())
        open(self.path(), 'w+').close()
        self.save_header(header)
        # put into global dict. note that in some cases
        # save_header might have already put it there but that's OK
        chain_id = self.get_id()
        with parent.bc_mgr.blockchains_lock:
            parent.bc_mgr.blockchains[chain_id] = self
        return self

    @with_lock
    def height(self) -> int:
        return self.forkpoint + self.size() - 1

    @with_lock
    def size(self) -> int:
        return self._size

    @with_lock
    def update_size(self) -> None:
        p = self.path()
        self._size = os.path.getsize(p)//constants.net.HEADER_RECORD_SIZE if p.exists() else 0

    @classmethod
    def verify_header(cls, header: dict, prev_hash: str, target: Optional[int], expected_header_hash: str=None, *,
                      argentum_bits: int = None, check_work: bool = True) -> None:
        _hash = hash_header(header)
        if expected_header_hash and expected_header_hash != _hash:
            raise InvalidHeader("hash mismatches with expected: {} vs {}".format(expected_header_hash, _hash))
        known_hash = constants.net.KNOWN_BLOCK_HASHES.get(header.get('block_height'))
        if known_hash and known_hash != _hash:
            raise InvalidHeader("hash differs from the known block: {} vs {}".format(known_hash, _hash))
        if prev_hash != header.get('prev_block_hash'):
            raise InvalidHeader("prev hash mismatch: %s vs %s" % (prev_hash, header.get('prev_block_hash')))
        if not constants.net.CHECK_POW:
            return
        if constants.net.DIFFICULTY_RULE != "bitcoin":
            if header['block_height'] <= constants.net.max_checkpoint():
                return  # the hash links to the checkpoints are the proof there
            assert argentum_bits is not None, "the caller computes argentum's bits (argentum_expected_bits)"
            if header.get('bits') != argentum_bits:
                raise InvalidHeader("bits mismatch: %s vs %s" % (argentum_bits, header.get('bits')))
            if check_work:  # stored headers are checked without it: merge-mined ones keep no proof
                if header['version'] & AUXPOW_VERSION_BIT:
                    check_auxpow_work(header)
                else:
                    check_native_work(header, argentum_bits)
            return
        bits = cls.target_to_bits(target)
        if bits != header.get('bits'):
            raise InvalidHeader("bits mismatch: %s vs %s" % (bits, header.get('bits')))
        _pow_hash = pow_hash_header(header)
        pow_hash_as_num = int.from_bytes(bfh(_pow_hash), byteorder='big')
        if pow_hash_as_num > target:
            raise InvalidHeader(f"insufficient proof of work: {pow_hash_as_num} vs target {target}")

    def verify_chunk(self, index: int, data: bytes, proofs: Mapping[int, bytes] = None) -> None:
        # note: 'data' has the format of the headers file, see pad_header
        record_size = constants.net.HEADER_RECORD_SIZE
        num = len(data) // record_size
        start_height = index * CHUNK_SIZE
        if index < len(self.checkpoints) and len(data) != CHUNK_SIZE * record_size:
            raise InvalidHeader(f"partial chunk in checkpoint region: {start_height=}. num_bytes={len(data)}")
        prev_hash = self.get_hash(start_height - 1)
        argentum = constants.net.DIFFICULTY_RULE != "bitcoin"
        target = None if argentum else self.get_target(index-1)
        headers, cache = [], {}  # this chunk so far; stored headers read below it
        for i in range(num):
            height = start_height + i
            try:
                expected_header_hash = self.get_hash(height)
            except MissingHeader:
                expected_header_hash = None
            raw_header = unpad_header(data[i*record_size : (i+1)*record_size], height)
            header = deserialize_header(raw_header, index*CHUNK_SIZE + i)
            if proofs and height in proofs:
                header['auxpow_proof'] = proofs[height]
            bits = None
            if argentum and constants.net.CHECK_POW and height > constants.net.max_checkpoint():
                self.argentum_check_rules(header, chunk_start=start_height, chunk_headers=headers, cache=cache)
                bits = self.argentum_expected_bits(header, chunk_start=start_height, chunk_headers=headers, cache=cache)
            self.verify_header(header, prev_hash, target, expected_header_hash, argentum_bits=bits)
            headers.append(header)
            prev_hash = hash_header(header)

    @with_lock
    def path(self) -> Path:
        if self.parent is None:
            return self.bc_mgr.headers_dir / 'blockchain_headers'
        else:
            assert self.forkpoint > 0, self.forkpoint
            prev_hash = self._prev_hash.lstrip('0')
            first_hash = self._forkpoint_hash.lstrip('0')
            basename = f'fork2_{self.forkpoint}_{prev_hash}_{first_hash}'
            return self.bc_mgr.forks_dir / basename

    @with_lock
    def save_chunk(self, index: int, chunk: bytes):
        assert index >= 0, index
        chunk_within_checkpoint_region = index < len(self.checkpoints)
        # chunks in checkpoint region are the responsibility of the 'main chain'
        if chunk_within_checkpoint_region and self.parent is not None:
            main_chain = self.bc_mgr.get_best_chain()
            main_chain.save_chunk(index, chunk)
            return

        delta_height = (index * CHUNK_SIZE - self.forkpoint)
        delta_bytes = delta_height * constants.net.HEADER_RECORD_SIZE
        # if this chunk contains our forkpoint, only save the part after forkpoint
        # (the part before is the responsibility of the parent)
        if delta_bytes < 0:
            chunk = chunk[-delta_bytes:]
            delta_bytes = 0
        truncate = not chunk_within_checkpoint_region
        self.write(chunk, delta_bytes, truncate)
        self.swap_with_parent()

    def swap_with_parent(self) -> None:
        with self.lock, self.bc_mgr.blockchains_lock:
            # do the swap; possibly multiple ones
            cnt = 0
            while True:
                old_parent = self.parent
                if not self._swap_with_parent():
                    break
                # make sure we are making progress
                cnt += 1
                if cnt > len(self.bc_mgr.blockchains):
                    raise Exception(f'swapping fork with parent too many times: {cnt}')
                # we might have become the parent of some of our former siblings
                for old_sibling in old_parent.get_direct_children():
                    if self.check_hash(old_sibling.forkpoint - 1, old_sibling._prev_hash):
                        old_sibling.parent = self

    def _swap_with_parent(self) -> bool:
        """Check if this chain became stronger than its parent, and swap
        the underlying files if so. The Blockchain instances will keep
        'containing' the same headers, but their ids change and so
        they will be stored in different files."""
        if self.parent is None:
            return False
        try:
            if self.parent.get_chainwork() >= self.get_chainwork():
                return False
        except MissingPowContext as e:  # argentum: cannot count yet; the parent stays, as on equal work
            self.logger.info(f"not swapping {self.forkpoint}: cannot count chain work yet ({e})")
            return False
        self.logger.info(f"swapping {self.forkpoint} {self.parent.forkpoint}")
        parent_branch_size = self.parent.height() - self.forkpoint + 1
        forkpoint = self.forkpoint  # type: Optional[int]
        parent = self.parent  # type: Optional[Blockchain]
        record_size = constants.net.HEADER_RECORD_SIZE
        child_old_id = self.get_id()
        parent_old_id = parent.get_id()
        # swap files
        # child takes parent's name
        # parent's new name will be something new (not child's old name)
        self.assert_headers_file_available(self.path())
        child_old_name = self.path()
        with open(self.path(), 'rb') as f:
            my_data = f.read()
        self.assert_headers_file_available(parent.path())
        assert forkpoint > parent.forkpoint, (f"forkpoint of parent chain ({parent.forkpoint}) "
                                              f"should be at lower height than children's ({forkpoint})")
        with open(parent.path(), 'rb') as f:
            f.seek((forkpoint - parent.forkpoint)*record_size)
            parent_data = f.read(parent_branch_size*record_size)
        self.write(parent_data, 0)
        parent.write(my_data, (forkpoint - parent.forkpoint)*record_size)
        # swap parameters
        self.parent, parent.parent = parent.parent, self  # type: Optional[Blockchain], Optional[Blockchain]
        self.forkpoint, parent.forkpoint = parent.forkpoint, self.forkpoint
        self._forkpoint_hash, parent._forkpoint_hash = parent._forkpoint_hash, hash_raw_header(unpad_header(parent_data[:record_size], forkpoint))
        self._prev_hash, parent._prev_hash = parent._prev_hash, self._prev_hash
        # parent's new name
        os.replace(child_old_name, parent.path())
        self.update_size()
        parent.update_size()
        # update pointers
        blockchains = self.bc_mgr.blockchains
        blockchains.pop(child_old_id, None)
        blockchains.pop(parent_old_id, None)
        blockchains[self.get_id()] = self
        blockchains[parent.get_id()] = parent
        return True

    def get_id(self) -> str:
        return self._forkpoint_hash

    def assert_headers_file_available(self, path: Path):
        if path.exists():
            return
        elif not self.bc_mgr.headers_dir.exists():
            raise FileNotFoundError('argentarium headers_dir does not exist. Was it deleted while running?')
        else:
            raise FileNotFoundError('Cannot find headers file but headers_dir is there. Should be at {}'.format(path))

    @with_lock
    def write(self, data: bytes, offset: int, truncate: bool = True, *, fsync: bool = True) -> None:
        filename = self.path()
        self.assert_headers_file_available(filename)
        with open(filename, 'rb+') as f:
            if truncate and offset != self._size * constants.net.HEADER_RECORD_SIZE:
                f.seek(offset)
                f.truncate()
            f.seek(offset)
            f.write(data)
            if fsync:
                f.flush()
                os.fsync(f.fileno())
        self.update_size()

    @with_lock
    def save_header(self, header: dict) -> None:
        delta = header.get('block_height') - self.forkpoint
        data = pad_header(serialize_header(header))
        # headers are only _appended_ to the end:
        assert delta == self.size(), (delta, self.size())
        assert len(data) == constants.net.HEADER_RECORD_SIZE
        # note: we don't fsync, to improve perf. losing headers at end of file is ok.
        self.write(data, delta*constants.net.HEADER_RECORD_SIZE, fsync=False)
        self.swap_with_parent()

    @with_lock
    def read_header(self, height: int) -> Optional[dict]:
        if height < 0:
            return
        if height < self.forkpoint:
            return self.parent.read_header(height)
        if height > self.height():
            return
        delta = height - self.forkpoint
        name = self.path()
        self.assert_headers_file_available(name)
        with open(name, 'rb') as f:
            f.seek(delta * constants.net.HEADER_RECORD_SIZE)
            h = f.read(constants.net.HEADER_RECORD_SIZE)
            if len(h) < constants.net.HEADER_RECORD_SIZE:
                raise Exception('Expected to read a full header. This was only {} bytes'.format(len(h)))
        if h == bytes(len(h)):
            return None
        return deserialize_header(unpad_header(h, height), height)

    def header_at_tip(self) -> Optional[dict]:
        """Return latest header."""
        height = self.height()
        return self.read_header(height)

    def is_tip_stale(self) -> bool:
        STALE_DELAY = 8 * 60 * 60  # in seconds
        header = self.header_at_tip()
        if not header:
            return True
        # note: We check the timestamp only in the latest header.
        #       The Bitcoin consensus has a lot of leeway here:
        #       - needs to be greater than the median of the timestamps of the past 11 blocks, and
        #       - up to at most 2 hours into the future compared to local clock
        #       so there is ~2 hours of leeway in either direction
        if header['timestamp'] + STALE_DELAY < time.time():
            return True
        return False

    def get_hash(self, height: int) -> str:
        def is_height_checkpoint():
            within_cp_range = height <= constants.net.max_checkpoint()
            at_chunk_boundary = (height+1) % CHUNK_SIZE == 0
            return within_cp_range and at_chunk_boundary

        if height == -1:
            return '0000000000000000000000000000000000000000000000000000000000000000'
        elif height == 0:
            return constants.net.GENESIS
        elif is_height_checkpoint():
            index = height // CHUNK_SIZE
            h, t = self.checkpoints[index]
            return h
        else:
            header = self.read_header(height)
            if header is None:
                raise MissingHeader(height)
            return hash_header(header)

    def get_target(self, index: int) -> int:
        # compute target from chunk x, used in chunk x+1
        if constants.net.CHECK_POW and constants.net.DIFFICULTY_RULE != "bitcoin":
            raise NotImplementedError("argentum has no target per group of 2016 (see argentum_expected_bits)")
        if not constants.net.CHECK_POW:
            return 0
        if index == -1:
            return MAX_TARGET
        if index < len(self.checkpoints):
            h, t = self.checkpoints[index]
            return t
        # new target
        first = self.read_header(index * CHUNK_SIZE)
        last = self.read_header((index+1) * CHUNK_SIZE - 1)
        if not first or not last:
            raise MissingHeader()
        bits = last.get('bits')
        target = self.bits_to_target(bits)
        nActualTimespan = last.get('timestamp') - first.get('timestamp')
        nTargetTimespan = 14 * 24 * 60 * 60
        nActualTimespan = max(nActualTimespan, nTargetTimespan // 4)
        nActualTimespan = min(nActualTimespan, nTargetTimespan * 4)
        new_target = min(MAX_TARGET, (target * nActualTimespan) // nTargetTimespan)
        # not any target can be represented in 32 bits:
        new_target = self.bits_to_target(self.target_to_bits(new_target))
        return new_target

    def argentum_expected_bits(self, header: dict, *, chunk_start: int = None, chunk_headers: Sequence[dict] = (),
                               cache: Dict[int, dict] = None) -> int:
        """The bits that argentum's node requires of `header` (src/pow.cpp GetNextWorkRequired, DigiShield).

        Headers below `header` come from this chain, and from chunk_headers for heights from chunk_start up (the chunk
        being checked is not stored yet). Raises MissingPowContext when a needed header is not stored, and its subclass
        argentumRuleMissing when this wallet has no rule for the height (mainnet below DigiShield: only without checkpoints).
        """
        net = constants.net
        p = net.DIGISHIELD
        limit = argpow.get_compact(p.pow_limit)
        height = header['block_height']
        at = self._argentum_reader(chunk_start, chunk_headers, cache)
        if height == 0 or net.DIFFICULTY_RULE == "easy":  # genesis; fEasyPow (regtest)
            return limit
        last_height = height - 1
        if p.allow_min_difficulty_blocks and header['timestamp'] > at(last_height)['timestamp'] + p.target_spacing * 2:
            return limit
        if last_height < p.start_height:
            raise argentumRuleMissing(height, "difficulty")
        first = last_height - p.n_algos * p.averaging_interval  # pindexFirst
        prev_algo = self._argentum_last_of_algo(at, last_height, argpow.algo_of(header['version']), p)
        if prev_algo is None or first < 0:
            return limit

        def mtp(top: int) -> int:
            return argpow.median_time_past([at(h)['timestamp'] for h in range(max(0, top - 10), top + 1)])
        return argpow.digishield_bits(p, last_height=last_height, mtp_last=mtp(last_height), mtp_first=mtp(first),
                                      prev_algo=prev_algo)

    def _argentum_reader(self, chunk_start: Optional[int], chunk_headers: Sequence[dict], cache: Optional[Dict[int, dict]]):
        """at(h): the header at h, from chunk_headers for heights from chunk_start up (the chunk being checked is not
        stored yet), else from this chain. Raises MissingPowContext when it is not stored."""
        if cache is None:
            cache = {}

        def at(h: int) -> dict:
            if chunk_start is not None and h >= chunk_start:
                return chunk_headers[h - chunk_start]
            if h not in cache:
                stored = self.read_header(h)
                if stored is None:
                    raise MissingPowContext(h)
                cache[h] = stored
            return cache[h]
        return at

    def argentum_check_rules(self, header: dict, *, chunk_start: int = None, chunk_headers: Sequence[dict] = (),
                             cache: Dict[int, dict] = None) -> None:
        """The header rules of argentum's node (src/validation.cpp) that need no hash: the algorithm field holds an
        assigned value (bad-algo-value), the block carries argentum's chain ID (bad-chain-id, part of the merge-mining
        check), and no more blocks in a row of one algorithm than allowed (algo-toomany, IsSequentialAlgoViolation:
        argentum's own rule, with nothing like it in Bitcoin). Run before the bits and any hash. Raises InvalidHeader,
        or MissingPowContext (a needed header is not stored).

        Like upstream Electrum, a light wallet that judges a header by checkpoint, link, difficulty and work and leaves
        Bitcoin's other header rules to full nodes, this wallet does not check the rules argentum shares with Bitcoin:
        time after the median of 11, time not too far ahead of the clock, and minimum version. A header that breaks one
        still needs real work to be taken.

        Not here either, because none can fail where the wallet checks (above the last checkpoint): bad-algo-for-height
        (argpow.algo_of returns one of the six, and all six are allowed below nVerusSwapHeight, which is not set) and
        early-auxpow-block (nStartAuxPow: mainnet 1,825,000, testnet and regtest 1)."""
        net = constants.net
        height = header['block_height']
        version = header['version']
        at = self._argentum_reader(chunk_start, chunk_headers, cache)
        value = version >> 9 & 7
        if height >= net.STRICT_ALGO_FIELD_HEIGHT and value not in argpow.ALGO_NAMES:  # bad-algo-value
            raise InvalidHeader(f"algorithm field holds no assigned value: {value}")
        if (height >= net.AUXPOW_STRICT_CHAIN_ID_HEIGHT and version != 1  # bad-chain-id; version 1 is legacy
                and auxpow.chain_id_of(version) != auxpow.strict_chain_id_field()):
            raise InvalidHeader(f"block does not carry our chain ID: {auxpow.chain_id_of(version):#x}")
        if net.SEQUENTIAL_ALGO and height > net.SEQUENTIAL_ALGO[0]:  # algo-toomany (IsSequentialAlgoViolation)
            start2, max1, max2 = net.SEQUENTIAL_ALGO[1:]
            max_count = max2 if height > start2 else max1
            algo = argpow.algo_of(version)
            count, h = 1, height - 1  # counts the block being checked
            while h >= 0 and count <= max_count and argpow.algo_of(at(h)['version']) == algo:
                count, h = count + 1, h - 1
            if count > max_count:
                raise InvalidHeader(f"more than {max_count} blocks in a row of one algorithm")

    @staticmethod
    def _argentum_last_of_algo(at, last_height: int, algo: int, p: 'argpow.DigiShieldParams'):
        """src/pow.cpp GetLastBlockIndexForAlgo: (height, bits) of the last block of `algo` at or below last_height.
        Where min-difficulty blocks are allowed, those (more than 2 x nTargetSpacing after their parent) are passed over.
        None only when the walk passes height 0; a header that is not stored raises MissingPowContext."""
        for h in range(last_height, -1, -1):
            block = at(h)
            if argpow.algo_of(block['version']) != algo:
                continue
            if (p.allow_min_difficulty_blocks and h > 0
                    and block['timestamp'] > at(h - 1)['timestamp'] + p.target_spacing * 2):
                continue
            return h, block['bits']
        return None

    @classmethod
    def bits_to_target(cls, bits: int) -> int:
        # arith_uint256::SetCompact in Bitcoin Core
        if not (0 <= bits < (1 << 32)):
            raise InvalidHeader(f"bits should be uint32. got {bits!r}")
        bitsN = (bits >> 24) & 0xff
        bitsBase = bits & 0x7fffff
        if bitsN <= 3:
            target = bitsBase >> (8 * (3-bitsN))
        else:
            target = bitsBase << (8 * (bitsN-3))
        if target != 0 and bits & 0x800000 != 0:
            # Bit number 24 (0x800000) represents the sign of N
            raise InvalidHeader("target cannot be negative")
        if (target != 0 and
                (bitsN > 34 or
                 (bitsN > 33 and bitsBase > 0xff) or
                 (bitsN > 32 and bitsBase > 0xffff))):
            raise InvalidHeader("target has overflown")
        return target

    @classmethod
    def target_to_bits(cls, target: int) -> int:
        # arith_uint256::GetCompact in Bitcoin Core
        # see https://github.com/bitcoin/bitcoin/blob/7fcf53f7b4524572d1d0c9a5fdc388e87eb02416/src/arith_uint256.cpp#L223
        c = target.to_bytes(length=32, byteorder='big')
        bitsN = len(c)
        while bitsN > 0 and c[0] == 0:
            c = c[1:]
            bitsN -= 1
            if len(c) < 3:
                c += b'\x00'
        bitsBase = int.from_bytes(c[:3], byteorder='big')
        if bitsBase >= 0x800000:
            bitsN += 1
            bitsBase >>= 8
        return bitsN << 24 | bitsBase

    def chainwork_of_header_at_height(self, height: int) -> int:
        """work done by single header at given height"""
        chunk_idx = height // CHUNK_SIZE - 1
        target = self.get_target(chunk_idx)
        work = ((2 ** 256 - target - 1) // (target + 1)) + 1
        return work

    @with_lock
    def get_chainwork(self, height=None) -> int:
        if height is None:
            height = max(0, self.height())
        if not constants.net.CHECK_POW:
            # On testnet/regtest, difficulty works somewhat different.
            # It's out of scope to properly implement that; use chain length instead.
            return height
        if constants.net.DIFFICULTY_RULE != "bitcoin":
            return self._argentum_chainwork(height)
        last_retarget = height // CHUNK_SIZE * CHUNK_SIZE - 1
        cached_height = last_retarget
        while _CHAINWORK_CACHE.get(self.get_hash(cached_height)) is None:
            if cached_height <= -1:
                break
            cached_height -= CHUNK_SIZE
        assert cached_height >= -1, cached_height
        running_total = _CHAINWORK_CACHE[self.get_hash(cached_height)]
        while cached_height < last_retarget:
            cached_height += CHUNK_SIZE
            work_in_single_header = self.chainwork_of_header_at_height(cached_height)
            work_in_chunk = CHUNK_SIZE * work_in_single_header
            running_total += work_in_chunk
            _CHAINWORK_CACHE[self.get_hash(cached_height)] = running_total
        cached_height += CHUNK_SIZE
        work_in_single_header = self.chainwork_of_header_at_height(cached_height)
        work_in_last_partial_chunk = (height % CHUNK_SIZE + 1) * work_in_single_header
        return running_total + work_in_last_partial_chunk

    def _argentum_chainwork(self, height: int) -> int:
        """argentum's chain work (GetBlockProof, from nBIP146Height: chain_work_of_block), added up from the block after
        the last checkpoint to `height`. Every chain holds the same blocks up to the checkpoint, so this orders chains
        as the node's totals from genesis do. Running totals are kept at the end of each group of 2016, by block hash.
        Raises MissingPowContext when a header that a block's work reads (up to 100 below it) is not stored, and
        argentumRuleMissing below nBIP146Height (only without checkpoints)."""
        net = constants.net
        cp = net.max_checkpoint()
        if height <= cp:
            return 0
        if cp + 1 < net.DIGISHIELD.start_height:  # nBIP146Height; below it other tiers apply, not built here
            raise argentumRuleMissing(cp + 1, "chain work")
        at = self._argentum_reader(None, (), {})
        end, ends = height - (height + 1) % CHUNK_SIZE, []  # the last end of a group at or below height
        base, total = cp, 0
        while end > cp:
            known = _ARGENTUM_CHAINWORK_CACHE.get(self.get_hash(end))
            if known is not None:
                base, total = end, known
                break
            ends.append(end)
            end -= CHUNK_SIZE
        for end in reversed(ends):
            total += self._argentum_work_between(at, base + 1, end)
            _ARGENTUM_CHAINWORK_CACHE[self.get_hash(end)] = total
            base = end
        if base < height:  # not at a group end: add the blocks after it
            total += self._argentum_work_between(at, base + 1, height)
        return total

    @staticmethod
    def _argentum_work_between(at, first: int, last: int) -> int:
        """The sum of chain_work_of_block for heights first to last; at(h) reads the headers."""
        window = collections.deque(maxlen=argpow.PREV_WORK_DECAY_BLOCKS + 1)  # newest first
        for h in range(max(0, first - argpow.PREV_WORK_DECAY_BLOCKS), first):
            window.appendleft((argpow.algo_of(at(h)['version']), at(h)['bits']))
        total = 0
        for h in range(first, last + 1):
            header = at(h)
            window.appendleft((argpow.algo_of(header['version']), header['bits']))
            total += argpow.chain_work_of_block(list(window))
        return total

    def can_connect(self, header: Optional[dict], *, check_height: bool = True, check_work: bool = True) -> bool:
        """On argentum, MissingPowContext is raised, not False: the header may be fine, it cannot be judged yet."""
        if header is None:
            return False
        height = header['block_height']
        if check_height and self.height() != height - 1:
            return False
        if height == 0:
            return hash_header(header) == constants.net.GENESIS
        try:
            prev_hash = self.get_hash(height - 1)
        except Exception:
            return False
        if prev_hash != header.get('prev_block_hash'):
            return False
        target = bits = None
        if constants.net.DIFFICULTY_RULE != "bitcoin":
            if constants.net.CHECK_POW and height > constants.net.max_checkpoint():
                try:  # MissingPowContext goes up: cannot tell yet
                    self.argentum_check_rules(header)
                    bits = self.argentum_expected_bits(header)
                except InvalidHeader:
                    return False
        else:
            try:
                target = self.get_target(height // CHUNK_SIZE - 1)
            except MissingHeader:
                return False
        try:
            self.verify_header(header, prev_hash, target, argentum_bits=bits, check_work=check_work)
        except argpow.ArgpowLibraryMissing:
            raise  # cannot tell: not a reason to refuse the header
        except BaseException as e:
            return False
        return True

    def connect_chunk(self, idx: int, data: bytes, *, proofs: Mapping[int, bytes] = None) -> bool:
        """proofs: merge-mining proofs by height, as they came from the server (the headers are stored without them)."""
        assert idx >= 0, idx
        try:
            self.verify_chunk(idx, data, proofs)
            self.save_chunk(idx, data)
            return True
        except (MissingPowContext, argpow.ArgpowLibraryMissing):
            raise  # cannot tell (yet): not a reason to refuse the chunk
        except BaseException as e:
            self.logger.info(f'verify_chunk idx {idx} failed: {repr(e)}')
            return False

    def get_checkpoints(self):
        # for each chunk, store the hash of the last block and the target after the chunk
        cp = []
        n = self.height() // CHUNK_SIZE
        for index in range(n):
            h = self.get_hash((index+1) * CHUNK_SIZE -1)
            # argentum's list stores no target (a difficulty for each algorithm and block): 0, as checkpoints.json
            target = 0 if constants.net.DIFFICULTY_RULE != "bitcoin" else self.get_target(index)
            cp.append((h, target))
        return cp
