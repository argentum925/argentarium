# -*- coding: utf-8 -*-
#
# Electrum - lightweight Bitcoin client
# Copyright (C) 2018 The Electrum developers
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

import copy
import os
import json
from typing import Sequence, Tuple, Mapping, Type, List, Optional

from .argpow import DigiShieldParams

from .lntransport import LNPeerAddr
from .util import inv_dict, all_subclasses, classproperty
from . import bitcoin, is_local


def read_json(filename, default=None):
    path = os.path.join(os.path.dirname(__file__), filename)
    try:
        with open(path, 'r') as f:
            r = json.loads(f.read())
    except Exception:
        if default is None:
            # Sometimes it's better to hard-fail: the file might be missing
            # due to a packaging issue, which might otherwise go unnoticed.
            raise
        r = default
    return r


def create_fallback_node_list(fallback_nodes_dict: dict[str, dict]) -> List[LNPeerAddr]:
    """Take a json dict of fallback nodes like: k:node_id, v:{k:'host', k:'port'} and return LNPeerAddr list"""
    fallback_nodes = []
    for node_id, address in fallback_nodes_dict.items():
        fallback_nodes.append(
            LNPeerAddr(host=address['host'], port=int(address['port']), pubkey=bytes.fromhex(node_id)))
    return fallback_nodes


GIT_REPO_URL = "https://github.com/argentum925/argentarium"
GIT_REPO_ISSUES_URL = "https://github.com/argentum925/argentarium/issues"
RELEASE_NOTES_URL = "https://raw.githubusercontent.com/argentum925/argentarium/refs/heads/master/RELEASE-NOTES"
BIP39_WALLET_FORMATS = read_json('bip39_wallet_formats.json')


class AbstractNet:

    NET_NAME: str
    TESTNET: bool
    WIF_PREFIX: int
    ADDRTYPE_P2PKH: int
    ADDRTYPE_P2SH: int
    SEGWIT_HRP: str
    BOLT11_HRP: str
    GENESIS: str
    BLOCK_HEIGHT_FIRST_LIGHTNING_CHANNELS: int = 0
    BIP44_COIN_TYPE: int
    LN_REALM_BYTE: int
    DEFAULT_PORTS: Mapping[str, str]
    LN_DNS_SEEDS: Sequence[str]
    XPRV_HEADERS: Mapping[str, int]
    XPRV_HEADERS_INV: Mapping[int, str]
    XPUB_HEADERS: Mapping[str, int]
    XPUB_HEADERS_INV: Mapping[int, str]
    # argentum fork: per-network feature switches.
    CHECK_POW: bool = True  # verify difficulty and work of headers (Bitcoin's, or argentum's: DIFFICULTY_RULE)
    SEGWIT_ENABLED: bool = True  # chain accepts witness outputs (bech32 addresses, segwit seeds)
    LIGHTNING_ENABLED: bool = True  # False: the wallet has no Lightning, whatever SEGWIT_ENABLED says
    HAS_FIAT_RATES: bool = True  # exchange-rate providers in exchange_rate.py quote this coin
    AUXPOW: bool = False  # merge-mined: servers may append auxpow data to headers
    KNOWN_BLOCK_HASHES: Mapping[int, str] = {}  # height -> hash; a header that differs is refused
    EQUIHASH_START_HEIGHT: Optional[int] = None  # first block that may have a 241-byte Equihash header
    DIFFICULTY_RULE: str = "bitcoin"  # "bitcoin" (2016-block retarget), "digishield" or "easy" (argentum; DIGISHIELD)
    DIGISHIELD: Optional[DigiShieldParams] = None  # argentum's difficulty values
    AUXPOW_STRICT_CHAIN_ID_HEIGHT: int = 0x7FFFFFFF  # nStrictChainIdHeight: from it a proof's parent may not carry our ID
    AUXPOW_CHAIN_ID: int = 0  # nAuxpowChainId; blocks carry it with the BIP9 top bit folded in (auxpow.strict_chain_id_field)
    STRICT_ALGO_FIELD_HEIGHT: int = 0x7FFFFFFF  # nStrictAlgoFieldHeight: from it algorithm values 6 and 7 are refused
    # nBlockSequentialAlgoRuleStart1, RuleStart2, MaxCount1, MaxCount2: blocks in a row of one algorithm. None: no limit
    SEQUENTIAL_ALGO: Optional[Tuple[int, int, int, int]] = None
    HEADER_RECORD_SIZE: int = 80  # bytes per header in the headers file. Changing it makes old files unreadable.
    COIN_LIMIT: int = 21_000_000  # in whole coins
    BIP21_URI_SCHEME: str = "bitcoin"
    OPENALIAS_PREFIX: str = "btc"
    MESSAGE_PREFIX: bytes = b"Bitcoin Signed Message:\n"
    UPDATE_CHECK_URL: Optional[str] = "https://electrum.org/version"

    # Fee rates in sat/kvB. They must fit the relay rules of the network's nodes.
    FEERATE_DEFAULT_RELAY: int = 1000  # conservative "min relay fee"
    FEERATE_MAX_RELAY: int = 50000  # upper bound for the min relay fee that a server tells us
    FEERATE_FALLBACK_STATIC_FEE: int = 150000
    FEERATE_STATIC_VALUES: Sequence[int] = (
        1000, 2000, 5000, 10000, 20000, 30000, 50000, 70000, 100000, 150000, 200000, 300000)
    FEERATE_WARNING_HIGH_FEE: int = 600000
    FEERATE_MAX_DYNAMIC: int = 1500000
    FLAT_FEERATE: Optional[int] = None  # if set, the one fee rate that the wallet uses; it asks for no estimates
    RBF_ENABLED: bool = True  # False: nodes refuse every tx that conflicts with one in the mempool
    DUST_LIMIT_P2PKH: int = 546

    REFUSED_PLUGINS: Sequence[str] = ()
    HARDWARE_WALLETS_ENABLED: bool = True  # False: the wizard does not offer them

    @classmethod
    def max_checkpoint(cls) -> int:
        return max(0, len(cls.CHECKPOINTS) * 2016 - 1)

    @classmethod
    def rev_genesis_bytes(cls) -> bytes:
        return bytes.fromhex(cls.GENESIS)[::-1]

    @classmethod
    def set_as_network(cls) -> None:
        global net
        net = cls

    _cached_default_servers = None
    @classproperty
    def DEFAULT_SERVERS(cls) -> Mapping[str, Mapping[str, str]]:
        if cls._cached_default_servers is None:
            default_file = {} if cls.TESTNET else None  # for mainnet we hard-fail if the file is missing.
            d = read_json(os.path.join('chains', cls.NET_NAME, 'servers.json'), default_file)
            # sanity check
            for k, v in d.items():
                assert isinstance(v, dict), f'value for {k} not a dict in servers.json'
                assert all(isinstance(v2, str) for v2 in v.values()), f'non-str values for key {k} in servers.json'
            cls._cached_default_servers = d
        return copy.deepcopy(cls._cached_default_servers)

    _cached_fallback_lnnodes = None
    @classproperty
    def FALLBACK_LN_NODES(cls) -> Sequence[LNPeerAddr]:
        if cls._cached_fallback_lnnodes is None:
            default_file = {} if cls.TESTNET else None  # for mainnet we hard-fail if the file is missing.
            d = read_json(os.path.join('chains', cls.NET_NAME, 'fallback_lnnodes.json'), default_file)
            cls._cached_fallback_lnnodes = create_fallback_node_list(d)
        return cls._cached_fallback_lnnodes

    _cached_checkpoints = None
    @classproperty
    def CHECKPOINTS(cls) -> Sequence[Tuple[str, int]]:
        if cls._cached_checkpoints is None:
            default_file = [] if cls.TESTNET else None  # for mainnet we hard-fail if the file is missing.
            cls._cached_checkpoints = read_json(os.path.join('chains', cls.NET_NAME, 'checkpoints.json'), default_file)
        return cls._cached_checkpoints

    @classmethod
    def datadir_subdir(cls) -> Optional[str]:
        """The name of the folder in the filesystem.
        None means top-level, used by mainnet.
        """
        return cls.NET_NAME

    @classmethod
    def cli_flag(cls) -> str:
        """as used in e.g. `$ run_argentarium --testnet4`"""
        return cls.NET_NAME

    @classmethod
    def config_key(cls) -> str:
        """as used for SimpleConfig.get()"""
        return cls.NET_NAME


class BitcoinMainnet(AbstractNet):
    # Kept for the tests with Bitcoin data. argentum is the default network (see argentumMainnet).

    NET_NAME = "mainnet"
    TESTNET = False
    WIF_PREFIX = 0x80
    ADDRTYPE_P2PKH = 0
    ADDRTYPE_P2SH = 5
    SEGWIT_HRP = "bc"
    BOLT11_HRP = SEGWIT_HRP
    GENESIS = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
    DEFAULT_PORTS = {'t': '50001', 's': '50002'}
    BLOCK_HEIGHT_FIRST_LIGHTNING_CHANNELS = 497000

    XPRV_HEADERS = {
        'standard':    0x0488ade4,  # xprv
        'p2wpkh-p2sh': 0x049d7878,  # yprv
        'p2wsh-p2sh':  0x0295b005,  # Yprv
        'p2wpkh':      0x04b2430c,  # zprv
        'p2wsh':       0x02aa7a99,  # Zprv
    }
    XPRV_HEADERS_INV = inv_dict(XPRV_HEADERS)
    XPUB_HEADERS = {
        'standard':    0x0488b21e,  # xpub
        'p2wpkh-p2sh': 0x049d7cb2,  # ypub
        'p2wsh-p2sh':  0x0295b43f,  # Ypub
        'p2wpkh':      0x04b24746,  # zpub
        'p2wsh':       0x02aa7ed3,  # Zpub
    }
    XPUB_HEADERS_INV = inv_dict(XPUB_HEADERS)
    BIP44_COIN_TYPE = 0
    LN_REALM_BYTE = 0
    LN_DNS_SEEDS = [
        'nodes.lightning.directory.',
        'lseed.bitcoinstats.com.',
        'lseed.darosior.ninja',
    ]

    @classmethod
    def datadir_subdir(cls):
        return "bitcoin"


class BitcoinTestnet(AbstractNet):

    NET_NAME = "testnet"
    TESTNET = True
    CHECK_POW = False
    WIF_PREFIX = 0xef
    ADDRTYPE_P2PKH = 111
    ADDRTYPE_P2SH = 196
    SEGWIT_HRP = "tb"
    BOLT11_HRP = SEGWIT_HRP
    GENESIS = "000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943"
    DEFAULT_PORTS = {'t': '51001', 's': '51002'}

    XPRV_HEADERS = {
        'standard':    0x04358394,  # tprv
        'p2wpkh-p2sh': 0x044a4e28,  # uprv
        'p2wsh-p2sh':  0x024285b5,  # Uprv
        'p2wpkh':      0x045f18bc,  # vprv
        'p2wsh':       0x02575048,  # Vprv
    }
    XPRV_HEADERS_INV = inv_dict(XPRV_HEADERS)
    XPUB_HEADERS = {
        'standard':    0x043587cf,  # tpub
        'p2wpkh-p2sh': 0x044a5262,  # upub
        'p2wsh-p2sh':  0x024289ef,  # Upub
        'p2wpkh':      0x045f1cf6,  # vpub
        'p2wsh':       0x02575483,  # Vpub
    }
    XPUB_HEADERS_INV = inv_dict(XPUB_HEADERS)
    BIP44_COIN_TYPE = 1
    LN_REALM_BYTE = 1
    LN_DNS_SEEDS = [  # TODO investigate this again
        #'test.nodes.lightning.directory.',  # times out.
        #'lseed.bitcoinstats.com.',  # ignores REALM byte and returns mainnet peers...
    ]


class BitcoinTestnet4(BitcoinTestnet):

    NET_NAME = "testnet4"
    GENESIS = "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043"
    LN_DNS_SEEDS = []


class BitcoinRegtest(BitcoinTestnet):

    NET_NAME = "regtest"
    SEGWIT_HRP = "bcrt"
    BOLT11_HRP = SEGWIT_HRP
    GENESIS = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
    LN_DNS_SEEDS = []


class BitcoinSimnet(BitcoinTestnet):

    NET_NAME = "simnet"
    WIF_PREFIX = 0x64
    ADDRTYPE_P2PKH = 0x3f
    ADDRTYPE_P2SH = 0x7b
    SEGWIT_HRP = "sb"
    BOLT11_HRP = SEGWIT_HRP
    GENESIS = "683e86bd5c6d110d91b94b97137ba6bfe02dbbdb8e3dff722a669b5d69d77af6"
    LN_DNS_SEEDS = []


class BitcoinSignet(BitcoinTestnet):

    NET_NAME = "signet"
    BOLT11_HRP = "tbs"
    GENESIS = "00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6"
    LN_DNS_SEEDS = []


class BitcoinMutinynet(BitcoinTestnet):

    NET_NAME = "mutinynet"
    BOLT11_HRP = "tbs"
    GENESIS = "00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6"
    LN_DNS_SEEDS = []


class argentumMainnet(AbstractNet):
    """argentum (ARG). Values from argentum 5.26.2, src/kernel/chainparams.cpp and src/policy/policy.h.

    argentum is multi-algo (SHA256d, Scrypt, Lyra2REv2, Groestl, Argon2d, Yescrypt) with
    Namecoin-style merged mining. The block hash is always SHA256d of the 80-byte header,
    but difficulty is per algorithm, so headers are checked for linkage and against
    KNOWN_BLOCK_HASHES only, not for proof of work.
    SegWit is not active yet. Until it is, anyone can spend the coins of a SegWit address,
    so none may be created or paid to. Lightning is switched off for good, also with SegWit.
    """

    NET_NAME = "argentum"
    TESTNET = False
    CHECK_POW = True  # argentum's difficulty, header rules, work, merge-mining proofs and chain work
    SEGWIT_ENABLED = False
    LIGHTNING_ENABLED = False
    HAS_FIAT_RATES = False
    AUXPOW = True
    # argentum plans an algorithm swap that brings Equihash (nVerusSwapHeight). It is not scheduled. Until then
    # algorithm value 7 means scrypt. The headers file has room for the longer headers from the start.
    EQUIHASH_START_HEIGHT = None
    HEADER_RECORD_SIZE = 241
    DIFFICULTY_RULE = "digishield"
    DIGISHIELD = DigiShieldParams(pow_limit=(1 << 256) - 1 >> 20, max_adjust_up=12, max_adjust_down=22,
                                  local_adjustment=12, cap_easier_steps_at_pow_limit=False, start_height=2_977_000)
    AUXPOW_STRICT_CHAIN_ID_HEIGHT = 7_650_000
    AUXPOW_CHAIN_ID = 0x004A3
    STRICT_ALGO_FIELD_HEIGHT = 7_650_000
    SEQUENTIAL_ALGO = (1_930_000, 2_032_000, 3, 6)
    COIN_LIMIT = 47_000_000
    BIP21_URI_SCHEME = "argentum"
    OPENALIAS_PREFIX = "arg"  # never "btc": a Bitcoin P2SH address is also a valid address here
    MESSAGE_PREFIX = b"Argentum Signed Message:\n"
    UPDATE_CHECK_URL = "https://raw.githubusercontent.com/argentum925/argentarium/refs/heads/master/version"
    WIF_PREFIX = 0x97  # 151
    ADDRTYPE_P2PKH = 23  # addresses start with "A"
    ADDRTYPE_P2SH = 5
    SEGWIT_HRP = "ag"
    BOLT11_HRP = SEGWIT_HRP
    GENESIS = "88c667bc63167685e4e4da058fffdfe8e007e5abffd6855de52ad59df7bb0bb2"
    DEFAULT_PORTS = {'t': '50001', 's': '50002'}
    XPRV_HEADERS = BitcoinMainnet.XPRV_HEADERS
    XPRV_HEADERS_INV = BitcoinMainnet.XPRV_HEADERS_INV
    XPUB_HEADERS = BitcoinMainnet.XPUB_HEADERS
    XPUB_HEADERS_INV = BitcoinMainnet.XPUB_HEADERS_INV
    BIP44_COIN_TYPE = 45
    LN_REALM_BYTE = 0
    LN_DNS_SEEDS = []

    # Nodes relay nothing below 200 sat/vB and no output below 182,000 sat (argentum policy.h).
    # Blocks have room for all transactions, so there is no fee market: everyone pays the minimum.
    FLAT_FEERATE = 200_000
    FEERATE_DEFAULT_RELAY = FLAT_FEERATE
    FEERATE_MAX_RELAY = FLAT_FEERATE
    FEERATE_FALLBACK_STATIC_FEE = FLAT_FEERATE
    FEERATE_STATIC_VALUES = (FLAT_FEERATE,)
    FEERATE_WARNING_HIGH_FEE = 2_000_000
    RBF_ENABLED = False  # first seen is final (argentum doc/policy/mempool-replacements.md)
    DUST_LIMIT_P2PKH = 182_000

    HARDWARE_WALLETS_ENABLED = False
    REFUSED_PLUGINS = (
        # hardware wallets: the plugins ask the device for Bitcoin addresses and signatures
        "bitbox02", "coldcard", "jade", "keepkey", "ledger", "trezor",
        # these need a service that exists for Bitcoin only, or Lightning
        "labels", "nwc", "swapserver", "timelock_recovery", "trustedcoin",
    )

    KNOWN_BLOCK_HASHES = {
        0: "88c667bc63167685e4e4da058fffdfe8e007e5abffd6855de52ad59df7bb0bb2",
        1: "df0a20b6609b206448778428648f42a592dea10884a3fca1ce3a4c2ce12caf2f",
        2: "a10fd82c25b5ddcbcb9077cf9a70b47502a449663655a5d9cec09c19556c6d43",
        50_000: "a8b62a4dd6c8aa28e2bf68c521e01da0638214f2def124a551f1a90df8402b6d",
        124_415: "6d5a842bea984df8088f910d27f81af72ccfeef2bde21e100db036a51e17d6f8",
        224_414: "2df7b26aea2376760533552baa54a61044d13f2c6f44ff017e855e9593aa0216",
        624_415: "4651a604984d4494d09d1bb8c9f1c951e9bb214b5c930af4d0ad0bff7c513057",
        824_404: "91456228171e75954e44e44b740ba075d179c11c31fc0d403843a582316a9e21",
        1_024_406: "f70a1dbf9c54f114690dfc7d6ac03366034e2c7a4dcd4fb71cf25f079c46c859",
        1_224_406: "a55d78df58fca4aec78e658614f004c2ad5930779e512447a0d96c5bb427cbe7",
        1_424_405: "820d255f359325f8c1792d776bef999bc8c54ab2cfb0d9f0b5d2281b759bccb3",
        1_624_406: "e58f3416b69542699b3e9662ea0a36318166753080b49e06e8b0a884efcb581b",
        1_826_401: "37c0d97ef3e0a24753b3e0eebe93588ad21b302f66c78b1046cbadeedd52c196",
        1_924_401: "2267dd4753f9e8fa088cdc4d257355b0a118ccd43a2f366c68de1aa260c4ba22",
        1_934_707: "e4527742cb236f24b355156213775e44da0e728ea453fae712fa672b18ce5f84",
        2_050_260: "bc55838e026131fab334f1c87de9fea3218d076f4de03dc19f94d4f12da7d6c1",
        2_365_716: "947827b4599512a675fc3789ac8778b3187277705ffda7b6e3cf6adaa31dac10",
        2_387_838: "00000000000000254214c9f9fbdd39c07072b43df52f35a910509f4c5406c272",
        2_400_814: "6b5b226b0f896a286c0768f51c128fa4d9be6bb985c264b19ecb180e8b81e4b4",
        2_855_151: "43964064d8605d2bb89972f07919dc5b1a00457b3919eb6010003c8d0b242c93",
        3_056_860: "5c05ff869078b2e545f0d927307b0ba3f20b0aaaebdb4eb19f37e1e6f94b74c2",
        3_500_000: "20c0780bb4ec852aa4f966f12d3ac817d69abe087652a1307f19596e582b027e",
        4_000_000: "16540477f62cf29e5ea02edf6d90a9e3931e6f25064da2259afeebfea54d33b2",
        4_500_000: "17260f10b53942b6a31871ed3999a6e1ffa32a89a45a55f1954d0ee171b384ea",
        5_000_000: "55282d1805fc054b57b1072e0e5a332b55177a0de573e36b6e17f67913f4a853",
        5_500_000: "3afc0c4da7acde9fa3676f113cbb6cad83cda11db34785068c26172f1216cf1c",
        6_000_000: "067380d61048cf1f951a9772509c8def31598be46070f990fae3fd44ff1b0274",
        6_500_000: "4ed97ff85b8d3240c5f72473e066338aa469b8decb753aed63ad14319e877e0b",
        7_000_000: "03f3d9df99bfecae16ca89d6741c106c6116636bb7fc21966ade1651eaf4738e",
        7_200_000: "bf2da02731f24cf7010e74fcfa003d3fa81acfdfecba9bb1d3a08db416061bd9",
        7_450_000: "39eb6751a1eabc9c9a125e1653d108a7f622eb45d7506dbd842d139e00985ef0",
    }

    @classmethod
    def datadir_subdir(cls):
        return None


class argentumTestnet(argentumMainnet):

    NET_NAME = "argtestnet"
    _cached_default_servers = _cached_fallback_lnnodes = _cached_checkpoints = None  # not those of the parent class
    TESTNET = True
    CHECK_POW = False  # off on testnet; set here, since it would inherit mainnet's True. Regtest inherits this
    KNOWN_BLOCK_HASHES = {}
    WIF_PREFIX = 0xef  # 239
    DIGISHIELD = DigiShieldParams(pow_limit=(1 << 256) - 1 >> 16, max_adjust_up=12, max_adjust_down=22,
                                  local_adjustment=12, cap_easier_steps_at_pow_limit=True, start_height=0,
                                  allow_min_difficulty_blocks=True)
    AUXPOW_STRICT_CHAIN_ID_HEIGHT = 0
    STRICT_ALGO_FIELD_HEIGHT = 0
    SEQUENTIAL_ALGO = (0, 1, 3, 6)
    ADDRTYPE_P2PKH = 88
    ADDRTYPE_P2SH = 188
    SEGWIT_HRP = "tag"
    BOLT11_HRP = SEGWIT_HRP
    GENESIS = "4d1ea00598e6ba14db96ca9f26327f2894f68bb78916b1396ce9ae6528727563"
    DEFAULT_PORTS = {'t': '51001', 's': '51002'}
    XPRV_HEADERS = BitcoinTestnet.XPRV_HEADERS
    XPRV_HEADERS_INV = BitcoinTestnet.XPRV_HEADERS_INV
    XPUB_HEADERS = BitcoinTestnet.XPUB_HEADERS
    XPUB_HEADERS_INV = BitcoinTestnet.XPUB_HEADERS_INV
    BIP44_COIN_TYPE = 1

    @classmethod
    def datadir_subdir(cls):
        return cls.NET_NAME


class argentumRegtest(argentumTestnet):
    # SegWit is always active on regtest, but the wallet is tested there the way it runs on mainnet.

    NET_NAME = "argregtest"
    _cached_default_servers = _cached_fallback_lnnodes = _cached_checkpoints = None  # not those of the parent class
    # argentum's regtest sets fEasyPow: every block has powLimit, no retarget. Only pow_limit is read.
    DIFFICULTY_RULE = "easy"
    DIGISHIELD = DigiShieldParams(pow_limit=(1 << 256) - 1 >> 1, max_adjust_up=12, max_adjust_down=4, local_adjustment=4,
                                  cap_easier_steps_at_pow_limit=False, start_height=0, allow_min_difficulty_blocks=True)
    AUXPOW_STRICT_CHAIN_ID_HEIGHT = 0x7FFFFFFF  # parked on argentum's regtest
    AUXPOW_CHAIN_ID = 0x005A
    STRICT_ALGO_FIELD_HEIGHT = 0x7FFFFFFF  # parked on argentum's regtest
    # the node skips the rule on regtest (MineBlocksOnDemand) unless -enforcesequentialalgo is given
    SEQUENTIAL_ALGO = None
    ADDRTYPE_P2PKH = 111
    ADDRTYPE_P2SH = 196
    SEGWIT_HRP = "agrt"
    BOLT11_HRP = SEGWIT_HRP
    GENESIS = "0e51ba8552318cdffbe48534d0687ecab069015e1cf2579b2b46f273f60aa882"


NETS_LIST = tuple(all_subclasses(AbstractNet))  # type: Sequence[Type[AbstractNet]]
NETS_LIST = tuple(sorted(NETS_LIST, key=lambda x: x.NET_NAME))

assert len(NETS_LIST) == len(set([chain.NET_NAME for chain in NETS_LIST])), "NET_NAME must be unique for each concrete AbstractNet"
assert len(NETS_LIST) == len(set([chain.datadir_subdir() for chain in NETS_LIST])), "datadir must be unique for each concrete AbstractNet"
assert len(NETS_LIST) == len(set([chain.cli_flag() for chain in NETS_LIST])), "cli_flag must be unique for each concrete AbstractNet"
assert len(NETS_LIST) == len(set([chain.config_key() for chain in NETS_LIST])), "config_key must be unique for each concrete AbstractNet"


def nets_to_choose() -> Sequence[Type[AbstractNet]]:
    """argentum: the networks a user can choose. Only a run from the source has the Bitcoin networks, for the tests with Bitcoin data."""
    return NETS_LIST if is_local else tuple(chain for chain in NETS_LIST if issubclass(chain, argentumMainnet))


# don't import net directly, import the module instead (so that net is singleton)
net = argentumMainnet  # type: Type[AbstractNet]
