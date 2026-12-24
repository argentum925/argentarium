import ast
import argparse
import asyncio
import base64
import collections
import dataclasses
import importlib.metadata
import importlib.util
import json
import logging
import filecmp
import hashlib
import html
import pathlib
import shutil
import tempfile
import os
import re
import struct
import subprocess
import time
import unittest
import urllib.parse
import sys
from types import SimpleNamespace
from typing import Optional, Tuple
from unittest import mock

import aiohttp
import aiohttp.web
import aiorpcx
from aiorpcx.session import ExcessiveSessionCostError
import dns.rrset
import electrum_ecc as ecc

from electrum import argpow, auxpow, bip21, bip32, bitcoin, blockchain, constants, fee_policy, i18n, interface, invoices, keystore, mnemonic, segwit_addr, util, verifier, version
from electrum._vendor.distutils.version import StrictVersion
from electrum.base_crash_reporter import BaseCrashReporter
from electrum.bip39_recovery import account_discovery
from electrum.bitcoin import COIN
from electrum.blockchain import Blockchain, BlockchainManager, InvalidHeader, deserialize_header, hash_header, \
    hash_raw_header, pad_header
from electrum.crypto import sha256d
from electrum.commands import Commands, get_parser, get_simple_parser
from electrum.fee_policy import FeePolicy
from electrum.interface import _to_basic_header, ChainResolutionMode, GracefulDisconnect, Interface, PaddedRSTransport, PREFERRED_NETWORK_PROTOCOL, RequestCorrupted, ServerAddr
from electrum.network import filter_version, is_valid_host, is_valid_port, Network, pick_random_server
from electrum.simple_config import SimpleConfig
from electrum.synchronizer import Notifier
from electrum.version import ELECTRUM_VERSION
from electrum.transaction import BCDataStream, PartialTransaction, PartialTxOutput, SerializationError, Transaction, TxInput, TxOutpoint, TxOutput, parse_output, script_GetOp
from electrum.address_synchronizer import AddressSynchronizer, TX_HEIGHT_UNCONFIRMED
from electrum.contacts import Contacts
from electrum.payment_identifier import PaymentIdentifier, PaymentIdentifierType
from electrum.plugin import Plugins
from electrum.util import TxMinedInfo, UserFacingException
from electrum.wallet import CannotBumpFee, CannotDoubleSpendTx, restore_wallet_from_text, sweep, Wallet
from electrum.wallet_db import WalletDB
from electrum.wizard import NewWalletWizard, ServerConnectWizard

from . import ElectrumTestCase, test_network, test_wizard
from .toyserver.toynetwork import ToyNetwork
from .toyserver.toyserver import ToyServer, ToyServerSession

# The window tests start Qt in this process. Without a screen, Qt would stop the whole process.
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

GENESIS_HEADER = bytes.fromhex(
    "0100000000000000000000000000000000000000000000000000000000000000"
    "00000000533dd487291ca9e65ac779726dfd7e3de1471bfb6112e6d428ebd390"
    "41afe4c710559c51f0ff0f1eac19c300")

# Mainnet block 7,450,054: merge-mined, sha256d, with its proof, as a node serves it
AUXPOW_HEADER = bytes.fromhex(
    "0403a324790b81aa17357c22b53fe19e473a2e31ed4b77f6a553d884ca1db5df2f2b37df279260abce47d34198b6313d7f1c6906930c15cf"
    "61c4c98095fd332bd982a484d2e60b6b407c0819000000000200000001000000000000000000000000000000000000000000000000000000"
    "0000000000ffffffff49033ba944040be70b6b088100001dbc4e706ed5ce8901067969696d7000fabe6d6dee5580a5445e1c5caaa854754d"
    "17a0c54ab4ca2d986cdc0fe6dc5c2e084976d100400000000000000000000001806e8774010000001976a9146150b1c53f9648ad7309e889"
    "cbd73c555f712b3388ac00000000000000000000000000000000000000000000000000000000000000000000000000000000000e00000000"
    "00000000000000000000000000000000000000000000000000000000e2f61c3f71d1defd3fa999dfa36953755c690689799962b48bebd836"
    "974e8cf97d24db2bfa41474bfb2f877d688fac5faa5e10a2808cf9de307370b93352e54894857d3e08918f70395d9206410fbfa942f1a889"
    "aa5ab8188ec33c2f6e207dc719bf1203d3bf48393c69cc25598914bb9e0d302f363d9825dba0b9fb959ca33bad83a7857080ddaac962e156"
    "e92e3f07d488bc7f06ca9c070ec0daeb7370ee88f74f537c27f0891ffe896bf116f704c338cef196e7c57217f76bbb0dd711f7cdaaed810c"
    "26c45f86de191bd666a8cc76e4711d5c47521740de097798d6ba6c256d07571dee2e35e1378bc43a8e1388d2fef6b3021cc9924b885d53b2"
    "ce390ea88689f7da67497b46fcfb49e202553931bf5fdc8c9597ef16588ea871176bd45e93cf9fbd631554cf2652c1443be7a876355fd3a9"
    "ba1b5c62bb7bd95c0348314850310d2cf731e3d4d270f25c33ae93317eddce80aea511a3e422d4274c8bad0004a6ef4907ffb2db6c429800"
    "4289a71a9197f56396195e4e9b1b299b29dc2327607085fac52335d8066e5854a150ddf955af2449226e4780d670a7a6f1be1c1ce5190000"
    "000000002f129f99dfa8b6106eaa7da528c777b674f36becebaf77f5e6bba0f293ff5632401421b23dc02fd53ee42bb31252e3e4e607ee98"
    "a058d420ef1d6f5c89ba7b6e0be70b6b14cf4d195c970c83")

# Addresses and keys of argentum's own unit tests (src/test/data/key_io_valid.json): [string, scriptpubkey or key, info]
with open(os.path.join(os.path.dirname(__file__), "argentum_key_io_valid.json")) as f:
    KEY_IO_VALID = json.load(f)

NETS = {
    'main': constants.argentumMainnet,
    'test': constants.argentumTestnet,
    'regtest': constants.argentumRegtest,
}


class argentumTestCase(ElectrumTestCase):
    NET = constants.argentumMainnet

    def setUp(self):
        super().setUp()
        self.NET.set_as_network()
        blockchain._ARGENTUM_CHAINWORK_CACHE.clear()  # running totals by block hash: none from another test

    def tearDown(self):
        constants.BitcoinMainnet.set_as_network()
        super().tearDown()


class TestNetwork(argentumTestCase):

    def test_default_network(self):
        config = SimpleConfig({'electrum_path': self.electrum_path})
        self.assertIs(constants.argentumMainnet, config.get_selected_chain())
        self.assertIsNone(constants.argentumMainnet.datadir_subdir())

    def test_finished_app_offers_no_bitcoin_network(self):
        # an app is its code without the desktop file beside it. Real: the start file, the command line, the settings file,
        # in processes of their own. Control: the same code run from the source, where the tests with Bitcoin data need the networks
        source = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        app = os.path.join(self.electrum_path, "app")
        os.mkdir(app)
        shutil.copy(os.path.join(source, "run_argentarium"), app)
        os.symlink(os.path.join(source, "electrum"), os.path.join(app, "electrum"), target_is_directory=True)
        env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "APPIMAGE", "ANDROID_DATA")}

        def run(folder, name, *args):
            data = os.path.join(self.electrum_path, name)
            os.makedirs(data, exist_ok=True)
            r = subprocess.run([sys.executable, "-B", os.path.join(folder, "run_argentarium"), "-D", data, "--offline", *args],
                               env=env, capture_output=True, text=True, timeout=60)
            return r, sorted(os.listdir(data))

        argentum = {"argentum", "argtestnet", "argregtest"}
        for folder, name, offered in ((app, "app", argentum), (source, "source", {net.cli_flag() for net in constants.NETS_LIST})):
            with self.subTest(run_from=name):
                r, _ = run(folder, name + "-help", "--help")
                self.assertEqual(offered, set(re.findall(r"^  --(\w+) +Use \w+ chain$", r.stdout, re.M)), r.stderr[-500:])
                r, _ = run(folder, name + "-argtestnet", "--argtestnet", "create")
                self.assertEqual(0, r.returncode, r.stderr[-500:])
                r, files = run(folder, name + "-testnet", "--testnet", "create")
                if name == "app":
                    self.assertEqual(2, r.returncode)
                    self.assertIn("unrecognized arguments: --testnet", r.stderr)
                    self.assertNotIn("testnet", files)
                else:
                    self.assertEqual(0, r.returncode, r.stderr[-500:])
                    self.assertIn("testnet", files)
        # an entry in the settings file does not open one either
        config = os.path.join(self.electrum_path, "app-config")
        os.mkdir(config)
        with open(os.path.join(config, "config"), "w", encoding="utf-8") as f:
            json.dump({"testnet": True, "config_version": 3}, f)
        r, _ = run(app, "app-config", "create")
        self.assertEqual(0, r.returncode, r.stderr[-500:])
        r, _ = run(app, "app-config", "listaddresses")
        self.assertEqual({"A"}, {address[0] for address in json.loads(r.stdout)})

    def test_bitcoin_networks_are_only_for_the_source(self):
        # every network, in the two places that choose one. Stand-in: "is_local", which the test above has for real
        for local in (False, True):
            for net in constants.NETS_LIST:
                offered = local or net.NET_NAME.startswith("arg")
                with self.subTest(net=net.NET_NAME, from_source=local), mock.patch.object(constants, "is_local", local):
                    config = SimpleConfig({"electrum_path": self.electrum_path, net.config_key(): True})
                    self.assertIs(net if offered else constants.argentumMainnet, config.get_selected_chain())
                    options, left = get_simple_parser().parse_args([f"--{net.cli_flag()}"])
                    self.assertEqual(offered, bool(getattr(options, net.config_key(), False)))
                    known, unknown = get_parser().parse_known_args([f"--{net.cli_flag()}", "version"])
                    self.assertEqual([] if offered else [f"--{net.cli_flag()}"], unknown)

    def test_data_folder(self):
        # its own, or it would open the wallets of Bitcoin's Electrum
        for name, env, want in (("posix", {"HOME": "home"}, os.path.join("home", ".argentarium")),
                                ("nt", {"APPDATA": "roaming", "LOCALAPPDATA": "local"}, os.path.join("roaming", "argentarium")),
                                ("nt", {"LOCALAPPDATA": "local"}, os.path.join("local", "argentarium"))):
            with self.subTest(env=env), mock.patch.object(util.platform, "is_android", lambda: False), \
                    mock.patch.object(util, "os", mock.Mock(name=name, environ=env, path=os.path)) as fake_os:
                fake_os.name = name
                self.assertEqual(want, util.user_dir())

    def test_genesis(self):
        self.assertEqual(constants.net.GENESIS, hash_raw_header(GENESIS_HEADER))

    def test_addresses_of_the_node(self):
        n = 0
        for addr, spk, info in KEY_IO_VALID:
            if info['isPrivkey'] or segwit_addr.decode_segwit_address(NETS[info['chain']].SEGWIT_HRP, addr)[1]:
                continue
            with self.subTest(addr=addr):
                net = NETS[info['chain']]
                self.assertTrue(bitcoin.is_address(addr, net=net))
                self.assertEqual(spk, bitcoin.address_to_script(addr, net=net).hex())
                self.assertEqual(addr, bitcoin.script_to_address(bytes.fromhex(spk), net=net))
                n += 1
        self.assertEqual(21, n)

    def test_private_keys_of_the_node(self):
        n = 0
        for wif, secret, info in KEY_IO_VALID:
            if not info['isPrivkey']:
                continue
            with self.subTest(wif=wif):
                NETS[info['chain']].set_as_network()
                self.assertEqual(('p2pkh', bytes.fromhex(secret), info['isCompressed']), bitcoin.deserialize_privkey(wif))
                self.assertEqual('p2pkh:' + wif, bitcoin.serialize_privkey(
                    bytes.fromhex(secret), info['isCompressed'], 'p2pkh'))
                n += 1
        self.assertEqual(24, n)

    def test_bitcoin_addresses_refused(self):
        self.assertFalse(bitcoin.is_address("1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2"))
        self.assertFalse(bitcoin.is_address("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"))

    def test_sign_message_like_the_node(self):
        # argentum src/test/util_tests.cpp, message_sign
        key = ecc.ECPrivkey(bytes.fromhex("d97f5108f11cda6eeebaaa420fef0726b1f898060b98489fa3098463c0032866"))
        addr = "AKyJbkVbkxvi9UMvgwSd5Nu1CbZ2S7p9Rm"
        sig = "IFaFQJzk+nHKc7QEO03mYBmaWKo5ZWlLkSXYDAu4StXNFaCy804xGCGGAP4dp6XCjM700GwZUJ4Gqai5hz/Vy1o="
        self.assertEqual(addr, bitcoin.pubkey_to_address('p2pkh', key.get_public_key_hex()))
        self.assertTrue(bitcoin.verify_usermessage_with_address(addr, base64.b64decode(sig), b"Trust no one"))
        self.assertFalse(bitcoin.verify_usermessage_with_address(addr, base64.b64decode(sig), b"Trust no two"))
        # our nonce differs from the node's, so check our own signature by verifying it
        own = bitcoin.ecdsa_sign_usermessage(key, "Trust no one", is_compressed=True)
        self.assertTrue(bitcoin.verify_usermessage_with_address(addr, own, b"Trust no one"))

    def test_message_prefix_follows_the_requested_network(self):
        # the update checker verifies argentum signatures, whatever network is active
        key = ecc.ECPrivkey(b'\x01' * 32)
        constants.BitcoinMainnet.set_as_network()
        sig = bitcoin.ecdsa_sign_usermessage(key, "x", is_compressed=True)
        addr = bitcoin.pubkey_to_address('p2pkh', key.get_public_key_hex())
        constants.argentumMainnet.set_as_network()
        self.assertTrue(bitcoin.verify_usermessage_with_address(addr, sig, b"x", net=constants.BitcoinMainnet))

    def test_uri(self):
        addr = "AGeuPifcou5qeZCTF7vYhpXKGPK83Yaunj"
        uri = bip21.create_bip21_uri(addr, 150_000_000, "hi")
        self.assertEqual(f"argentum:{addr}?amount=1.5&message=hi", uri)
        self.assertEqual(150_000_000, bip21.parse_bip21_URI(uri)['amount'])
        with self.assertRaises(bip21.InvalidBitcoinURI):
            bip21.parse_bip21_URI(f"bitcoin:{addr}")

    def test_a_link_is_read_as_a_payment(self):
        # pasted, opened on the phone, and scanned with the camera of the desktop. Real: PaymentIdentifier, on_new_intent and
        # read_tx_from_qrcode. Stand-ins: the message of the phone, the camera and the window. Control: a link for Bitcoin.
        addr = "AGeuPifcou5qeZCTF7vYhpXKGPK83Yaunj"
        try:
            from electrum.gui.qml.qeapp import QEAppController
            from electrum.gui.qt import main_window
        except ImportError:
            self.skipTest("needs PyQt6")
        for scheme, taken in (("argentum", True), ("ARGENTUM", True), ("bitcoin", False)):
            link = f"{scheme}:{addr}?amount=1.5"
            opened = [mock.call(link)] if taken else []
            with self.subTest(scheme=scheme, place="pasted"):
                self.assertEqual(taken, PaymentIdentifier(None, link).type == PaymentIdentifierType.BIP21)
            with self.subTest(scheme=scheme, place="phone"):
                app = mock.Mock(_app_started=True)
                QEAppController.on_new_intent(app, mock.Mock(getDataString=mock.Mock(return_value=link), getScheme=mock.Mock(return_value=scheme)))
                self.assertEqual(opened, app.uriReceived.emit.call_args_list)
            with self.subTest(scheme=scheme, place="camera"):
                window = mock.Mock()
                with mock.patch.object(main_window, "scan_qrcode_from_camera", lambda *, callback, link=link, **kwargs: callback(True, "", link)):
                    main_window.ElectrumWindow.read_tx_from_qrcode(window)
                self.assertEqual(opened, window.handle_payment_identifier.call_args_list)

    def test_coin_limit(self):
        def output(value):
            vds = BCDataStream()
            vds.write(value.to_bytes(8, 'little') + b'\x01\x51')
            return parse_output(vds)
        self.assertEqual(47_000_000 * COIN, output(47_000_000 * COIN).value)
        with self.assertRaises(SerializationError):
            output(47_000_000 * COIN + 1)
        addr = "AGeuPifcou5qeZCTF7vYhpXKGPK83Yaunj"
        self.assertEqual(47_000_000 * COIN, bip21.parse_bip21_URI(f"argentum:{addr}?amount=47000000")['amount'])
        with self.assertRaises(bip21.InvalidBitcoinURI):
            bip21.parse_bip21_URI(f"argentum:{addr}?amount=47000001")
        invoices.BaseInvoice._validate_amount(47_000_000 * COIN * 1000)
        with self.assertRaises(invoices.InvoiceError):
            invoices.BaseInvoice._validate_amount(47_000_000 * COIN * 1000 + 1)

    def test_typed_amount(self):
        # the field of the desktop wallet cuts an amount down to all coins there are
        try:
            from PyQt6.QtWidgets import QApplication
            from electrum.gui.qt.amountedit import BTCAmountEdit
        except ImportError:
            self.skipTest("needs PyQt6")
        app = QApplication.instance() or QApplication([])
        for typed, taken in (("30000000", 30_000_000), ("47000001", 47_000_000)):
            with self.subTest(typed=typed):
                field = BTCAmountEdit(lambda: 8)
                field.setText(typed)
                field.numbify()
                self.assertEqual(taken * COIN, field.get_amount())

    async def test_donation_address_of_a_server(self):
        # Real: Interface.get_donation_address. Stand-in: the session. Control: a link for Bitcoin is not taken.
        addr = "AGeuPifcou5qeZCTF7vYhpXKGPK83Yaunj"
        for sent, taken in ((addr, addr), (f"argentum:{addr}", addr), (f"bitcoin:{addr}", "")):
            async def send_request(method, sent=sent):
                return sent
            interface = SimpleNamespace(session=SimpleNamespace(send_request=send_request), logger=logging.getLogger("test"))
            with self.subTest(sent=sent):
                self.assertEqual(taken, await Interface.get_donation_address(interface))

    def test_qr_code_of_a_link_on_the_phone(self):
        # Qt hands the link over decoded; the code must hold it encoded. Real: QEQRImageProvider.requestImage. Stand-in: the
        # object it is called on, and the QR code, which only records. Control: a text that is no link stays as it is.
        try:
            from electrum.gui.qml import qeqr
        except ImportError:
            self.skipTest("needs PyQt6")
        provider = SimpleNamespace(QR_BORDER=2, ERROR_CORRECT_LEVEL=0, _max_size=400, MAX_QR_PIXELSIZE=400)
        link = "argentum:AGeuPifcou5qeZCTF7vYhpXKGPK83Yaunj?message="
        for text, coded in ((link + "two words", link + "two%20words"), ("other:two words", "other:two words")):
            with self.subTest(text=text), mock.patch.object(qeqr.qrcode.main, "QRCode") as code:
                code.return_value = mock.Mock(border=2, add_data=mock.Mock(side_effect=ValueError))  # stops before drawing
                qeqr.QEQRImageProvider.requestImage(provider, text, None)
                code.return_value.add_data.assert_called_once_with(coded)

    def test_base_units(self):
        self.assertEqual(['ARG', 'mARG', 'bits', 'sat'], util.base_units_list)
        for unit in util.base_units_list:
            util.base_unit_name_to_decimal_point(unit)


class TestNoSegwit(argentumTestCase):
    """SegWit is not active on argentum mainnet: anyone could spend the coins of a SegWit address."""
    KEY = "PQ9NLmP8ARnxEUt2ihJLKCZ5tsdumoRPmLRPtq3PTZQSRFVo5s7W"

    def test_bech32_addresses(self):
        n = 0
        for addr, spk, info in KEY_IO_VALID:
            net = NETS[info['chain']]
            if info['isPrivkey'] or not segwit_addr.decode_segwit_address(net.SEGWIT_HRP, addr)[1]:
                continue
            with self.subTest(addr=addr):
                self.assertFalse(bitcoin.is_address(addr, net=net))
                self.assertFalse(bitcoin.is_taproot_address(addr, net=net))
                with self.assertRaises(bitcoin.BitcoinException):
                    bitcoin.address_to_script(addr, net=net)
                # the prefix is right: the same address works once the switch is on
                on = type('On', (net,), {'SEGWIT_ENABLED': True})
                self.assertEqual(spk, bitcoin.address_to_script(addr, net=on).hex())
                self.assertEqual(spk.startswith('5120'), bitcoin.is_taproot_address(addr, net=on))
                n += 1
        self.assertEqual(49, n)

    def test_seeds_and_extended_keys(self):
        for seed_type in (None, 'segwit'):
            seed = mnemonic.Mnemonic('en').make_seed(seed_type=seed_type)
            self.assertEqual('standard', mnemonic.calc_seed_type(seed))
        for xtype in ('p2wpkh', 'p2wpkh-p2sh', 'p2wsh', 'p2wsh-p2sh'):
            with self.subTest(xtype=xtype), self.assertRaises(ValueError):
                keystore.from_bip43_rootseed(b'\x00' * 64, derivation="m/84'/45'/0'", xtype=xtype)
        with self.assertRaises(ValueError):
            bip32.BIP32Node.from_xkey("zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs")

    def test_restoring_a_segwit_seed_is_refused(self):
        seed = 'wild father tree among universe such mobile favorite target dynamic credit identify'
        self.assertEqual('segwit', mnemonic.calc_seed_type(seed))
        config = SimpleConfig({'electrum_path': self.electrum_path})
        with self.assertRaisesRegex(ValueError, "needs SegWit"):  # the refusal itself, not any error on the way
            restore_wallet_from_text(seed, path=None, config=config)

    def test_private_keys(self):
        # a P2SH address hides that it is SegWit, so the key itself must be refused
        for script_type in ('p2wpkh', 'p2wpkh-p2sh', 'p2wsh', 'p2wsh-p2sh'):
            with self.subTest(script_type=script_type):
                key = f"{script_type}:{self.KEY}"
                with self.assertRaises(bitcoin.BitcoinException):
                    bitcoin.address_from_private_key(key)
                self.assertFalse(bitcoin.is_private_key(key))
                good, bad = keystore.Imported_KeyStore({}).import_private_keys([key], None)
                self.assertEqual(([], 1), (good, len(bad)))
        # old exports hide the script type in the first byte
        raw = bitcoin.DecodeBase58Check(self.KEY)
        for offset in (1, 2, 6, 7):
            with self.subTest(offset=offset):
                self.assertFalse(bitcoin.is_private_key(bitcoin.EncodeBase58Check(bytes([raw[0] + offset]) + raw[1:])))
        # control: the plain key, and the SegWit key once the switch is on
        good, bad = keystore.Imported_KeyStore({}).import_private_keys([self.KEY, 'p2pkh:' + self.KEY], None)
        self.assertEqual((2, 0), (len(good), len(bad)))
        type('On', (constants.argentumMainnet,), {'SEGWIT_ENABLED': True}).set_as_network()
        self.assertTrue(bitcoin.is_private_key(f"p2wpkh:{self.KEY}"))

    def test_address_creation(self):
        pub = "02" + "11" * 32
        for script_type in ('p2wpkh', 'p2wpkh-p2sh'):
            with self.subTest(script_type=script_type), self.assertRaises(bitcoin.BitcoinException):
                bitcoin.pubkey_to_address(script_type, pub)
        for script_type in ('p2wsh', 'p2wsh-p2sh'):
            with self.subTest(script_type=script_type), self.assertRaises(bitcoin.BitcoinException):
                bitcoin.redeem_script_to_address(script_type, b'\x51')
        self.assertTrue(bitcoin.pubkey_to_address('p2pkh', pub).startswith("A"))
        self.assertTrue(bitcoin.redeem_script_to_address('p2sh', b'\x51').startswith("3"))

    def test_outputs_of_others_can_still_be_shown(self):
        # a transaction in the chain may hold such an output; reading it must not fail
        self.assertEqual("ag1qhyz5jznu8rxjz6emktwwkz5m0m4gr9q96xes8q",
                         bitcoin.script_to_address(bytes.fromhex("0014b905490a7c38cd216b3bb2dceb0a9b7eea819405")))


class TestFees(argentumTestCase):

    ARG_NETS = (constants.argentumMainnet, constants.argentumTestnet, constants.argentumRegtest)

    def test_relay_fee(self):
        # flat: no server can raise or lower it
        for net in self.ARG_NETS:
            net.set_as_network()
            for reported in (None, 0, 1_000, 200_000, 400_000, 10 ** 9):
                with self.subTest(net=net.NET_NAME, reported=reported):
                    self.assertEqual(200_000, bitcoin.relayfee(SimpleNamespace(relay_fee=reported)))
            self.assertEqual(200_000, bitcoin.relayfee(None))
        constants.BitcoinMainnet.set_as_network()
        self.assertEqual(2_000, bitcoin.relayfee(SimpleNamespace(relay_fee=2_000)))

    def test_dust(self):
        self.assertEqual(182_000, bitcoin.dust_threshold())
        self.assertIn(f"lower than {bitcoin.dust_threshold()} satoshis (0.00182 ARG)", interface.sanitize_tx_broadcast_response("dust"))

    def test_one_flat_fee_rate(self):
        for net in self.ARG_NETS:
            net.set_as_network()
            # a server that does send estimates changes nothing
            estimates, histogram = fee_policy.FeeTimeEstimates(), fee_policy.FeeHistogram()
            estimates.data = {target: 900_000 for target in fee_policy.FEE_ETA_TARGETS}
            histogram.set_data([[900, 50_000_000]])
            server = SimpleNamespace(fee_estimates=estimates, mempool_fees=histogram)
            config = SimpleConfig({'electrum_path': self.electrum_path})
            # the default, an old saved choice, and text that cannot be read
            for descriptor in (config.FEE_POLICY, 'eta:2', 'eta:1008', 'mempool:1000000', 'nonsense'):
                for network in (None, server):
                    with self.subTest(net=net.NET_NAME, descriptor=descriptor, network=bool(network)):
                        policy = FeePolicy(descriptor)
                        self.assertEqual('feerate:200000', policy.get_descriptor())
                        self.assertFalse(policy.use_dynamic_estimates)
                        self.assertEqual(200_000, policy.fee_per_kb(network))
                        self.assertEqual(200 * 226, policy.estimate_fee(226, network=network))
            self.assertEqual([fee_policy.FeeMethod.FEERATE], fee_policy.FeeMethod.slider_values())
            policy = FeePolicy('feerate:1')
            for method in (fee_policy.FeeMethod.ETA, fee_policy.FeeMethod.MEMPOOL, fee_policy.FeeMethod.FEERATE):
                policy.set_method(method)
                self.assertEqual('feerate:200000', policy.get_descriptor())
            self.assertEqual(0, policy.get_slider_max())
            policy.set_value_from_slider_pos(5)
            self.assertEqual(200_000, policy.value)
            # what the user types is kept
            self.assertEqual(300_000, FeePolicy('feerate:300000').fee_per_kb(None))
            self.assertEqual(77, FeePolicy('fixed:77').estimate_fee(226))
        constants.BitcoinMainnet.set_as_network()
        self.assertEqual('eta:2', FeePolicy('eta:2').get_descriptor())
        self.assertEqual(3, len(fee_policy.FeeMethod.slider_values()))

    async def test_no_estimates_are_asked_for(self):
        for net, asked in ((constants.argentumMainnet, False), (constants.BitcoinMainnet, True)):
            net.set_as_network()
            with self.subTest(net=net.NET_NAME):
                interface = mock.Mock(get_estimatefee=mock.AsyncMock(return_value=1000), fee_estimates_eta={},
                                      get_fee_histogram=mock.AsyncMock(return_value=[]))
                with mock.patch("electrum.interface.asyncio.sleep", side_effect=StopAsyncIteration):
                    try:
                        await Interface.request_fee_estimates(interface)
                    except (StopAsyncIteration, RuntimeError):
                        pass
                self.assertEqual(asked, interface.get_estimatefee.called)
                await Network._request_fee_estimates(mock.Mock(), interface)
                self.assertEqual(asked, interface.get_fee_histogram.called)

    def test_desktop_hides_the_fee_choice(self):
        try:
            from PyQt6.QtWidgets import QApplication, QHBoxLayout, QWidget
            from electrum.gui.qt.fee_slider import FeeComboBox, FeeSlider
        except ImportError:
            self.skipTest("needs PyQt6")
        app = QApplication.instance() or QApplication([])
        for net, shown in ((constants.argentumMainnet, False), (constants.BitcoinMainnet, True)):
            net.set_as_network()
            window = QWidget()
            rates = []
            slider = FeeSlider(parent=window, network=None, fee_policy=FeePolicy('eta:2'), callback=rates.append)
            combo = FeeComboBox(slider)
            layout = QHBoxLayout(window)
            layout.addWidget(slider)
            layout.addWidget(combo)
            window.show()
            with self.subTest(net=net.NET_NAME):
                self.assertEqual((shown, shown), (slider.isVisible(), combo.isVisible()))
                slider.update()
                self.assertEqual([None if shown else 200_000], rates)
            window.close()

    async def test_wallet_transaction(self):
        config = SimpleConfig({'electrum_path': self.electrum_path})
        seed = mnemonic.Mnemonic('en').make_seed()

        def pay(coins: int, amount: int):
            wallet = restore_wallet_from_text(seed, path=None, config=config, gap_limit=2)['wallet']
            addr = wallet.get_receiving_addresses()[0]
            self.assertTrue(addr.startswith("A"))
            funding = Transaction(
                "01000000" "01" + "22" * 32 + "00000000" "00" "ffffffff"
                "01" + coins.to_bytes(8, 'little').hex() + "19" + bitcoin.address_to_script(addr).hex() + "00000000")
            wallet.adb.receive_tx_callback(funding, tx_height=TX_HEIGHT_UNCONFIRMED)
            tx = wallet.make_unsigned_transaction(
                outputs=[PartialTxOutput.from_address_and_value("AcpszW71Qf7xSFkBrsob5By944aiDqZcSW", amount)],
                fee_policy=FeePolicy('feerate:200000'))
            wallet.sign_transaction(tx, password=None)
            self.assertTrue(tx.is_complete())
            return Transaction(tx.serialize()), tx.get_fee()

        tx, fee = pay(2 * COIN, COIN)
        self.assertEqual(2, len(tx.outputs()))
        self.assertGreaterEqual(fee, 200 * tx.estimated_size())
        self.assertLess(fee, 210 * tx.estimated_size())
        self.assertNotIn("0001", tx.serialize()[8:12])  # no witness marker
        # low-S signatures are a block rule on argentum
        der = script_GetOp(tx.inputs()[0].script_sig)
        r, sig_s = ecc.get_r_and_s_from_ecdsa_der_sig(next(der)[1][:-1])
        self.assertLessEqual(sig_s, ecc.CURVE_ORDER // 2)
        # change that the nodes would refuse (below 182,000 sat) goes to the fee
        size = tx.estimated_size()
        self.assertEqual(1, len(pay(COIN + 200 * size + 150_000, COIN)[0].outputs()))
        self.assertEqual(2, len(pay(COIN + 200 * size + 250_000, COIN)[0].outputs()))


    async def _sent_payment(self):
        """Returns a wallet and its unconfirmed payment, which left change."""
        config = SimpleConfig({'electrum_path': self.electrum_path})
        wallet = restore_wallet_from_text(mnemonic.Mnemonic('en').make_seed(seed_type='standard'), path=None, config=config, gap_limit=2)['wallet']
        spk = bitcoin.address_to_script(wallet.get_receiving_addresses()[0])
        funding = Transaction("01000000" "01" + "22" * 32 + "00000000" "00" "ffffffff"
                              "01" + (2 * COIN).to_bytes(8, 'little').hex() + "16" * (len(spk) == 22) + "19" * (len(spk) == 25)
                              + spk.hex() + "00000000")
        wallet.adb.receive_tx_callback(funding, tx_height=TX_HEIGHT_UNCONFIRMED)
        outputs = [PartialTxOutput.from_address_and_value(bitcoin.pubkey_to_address('p2pkh', '02' * 33), COIN // 2)]
        tx = wallet.make_unsigned_transaction(outputs=outputs, fee_policy=FeePolicy('feerate:200000'))
        tx.set_rbf(True)  # as the payment window does
        wallet.sign_transaction(tx, password=None)
        wallet.adb.receive_tx_callback(tx, tx_height=TX_HEIGHT_UNCONFIRMED)
        return wallet, tx, outputs

    async def test_no_replacement_of_payments(self):
        # argentum refuses every tx that conflicts with one in the mempool (doc/policy/mempool-replacements.md)
        for net, possible in ((constants.argentumMainnet, False), (constants.argentumTestnet, False),
                              (constants.argentumRegtest, False), (constants.BitcoinMainnet, True)):
            net.set_as_network()
            wallet, tx, outputs = await self._sent_payment()
            with self.subTest(net=net.NET_NAME):
                self.assertEqual(possible, tx.is_rbf_enabled())
                new = wallet.make_unsigned_transaction(outputs=outputs, fee_policy=FeePolicy('feerate:200000'))
                self.assertEqual(possible, new.is_rbf_enabled())
                self.assertEqual({0xfffffffd if possible else 0xfffffffe}, {txin.nsequence for txin in tx.inputs()})
                # also for a tx that does signal it, such as one made with other software
                signals = PartialTransaction.from_tx(Transaction(tx.serialize()))
                for txin in signals.inputs():
                    txin.nsequence = 0xfffffffd
                signals.invalidate_ser_cache()
                self.assertTrue(signals.is_rbf_enabled())
                self.assertEqual(possible, wallet.can_rbf_tx(signals))
                self.assertEqual(possible, wallet.can_rbf_tx(signals, is_dscancel=True))
                info = wallet.get_tx_info(Transaction(tx.serialize()))
                self.assertEqual((possible, possible), (info.can_bump, info.can_dscancel))
                self.assertEqual(possible, bool(wallet.get_candidates_for_batching(outputs, coins=[])))
                if not possible:
                    with self.assertRaises(CannotBumpFee):
                        wallet.bump_fee(tx=signals, new_fee_rate=1000)
                    with self.assertRaises(CannotDoubleSpendTx):
                        wallet.dscancel(tx=signals, new_fee_rate=1000)
                    with self.assertRaises(AssertionError):
                        wallet.make_unsigned_transaction(outputs=outputs, fee_policy=FeePolicy('feerate:200000'), base_tx=tx)

    async def test_payment_window_does_not_mention_replacement(self):
        try:
            from PyQt6.QtWidgets import QApplication
            from electrum.gui.qt.transaction_dialog import TxDialog
        except ImportError:
            self.skipTest("needs PyQt6")
        app = QApplication.instance() or QApplication([])
        for net, shown in ((constants.argentumMainnet, False), (constants.BitcoinMainnet, True)):
            net.set_as_network()
            # only the part of the window that shows the details
            with self.subTest(net=net.NET_NAME), mock.patch.object(TxDialog, "__init__", lambda self: None):
                from PyQt6.QtWidgets import QDialog, QVBoxLayout
                window = TxDialog()
                QDialog.__init__(window)
                window.main_window = window.config = window.wallet = mock.MagicMock()
                window.add_tx_stats(QVBoxLayout(window))
                self.assertEqual(shown, not window.rbf_label.isHidden())

    def test_desktop_windows_open(self):
        # the windows with a change for argentum that no other test opens: a mistake in one closes the app. Real: the main window,
        # its windows and the wallets, in a process of its own. Stand-ins: a hand that looks at each and cancels it, the network
        code = """if 1:
            import os, sys, threading
            from unittest import mock
            try:
                from PyQt6.QtWidgets import QDialog, QLabel, QMessageBox
                from electrum.gui.qt import ElectrumGui
                from electrum.gui.qt.wizard.server_connect import QEServerConnectWizard
            except ImportError as e:
                sys.exit(f"no desktop gui: {e!r}")
            from electrum import bitcoin, mnemonic, util
            from electrum.daemon import Daemon
            from electrum.plugin import Plugins
            from electrum.simple_config import SimpleConfig
            from electrum.wallet import restore_wallet_from_text
            threading.Timer(50, os._exit, (2,)).start()  # a window that waits for an answer
            folder = sys.argv[1]
            util.create_and_start_event_loop()
            config = SimpleConfig({"electrum_path": folder, "offline": True, "cmd": "gui"})
            config.AUTOMATIC_CENTRALIZED_UPDATE_CHECKS = False  # else the first window asks
            plugins = Plugins(config, "qt")
            gui = ElectrumGui(config=config, daemon=Daemon(config, listen_jsonrpc=False), plugins=plugins)
            sys.excepthook = lambda *args: (sys.__excepthook__(*args), sys.stderr.flush(), os._exit(1))
            seen = []
            def hand(dialog):
                seen.append(dialog)
                dialog.show()
                gui.app.processEvents()
                assert not dialog.grab().isNull()
                print("opened", type(dialog).__name__, "|", dialog.text() if isinstance(dialog, QMessageBox) else dialog.windowTitle())
                dialog.reject()
                return QDialog.DialogCode.Rejected
            QDialog.exec = QMessageBox.exec = hand
            def wallet(name, text):
                return restore_wallet_from_text(text, path=os.path.join(folder, name), config=config, gap_limit=2)["wallet"]
            window = gui._create_window_for_wallet(wallet("seed", mnemonic.Mnemonic("en").make_seed(seed_type="standard")))
            window.show()
            window.tabs.setCurrentWidget(window.history_tab)
            gui.app.processEvents()
            with mock.patch.object(window.wallet, "is_up_to_date", return_value=True):  # offline it never is
                print("empty history", window.history_list.empty_line() != "", not window.history_list.viewport().grab().isNull())
            address = bitcoin.pubkey_to_address("p2pkh", "02" * 33)
            with mock.patch.object(window, "network", mock.Mock()) as network:  # some windows open only with one
                window.sweep_key_dialog()
                network.get_donation_address.return_value = address
                network.get_parameters.return_value.server.host = "server"
                window.donate_to_server()
            print("donation goes to the address", address in window.send_tab.payto_e.line_edit.text(), window.send_tab.message_e.text())
            window.settings_dialog()
            window.change_password_dialog()
            window.wallet.update_password(None, "password", encrypt_storage=False)
            window.change_password_dialog()
            print("it says that the file is not encrypted", any("not encrypted" in label.text() for label in seen[-1].findChildren(QLabel)))
            key = bitcoin.serialize_privkey(bytes([7]) * 32, True, "p2pkh")
            gui._create_window_for_wallet(wallet("key", key)).do_import_privkey()
            wizard = QEServerConnectWizard(config, gui.app, plugins, gui.daemon)
            wizard.exec()
            sys.stdout.flush()
            os._exit(0)
        """
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        r = subprocess.run([sys.executable, "-B", "-c", code, self.electrum_path], cwd=root, capture_output=True, text=True, timeout=60,
                           env=dict(os.environ, QT_QPA_PLATFORM="offscreen"))
        if "no desktop gui" in r.stderr:
            self.skipTest(r.stderr)
        self.assertEqual(0, r.returncode, r.stderr[-3000:])
        self.assertEqual(["empty history True True",
                          "opened WindowModalDialog | Sweep private keys",
                          "donation goes to the address True donation for server",
                          "opened SettingsDialog | Preferences",
                          "opened ChangePasswordDialogForSW | Change Password",
                          "opened ChangePasswordDialogForSW | Change Password",
                          "it says that the file is not encrypted True",
                          "opened WindowModalDialog | Import private keys",
                          "opened QEServerConnectWizard | argentarium"], r.stdout.splitlines())

    def test_payment_from_the_desktop_window(self):
        # the real window, payment window and wallet, offline, in a process of its own. Stand-in: a hand that opens every tab
        # of the payment window and presses its button, and then opens the menu of the history
        code = """if 1:
            import os, sys, threading
            try:
                from PyQt6.QtTest import QTest
                from PyQt6.QtWidgets import QDialog, QMenu, QMessageBox
                from electrum.gui.qt import ElectrumGui
                from electrum.gui.qt.confirm_tx_dialog import TxEditor
            except ImportError as e:
                sys.exit(f"no desktop gui: {e!r}")
            from electrum import bitcoin, constants, util
            from electrum.address_synchronizer import TX_HEIGHT_UNCONFIRMED
            from electrum.daemon import Daemon
            from electrum.plugin import Plugins
            from electrum.simple_config import SimpleConfig
            from electrum.transaction import PartialTxOutput, Transaction
            from electrum.wallet import restore_wallet_from_text
            threading.Timer(50, os._exit, (2,)).start()  # a question box would wait for an answer
            folder, button = sys.argv[1:]
            util.create_and_start_event_loop()
            config = SimpleConfig({"electrum_path": folder, "offline": True, "cmd": "gui"})
            config.WALLET_SPEND_CONFIRMED_ONLY = False
            config.AUTOMATIC_CENTRALIZED_UPDATE_CHECKS = False  # else the first window asks
            gui = ElectrumGui(config=config, daemon=Daemon(config, listen_jsonrpc=False), plugins=Plugins(config, "qt"))
            from electrum import mnemonic
            seed = mnemonic.Mnemonic("en").make_seed(seed_type="standard")
            wallet = restore_wallet_from_text(seed, path=os.path.join(folder, "wallet"), config=config, gap_limit=2)["wallet"]
            script = bitcoin.address_to_script(wallet.get_receiving_addresses()[0])
            wallet.adb.receive_tx_callback(Transaction("01000000" "01" + "22" * 32 + "00000000" "00" "ffffffff" "01"
                + (200_000_000).to_bytes(8, "little").hex() + f"{len(script):02x}" + script.hex() + "00000000"), tx_height=TX_HEIGHT_UNCONFIRMED)
            window = gui._create_window_for_wallet(wallet)
            sys.excepthook = lambda *args: (sys.__excepthook__(*args), sys.stderr.flush(), os._exit(1))
            def hand(dialog):
                if isinstance(dialog, QMessageBox):
                    print("message", dialog.text())
                    return QMessageBox.StandardButton.Ok
                assert isinstance(dialog, TxEditor), dialog
                dialog.update()
                for i in list(range(dialog.tab_widget.count())) + [0]:
                    dialog.tab_widget.setCurrentIndex(i)
                    dialog.on_tab_changed(i)
                if typed:
                    config.GUI_QT_TX_EDITOR_SHOW_FEE_DETAILS = True  # "Edit fees manually" in the menu of the window
                    dialog.set_fee_edit_visible()
                    dialog.show()  # a field counts only while it can be seen
                    gui.app.processEvents()
                    name, text, fee = typed
                    field = getattr(dialog, name)
                    field.setFocus()
                    field.selectAll()
                    QTest.keyClicks(field, text)
                    while dialog.needs_update or dialog.tx.get_fee() != fee:  # the timer above ends it
                        gui.app.processEvents()
                print("error", repr(dialog.error), "pay", dialog.ok_button.isEnabled(), "preview", dialog.preview_button.isEnabled())
                assert "bump the fee" not in " ".join(dialog.get_messages()), dialog.get_messages()
                if not dialog.ok_button.isEnabled():
                    dialog.reject()
                (dialog.ok_button if button == "pay" else dialog.preview_button).click()
                return dialog.result()
            QDialog.exec = QMessageBox.exec = hand
            show = window.show_transaction
            window.show_transaction = lambda tx, **kwargs: (show(tx, **kwargs), results.append(tx))
            broadcast = window.broadcast_or_show
            window.broadcast_or_show = lambda tx, **kwargs: (results.append(tx), broadcast(tx, **kwargs))
            address = bitcoin.pubkey_to_address("p2pkh", "02" * 33)
            for amount, typed in ((50_000_000, None), ("!", None), (50_000_000, ("fee_e", "0.01", 1_000_000)),
                                  (50_000_000, ("feerate_e", "1000", 226_000))):
                results = []
                window.send_tab.pay_onchain_dialog([PartialTxOutput.from_address_and_value(address, amount)])
                while not results:  # it signs in a thread
                    gui.app.processEvents()
                tx = results[0]
                paid = [o.value for o in tx.outputs() if o.address == address]
                print("signed", tx.is_complete(), "outputs", len(tx.outputs()), "paid", paid, "fee", tx.get_fee(),
                      "in", tx.input_value(), "out", tx.output_value())
            print("default", config.FEE_POLICY)
            results, typed = [], ("fee_e", "0.0001", 10_000)
            window.send_tab.pay_onchain_dialog([PartialTxOutput.from_address_and_value(address, 50_000_000)])
            assert not results, results
            history, menus = window.history_list, []
            QMenu.exec = lambda menu, *args: menus.append([action.text() for action in menu.actions()])
            window.tabs.setCurrentWidget(window.history_tab)
            history.hm.refresh("test")
            gui.app.processEvents()
            history.create_menu(history.visualRect(history.model().index(0, 0)).center())  # the coins that came in, unconfirmed
            assert len(menus) == 1 and "Details" in menus[0], menus
            print("menu", [text for text in menus[0] if text in ("Child pays for parent", "Increase fee", "Cancel (double-spend)")])
            sys.stdout.flush()
            os._exit(0)
        """
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        for button in ("pay", "preview"):
            folder = os.path.join(self.unittest_base_path, button)
            os.mkdir(folder)
            r = subprocess.run([sys.executable, "-B", "-c", code, folder, button], cwd=root, capture_output=True, text=True, timeout=60,
                               env=dict(os.environ, QT_QPA_PLATFORM="offscreen"))
            if "no desktop gui" in r.stderr:
                self.skipTest(r.stderr)
            with self.subTest(button=button):
                self.assertEqual(0, r.returncode, r.stderr[-2000:])
                done, offline = button == "pay", "message You can't broadcast a transaction without a live network connection."
                want = ["error '' pay True preview True", offline,
                        f"signed {done} outputs 2 paid [50000000] fee 45200 in 200000000 out 199954800",  # 226 bytes, 200 sat each
                        "error '' pay True preview True", offline,
                        f"signed {done} outputs 1 paid [199961600] fee 38400 in 200000000 out 199961600",
                        "error '' pay True preview True", offline,
                        f"signed {done} outputs 2 paid [50000000] fee 1000000 in 200000000 out 199000000",  # typed
                        "error '' pay True preview True", offline,
                        f"signed {done} outputs 2 paid [50000000] fee 226000 in 200000000 out 199774000",
                        "default eta:2",  # what was typed is not kept for the next payment
                        "error 'The fee is too low. The lowest fee rate is 200 sat/vbyte.' pay False preview False",
                        "menu []"]  # nothing to raise the fee or to replace the payment
                self.assertEqual([line for line in want if done or line != offline], r.stdout.splitlines()[-(15 if done else 11):])

    def test_dummy_output_is_found_where_segwit_is_active(self):
        # only a network without SegWit has no dummy outputs; elsewhere the payment window must notice them
        for net, segwit in ((constants.argentumMainnet, False), (constants.BitcoinMainnet, True)):
            net.set_as_network()
            with self.subTest(net=net.NET_NAME):
                self.assertEqual(segwit, net.SEGWIT_ENABLED)
                script = bitcoin.address_to_script(bitcoin.DummyAddress.SWAP) if segwit else bytes.fromhex("6a")
                tx = PartialTransaction.from_io([], [PartialTxOutput(scriptpubkey=script, value=1000)], BIP69_sort=False)
                found = tx.get_dummy_output(bitcoin.DummyAddress.SWAP)
                self.assertEqual(1000 if segwit else None, found and found.value)

    async def test_no_button_to_raise_the_fee_of_a_payment(self):
        # the wallet decides for the desktop and the phone. The desktop's menu: test_payment_from_the_desktop_window
        try:
            from PyQt6.QtWidgets import QApplication
            from electrum.gui.qml.qeconfig import QEConfig
            from electrum.gui.qml.qetxdetails import QETxDetails
            from electrum.gui.qml.qewallet import QEWallet
            from .qml.qt_util import delete_qobject
        except ImportError as e:
            self.skipTest(f"needs the phone gui: {e!r}")
        app = QApplication.instance() or QApplication([])
        self.addCleanup(lambda: app)  # runs last: the objects below are only freed while there is one
        for net, offered in ((constants.argentumMainnet, False), (constants.argentumTestnet, False),
                             (constants.argentumRegtest, False), (constants.BitcoinMainnet, True)):
            net.set_as_network()
            wallet, tx, outputs = await self._sent_payment()
            with self.subTest(net=net.NET_NAME):
                self.assertEqual(offered, wallet.get_tx_info(Transaction(tx.serialize())).can_cpfp)
                with mock.patch.object(QEConfig, "instance", None):  # QEConfig allows one: leave none behind for other tests
                    config = QEConfig(wallet.config)
                    page, qewallet = QETxDetails(), QEWallet(wallet)
                    for obj in (page, qewallet):  # else they keep the wallet, which test_daemon.py notices
                        self.addCleanup(delete_qobject, obj)
                        self.addCleanup(obj.unregister_callbacks)
                    page.wallet = qewallet
                    page.txid = tx.txid()
                self.assertTrue(page.inMempool)
                self.assertEqual(offered, page.canBump or page.canCpfp)  # the "Bump fee..." button in TxDetails.qml

    def test_warning_about_a_low_fee_where_fees_can_be_chosen(self):
        # Real: the texts of the payment window. Stand-in: a payment without change
        try:
            from electrum.gui.qt.confirm_tx_dialog import TxEditor
        except ImportError as e:
            self.skipTest(f"needs the desktop gui: {e!r}")
        output = SimpleNamespace(is_change=False, is_mine=False)
        window = mock.Mock(no_dynfee_estimates=False, tx=mock.Mock(**{"get_fee.return_value": 38400, "inputs.return_value": [], "outputs.return_value": [output]}))
        window.wallet.get_tx_fee_warning.return_value = window.wallet.tx_keeps_ln_utxo_reserve.return_value = None
        window.send_change_to_lightning_available.return_value = window.is_batching.return_value = False
        for net, shown in ((constants.argentumMainnet, False), (constants.BitcoinMainnet, True)):
            net.set_as_network()
            with self.subTest(net=net.NET_NAME):
                self.assertEqual(shown, any("bump the fee" in text for text in TxEditor.get_messages(window)))

    def test_typed_fee_rate_is_kept_only_where_a_slider_can_undo_it(self):
        # Real: the payment window's code that stores it. test_payment_from_the_desktop_window types into the real window
        try:
            from electrum.gui.qt.confirm_tx_dialog import ConfirmTxDialog
        except ImportError as e:
            self.skipTest(f"needs the desktop gui: {e!r}")
        for net, kept in ((constants.argentumMainnet, "eta:2"), (constants.BitcoinMainnet, "feerate:900000")):
            net.set_as_network()
            window = mock.Mock(config=SimpleNamespace(FEE_POLICY="eta:2", WALLET_SPEND_CONFIRMED_ONLY=False))
            window.get_fee_policy.return_value = FeePolicy("feerate:900000")
            with self.subTest(net=net.NET_NAME):
                ConfirmTxDialog.update_tx(window)
                self.assertEqual(kept, window.config.FEE_POLICY)

    async def test_no_fee_below_the_flat_fee(self):
        # Real: the command line's code, both text windows and the wallet. Stand-ins: the screen, and the network, which must
        # not get such a payment. The other windows: TestPhonePages, test_payment_from_the_desktop_window
        from electrum.gui import stdio
        try:
            from electrum.gui import text
        except ImportError:  # curses is missing on Windows
            text = None
        for net, refused in ((constants.argentumMainnet, True), (constants.BitcoinMainnet, False)):
            net.set_as_network()
            wallet, tx, outputs = await self._sent_payment()
            address = bitcoin.pubkey_to_address("p2pkh", "02" * 33)
            commands = Commands(config=wallet.config)
            for fee, too_low in (({"fee": "0.0001"}, True), ({"feerate": "199"}, True), ({"feerate": "200"}, False), ({"fee": "0.01"}, False), ({}, False)):
                if not fee and not refused:
                    continue  # Bitcoin needs a server for its default
                with self.subTest(net=net.NET_NAME, **fee):
                    if refused and too_low:
                        with self.assertRaisesRegex(UserFacingException, "The lowest fee rate is 200 sat/vbyte"):
                            await commands.payto(address, "0.5", wallet=wallet, **fee)
                    else:
                        self.assertTrue(Transaction(await commands.payto(address, "0.5", wallet=wallet, **fee)).is_complete())
            for fee, too_low in (("0.0001", True), ("0.01", False)):
                with self.subTest(net=net.NET_NAME, window="stdio", fee=fee), mock.patch("builtins.input", return_value="y"), \
                        mock.patch("builtins.print") as shown:
                    gui = mock.Mock(wallet=wallet, str_recipient=address, str_amount="0.5", str_fee=fee, str_description="")
                    stdio.ElectrumGui.do_send(gui)
                    self.assertEqual(not (refused and too_low), gui.network.broadcast_transaction.called)
                    self.assertEqual(refused and too_low, "The lowest fee rate" in str(shown.call_args_list))
            for policy, too_low in (("feerate:199000", True), ("feerate:200000", False)):
                if text is None:
                    continue
                with self.subTest(net=net.NET_NAME, window="text", policy=policy):
                    wallet.config.FEE_POLICY = policy
                    gui = mock.Mock(wallet=wallet, config=wallet.config, str_description="")
                    text.ElectrumGui.pay_onchain_dialog(gui, SimpleNamespace(outputs=outputs))
                    self.assertEqual(not (refused and too_low), gui.network.broadcast_transaction.called)

    async def test_no_sweep_below_the_flat_fee(self):
        for net, refused in ((constants.argentumMainnet, True), (constants.BitcoinMainnet, False)):
            net.set_as_network()
            wallet, funding, outputs = await self._sent_payment()
            coin, = [c for c in wallet.get_spendable_coins() if c.prevout.txid.hex() == funding.txid()]
            coin.script_descriptor = wallet.get_script_descriptor_for_address(coin.address)
            address = wallet.get_receiving_addresses()[1]
            for policy, too_low in (("fixed:10000", True), ("feerate:200000", False)):
                with self.subTest(net=net.NET_NAME, policy=policy), mock.patch("electrum.wallet.sweep_preparations", mock.AsyncMock(return_value=([coin], {}))), \
                        mock.patch.object(PartialTransaction, "sign"):
                    job = sweep([], network=None, to_address=address, fee_policy=FeePolicy(policy))
                    if refused and too_low:
                        with self.assertRaisesRegex(UserFacingException, "The lowest fee rate is 200 sat/vbyte"):
                            await job
                    else:
                        self.assertEqual(1, len((await job).outputs()))

    async def test_no_sweep_below_the_flat_fee_on_the_phone(self):
        # Real: the page and the check in the wallet. Stand-in: the payment that the page would build from the keys
        try:
            from electrum.gui.qml.qetxfinalizer import QETxSweepFinalizer
        except ImportError as e:
            self.skipTest(f"needs the phone gui: {e!r}")
        for net, refused in ((constants.argentumMainnet, True), (constants.BitcoinMainnet, False)):
            net.set_as_network()
            wallet, tx, outputs = await self._sent_payment()
            for fee, too_low in ((100, True), (10_000, True), (45_200, False)):  # 100 is too low for Bitcoin's servers too
                with self.subTest(net=net.NET_NAME, fee=fee):
                    page, ready = QETxSweepFinalizer(), []
                    page.finished.connect(lambda *args, ready=ready: ready.append(args))
                    page._wallet, page._private_keys, page._txins_and_keys = mock.Mock(wallet=wallet), "keys", ([], {})
                    page._fee_policy, page._config = FeePolicy(f"fixed:{fee}"), wallet.config
                    payment = wallet.make_unsigned_transaction(outputs=outputs, fee_policy=page._fee_policy)
                    with mock.patch.object(page, "make_sweep_tx", return_value=payment):
                        page.update()
                    self.assertEqual(not (refused and too_low), page.valid)
                    self.assertEqual(page.valid, bool(ready))

    async def test_phone_does_not_pay_less_than_the_flat_fee(self):
        # the page of an ordinary payment. Real: the page, the wallet, the payment. Bitcoin: control
        try:
            from PyQt6.QtWidgets import QApplication
            from electrum.gui.qml.qetxfinalizer import QETxFinalizer
            from electrum.gui.qml.qetypes import QEAmount
            from .qml.qt_util import delete_qobject
        except ImportError as e:
            self.skipTest(f"needs the phone gui: {e!r}")
        app = QApplication.instance() or QApplication([])
        self.addCleanup(lambda: app)  # runs last: the page is only freed while there is one
        for net, refused in ((constants.argentumMainnet, True), (constants.BitcoinMainnet, False)):
            net.set_as_network()
            wallet, tx, outputs = await self._sent_payment()
            for fee, too_low in ((100, True), (10_000, True), (45_200, False)):  # 100 is too low for Bitcoin's servers too
                with self.subTest(net=net.NET_NAME, fee=fee):
                    page = QETxFinalizer()
                    self.addCleanup(delete_qobject, page)
                    page._wallet, page._config, page._rbf = mock.Mock(wallet=wallet), wallet.config, False
                    page._address, page._amount = outputs[0].address, QEAmount(amount_sat=outputs[0].value)
                    page._fee_policy = FeePolicy(f"fixed:{fee}")
                    page.update()
                    self.assertEqual(fee, page._tx.get_fee())
                    self.assertEqual(not (refused and too_low), page.valid)
                    self.assertEqual(refused and too_low or fee == 100, bool(page.warning))

    async def test_child_payment_is_kept_in_the_wallet_code(self):
        # no button offers it where the fee is flat, but a child can still pay more for its unconfirmed parent
        wallet, tx, outputs = await self._sent_payment()
        child = wallet.cpfp(tx, 1_000_000)
        wallet.sign_transaction(child, password=None)
        self.assertTrue(child.is_complete())
        self.assertEqual([tx.txid()], [txin.prevout.txid.hex() for txin in child.inputs()])
        self.assertEqual(1_000_000, child.get_fee())
        self.assertFalse(child.is_rbf_enabled())


class TestCheckpoints(argentumTestCase):

    def test_mainnet_list(self):
        checkpoints = constants.net.CHECKPOINTS
        self.assertEqual(7_449_119, constants.net.max_checkpoint())  # the last group end below block 7,450,000
        self.assertEqual(len(checkpoints), len({block_hash for block_hash, target in checkpoints}))
        for block_hash, target in checkpoints:
            self.assertRegex(block_hash, "^[0-9a-f]{64}$")
            self.assertEqual(0, target)  # argentum has a difficulty for each algorithm, so there is none to store

    def test_a_new_wallet_finds_a_server_in_the_list(self):
        # a wrong version or port in the list raises no error: the wallet leaves the server out
        servers = constants.net.DEFAULT_SERVERS
        self.assertTrue(servers)
        self.assertEqual(servers, filter_version(servers))
        for host, ports in servers.items():
            with self.subTest(host=host):
                self.assertTrue(is_valid_host(host))
                self.assertTrue(is_valid_port(ports["s"]))
        self.assertIn(pick_random_server(allowed_protocols=[PREFERRED_NETWORK_PROTOCOL]).host, servers)

    async def test_start_without_a_known_server(self):
        # the test networks have no server in their lists: the wallet must start all the same, so that one can be typed in
        for net, known in ((constants.argentumMainnet, True), (constants.argentumTestnet, False), (constants.argentumRegtest, False)):
            net.set_as_network()
            with self.subTest(net=net.NET_NAME):
                self.assertEqual(known, bool(net.DEFAULT_SERVERS))
                network = mock.Mock(config=SimpleConfig({"electrum_path": self.electrum_path}), _allowed_protocols={"s"})
                Network._set_default_server(network)
                self.assertEqual(known, network.default_server.host != "localhost")

    def test_other_networks_do_not_take_the_lists_of_mainnet(self):
        # the networks are subclasses of each other, and the lists are cached on the class
        self.assertTrue(constants.argentumMainnet.CHECKPOINTS)
        with mock.patch.object(constants.argentumMainnet, "_cached_default_servers", {"mainnet.example": {}}), \
                mock.patch.object(constants.argentumMainnet, "_cached_fallback_lnnodes", ["mainnet"]):
            for net in (constants.argentumTestnet, constants.argentumRegtest):
                with self.subTest(net=net.NET_NAME):
                    self.assertEqual([], net.CHECKPOINTS)
                    self.assertEqual(0, net.max_checkpoint())
                    self.assertEqual({}, net.DEFAULT_SERVERS)
                    self.assertEqual([], list(net.FALLBACK_LN_NODES))
        # regtest is a subclass of the test network, which may get lists of its own.
        # A fresh copy of the module, so that nothing is cached yet.
        spec = importlib.util.spec_from_file_location("electrum.constants_copy", constants.__file__)
        fresh = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fresh)
        fresh.argentumTestnet._cached_checkpoints = [("11" * 32, 0)]
        fresh.argentumTestnet._cached_default_servers = {"testnet.example": {}}
        fresh.argentumTestnet._cached_fallback_lnnodes = ["testnet"]
        net = fresh.argentumRegtest
        self.assertEqual(([], {}, []), (net.CHECKPOINTS, net.DEFAULT_SERVERS, list(net.FALLBACK_LN_NODES)))

    def test_headers_must_fit_the_list(self):
        # two groups below the checkpoints; a fork of argentum that a server made up cannot replace them
        raws = [GENESIS_HEADER] + make_chain(constants.net.GENESIS, 1, [V_SHA256D] * (2 * 2016 - 1))
        fake = raws[:2016] + make_chain(block_id(raws[2015]), 2016, [V_SHA256D] * 2016, salt=9)
        net = type('Short', (constants.argentumMainnet,), {
            'KNOWN_BLOCK_HASHES': {}, '_cached_checkpoints': [(block_id(raws[2015]), 0), (block_id(raws[4031]), 0)]})
        net.set_as_network()
        chain = BlockchainManager.from_config(SimpleConfig({'electrum_path': self.electrum_path})).get_best_chain()
        self.assertEqual(4031, chain.height())  # starts at the last checkpoint, without any header
        self.assertIsNone(chain.read_header(2016))
        def group(headers, index):
            return b"".join(pad_header(raw) for raw in headers[index * 2016:(index + 1) * 2016])
        self.assertFalse(chain.connect_chunk(1, group(fake, 1)))
        self.assertIsNone(chain.read_header(2016))
        self.assertTrue(chain.connect_chunk(1, group(raws, 1)))  # an old payment asks for its group only
        self.assertEqual(block_id(raws[2016]), hash_header(chain.read_header(2016)))
        self.assertIsNone(chain.read_header(5))

    def test_a_part_of_a_group_is_refused_below_the_list(self):
        # a stored header is larger than Bitcoin's 80 bytes: a full group must pass, also when it is measured in bytes
        self.assertGreater(constants.net.HEADER_RECORD_SIZE, 80)
        raws = [GENESIS_HEADER] + make_chain(constants.net.GENESIS, 1, [V_SHA256D] * 2015)
        net = type('Short', (constants.argentumMainnet,), {'KNOWN_BLOCK_HASHES': {}, '_cached_checkpoints': [(block_id(raws[2015]), 0)]})
        net.set_as_network()
        chain = BlockchainManager.from_config(SimpleConfig({'electrum_path': self.electrum_path})).get_best_chain()
        group = b"".join(pad_header(raw) for raw in raws)
        with self.assertRaisesRegex(blockchain.InvalidHeader, "partial chunk"):
            chain.verify_chunk(0, group[:-net.HEADER_RECORD_SIZE])
        chain.verify_chunk(0, group)

    def test_a_longer_list_keeps_the_stored_headers(self):
        # after an update with a longer list, the full groups that fit it stay, and a group that is not full goes
        raws = [GENESIS_HEADER] + make_chain(constants.net.GENESIS, 1, [V_SHA256D] * (2 * 2016 - 1))
        config = SimpleConfig({'electrum_path': self.electrum_path})

        def open_with(*list_of_hashes):
            type('Short', (constants.argentumMainnet,), {
                'KNOWN_BLOCK_HASHES': {}, '_cached_checkpoints': [(h, 0) for h in list_of_hashes]}).set_as_network()
            return BlockchainManager.from_config(config).get_best_chain()
        first, second = block_id(raws[2015]), block_id(raws[4031])
        chain = open_with(first)
        self.assertTrue(chain.connect_chunk(0, b"".join(pad_header(raw) for raw in raws[:2016])))
        with open(chain.path(), "ab") as f:
            f.write(pad_header(raws[2016]))
        chain = open_with(first, second)
        self.assertEqual(4031, chain.height())
        for height in (0, 5, 2015):
            self.assertEqual(block_id(raws[height]), hash_header(chain.read_header(height)))
        self.assertIsNone(chain.read_header(2016))
        chain = open_with("ab" * 32, second, "cd" * 32)  # control: headers that do not fit the list go
        self.assertIsNone(chain.read_header(5))


class TestHeaders(argentumTestCase):

    def test_auxpow_header_truncated(self):
        self.assertEqual(GENESIS_HEADER, _to_basic_header(GENESIS_HEADER, 0))
        aux = bytearray(GENESIS_HEADER)
        aux[1] |= 0x01  # version bit 0x100 (AuxPoW)
        self.assertEqual(bytes(aux), _to_basic_header(bytes(aux) + b'\x00' * 200, 2_000_000))
        with self.assertRaises(RequestCorrupted):
            _to_basic_header(GENESIS_HEADER + b'\x00' * 200, 1)  # no auxpow bit
        with self.assertRaises(RequestCorrupted):
            _to_basic_header(GENESIS_HEADER[:79], 0)

    def test_real_merge_mined_header(self):
        raw = _to_basic_header(AUXPOW_HEADER, 7_450_054)
        header = deserialize_header(raw, 7_450_054)
        self.assertEqual("8b86ceb9466082621d5bc530c9254da45d0ce0201c6b0d5d147dab5baa347381", hash_header(header))
        self.assertEqual(0x24a30304, header['version'])

    def test_real_headers_of_other_algorithms(self):
        for height, name, header_hash, raw in (
            (7_450_058, 'yescrypt', "aab506b9608d9990acaec1775201ab27c19e9eacfaca4d5b7899ef4f7cfeab19",
             "040adf2384b6a4854a42ce47ee117aef900206d03025bad2a2c18c57b3de18a3939dffc09952c06f79fff24740b95cb7a1ebe7cc3e136150"
             "adf7d877499b1a013842f05ad2e80b6b5485011ed6666666"),
            (7_450_060, 'argon2d', "f41c5a17cd755c1bc20d07508dfb78222f5281df244123cfdf3f383c8a97fc83",
             "0408df23e15e9e888a09460bc913d4f0f63f4dd388ab021d1505f427ad2a978d6d97ece6ff565dbedf6fd196b09dd36d26b65adbe9e32e76"
             "93b1669c8af6d68df169d347d7e80b6bfeee011e0002b838"),
            (7_450_056, 'scrypt, merge-mined, without its proof', "2fc1b8e7a3986c1540321531137886d2a26ed1973dfd11723c5fb58e0683bb02",
             "0401a324d4a14f63f413f26411e38657d8da53bb3567624027a4c50abd49b48e928d9fd515c537832e7ed38582307657cf21c56271055c26"
             "7ef29d2f48c719611983437672e60b6b32311a1b00000000"),
        ):
            with self.subTest(name=name):
                raw = bytes.fromhex(raw)
                self.assertEqual(raw, _to_basic_header(raw, height))
                header = deserialize_header(raw, height)
                self.assertEqual(header_hash, hash_header(header))
                self.assertEqual(raw, blockchain.serialize_header(header))

    def test_a_chunk_of_merge_mined_headers_fits_in_a_message(self):
        # 2016 headers, hex, each with a 2.5 kB proof; and the largest transaction: 10 MB base block, hex
        config = SimpleConfig({'electrum_path': self.electrum_path})
        self.assertGreater(config.NETWORK_MAX_INCOMING_MSG_SIZE, 2016 * 2 * (80 + 2500))
        self.assertGreater(config.NETWORK_MAX_INCOMING_MSG_SIZE, 2 * 10_000_000)

    def test_auxpow_refused_on_bitcoin(self):
        constants.BitcoinMainnet.set_as_network()
        aux = bytearray(GENESIS_HEADER)
        aux[1] |= 0x01
        with self.assertRaises(RequestCorrupted):
            _to_basic_header(bytes(aux) + b'\x00' * 200, 1)

    def test_known_block_hashes(self):
        known = constants.net.KNOWN_BLOCK_HASHES
        self.assertEqual(constants.net.GENESIS, known[0])
        self.assertEqual("39eb6751a1eabc9c9a125e1653d108a7f622eb45d7506dbd842d139e00985ef0", known[7_450_000])
        header = blockchain.deserialize_header(GENESIS_HEADER, 0)
        prev = header['prev_block_hash']
        Blockchain.verify_header(header, prev, target=0)
        for height in (1, 50_000, 7_450_000):
            with self.subTest(height=height), self.assertRaises(InvalidHeader):
                Blockchain.verify_header({**header, 'block_height': height}, prev, target=0)
        Blockchain.verify_header({**header, 'block_height': 50_001}, prev, target=0)


class TestAccountDetection(argentumTestCase):

    async def test_bip39_accounts_are_searched_under_coin_type_45(self):
        # "abandon ... about", the account the node of a BIP44 wallet for argentum uses: m/44'/45'/0'
        seed = keystore.bip39_to_seed("abandon " * 11 + "about", passphrase="")
        root = bip32.BIP32Node.from_rootseed(seed, xtype="standard")
        node = root.subkey_at_private_derivation("m/44'/45'/0'/0/0")
        used = bitcoin.address_to_scripthash(bitcoin.pubkey_to_address('p2pkh', node.eckey.get_public_key_hex()))

        class Network:
            async def get_history_for_scripthash(self, scripthash):
                return [{}] if scripthash == used else []

        def get_account_xpub(path):
            return root.subkey_at_private_derivation(path).to_xpub()

        accounts = await account_discovery(Network(), get_account_xpub)
        self.assertEqual(1, len(accounts))
        self.assertEqual(("m/44'/45'/0'", 'p2pkh'), (accounts[0]["derivation_path"].replace("h", "'"), accounts[0]["script_type"]))


class EquihashNet(constants.argentumMainnet):
    """Mainnet after the planned algorithm swap. The swap has no height yet, so this one is made up, and so are its
    headers: they carry no work, so the mining checks are off here (it would inherit mainnet's CHECK_POW True). These
    tests are about the 241-byte records, Equihash headers and the download; the mining checks are tested on real
    headers (TestDifficultyInChain and the classes after it)."""
    EQUIHASH_START_HEIGHT = 3
    KNOWN_BLOCK_HASHES = {}
    CHECK_POW = False
    _cached_checkpoints = []


# argentum nVersion: BIP9 top bits and chain ID 0x24A3, bit 2; the algorithm in bits 9-11; merge-mined: bit 8
V_SHA256D = 0x24A30004 | 1 << 9
V_AUXPOW = V_SHA256D | 1 << 8
V_EQUIHASH = 0x24A30004 | 7 << 9


def block_id(raw: bytes) -> str:
    return sha256d(raw)[::-1].hex()


def make_header(prev: str, height: int, version: int, *, salt: int = 0, reserved: int = 0, own_height: int = None) -> bytes:
    """Built field by field like test/functional/p2p_headers_sync_equihash_reserved.py in argentum's source, so that the
    layout under test is not also the layout that makes the input."""
    start = struct.pack("<I", version) + bytes.fromhex(prev)[::-1] + bytes([salt]) * 32
    if version & 7 << 9 != 7 << 9:
        return start + struct.pack("<III", 1_800_000_000 + height, 0x1b00ffff, salt)
    own_height = height if own_height is None else own_height
    return (start + struct.pack("<I", own_height) + struct.pack("<I", reserved) * 7
            + struct.pack("<II", 1_800_000_000 + height, 0x1b00ffff) + bytes([0x33]) * 32 + b"\x64" + bytes(range(100)))


def make_chain(prev: str, first_height: int, versions, *, salt: int = 0):
    raws = []
    for i, version in enumerate(versions):
        raws.append(make_header(prev, first_height + i, version, salt=salt))
        prev = block_id(raws[-1])
    return raws


class TestEquihashHeaders(argentumTestCase):
    NET = EquihashNet
    # heights 1-8: two old style, Equihash, merge-mined, two Equihash in a row, old style, Equihash at the tip
    VERSIONS = (V_SHA256D, V_AUXPOW, V_EQUIHASH, V_AUXPOW, V_EQUIHASH, V_EQUIHASH, V_SHA256D, V_EQUIHASH)

    def setUp(self):
        super().setUp()
        self.config = SimpleConfig({'electrum_path': self.electrum_path})
        self.raws = [GENESIS_HEADER] + make_chain(constants.net.GENESIS, 1, self.VERSIONS)

    def test_fields(self):
        raw = self.raws[3]
        self.assertEqual(241, len(raw))
        header = deserialize_header(raw, 3)
        self.assertEqual(block_id(raw), hash_header(header))
        self.assertEqual(block_id(self.raws[2]), header['prev_block_hash'])
        self.assertEqual(1_800_000_003, header['timestamp'])
        self.assertEqual(0x1b00ffff, header['bits'])
        self.assertEqual(raw, blockchain.serialize_header(header))

    def test_bad_equihash_headers_refused(self):
        good = self.raws[3]
        prev = block_id(self.raws[2])
        deserialize_header(good, 3)
        bad = {
            'cut to 80 bytes': good[:80],
            'one byte short': good[:-1],
            'one byte long': good + b"\x00",
            'other solution length': good[:140] + b"\x63" + good[141:],
            'other height inside': make_header(prev, 3, V_EQUIHASH, own_height=4),
            'reserved field used': make_header(prev, 3, V_EQUIHASH, reserved=1),
            'merge-mined': make_header(prev, 3, V_EQUIHASH | 1 << 8),
            'old layout, 241 bytes': make_header(prev, 3, V_SHA256D) + bytes(161),
        }
        for name, raw in bad.items():
            with self.subTest(name=name):
                with self.assertRaises(InvalidHeader):
                    deserialize_header(raw, 3)

    def test_the_height_decides(self):
        # before the swap, argentum reads algorithm value 7 as scrypt, with an 80-byte header
        raw = make_header(constants.net.GENESIS, 2, V_EQUIHASH)
        short = raw[:68] + raw[100:108] + bytes(4)
        self.assertEqual(80, len(short))
        self.assertEqual(block_id(short), hash_header(deserialize_header(short, 2)))
        with self.assertRaises(InvalidHeader):
            deserialize_header(raw, 2)
        for net in (constants.argentumMainnet, constants.argentumTestnet, constants.argentumRegtest):
            net.set_as_network()
            self.assertIsNone(net.EQUIHASH_START_HEIGHT)  # the swap is not scheduled
            deserialize_header(short, 8_000_000)

    def test_from_the_server(self):
        self.assertEqual(self.raws[3], _to_basic_header(self.raws[3], 3))
        proof = b"\x01" * 700
        self.assertEqual(self.raws[4], _to_basic_header(self.raws[4] + proof, 4))
        for name, raw, height in (('cut', self.raws[3][:80], 3), ('proof after equihash', self.raws[3] + proof, 3),
                                  ('proof after equihash, with the flag', make_header("11" * 32, 3, V_EQUIHASH | 1 << 8) + proof, 3),
                                  ('too early', self.raws[3], 2), ('empty', b"", 3)):
            with self.subTest(name=name), self.assertRaises(RequestCorrupted):
                _to_basic_header(raw, height)

    def _check_stored(self, chain, raws):
        self.assertEqual(len(raws) - 1, chain.height())
        for height, raw in enumerate(raws):
            self.assertEqual(block_id(raw), chain.get_hash(height), msg=height)
            self.assertEqual(raw, blockchain.serialize_header(chain.read_header(height)), msg=height)

    def test_store_one_by_one_and_reload(self):
        chain = BlockchainManager.from_config(self.config).get_best_chain()
        for height, raw in enumerate(self.raws):
            header = deserialize_header(raw, height)
            self.assertTrue(chain.can_connect(header), msg=height)
            chain.save_header(header)
        self._check_stored(chain, self.raws)
        self._check_stored(BlockchainManager.from_config(self.config).get_best_chain(), self.raws)

    def test_store_a_chunk(self):
        chain = BlockchainManager.from_config(self.config).get_best_chain()
        self.assertTrue(chain.connect_chunk(0, b"".join(pad_header(raw) for raw in self.raws)))
        self._check_stored(chain, self.raws)
        # a header that does not link is refused
        wrong = list(self.raws)
        wrong[5] = make_header("11" * 32, 5, V_EQUIHASH)
        self.assertFalse(chain.connect_chunk(0, b"".join(pad_header(raw) for raw in wrong)))
        self._check_stored(chain, self.raws)

    def _check_branch_takes_over(self, fork_height):
        mgr = BlockchainManager.from_config(self.config)
        main = mgr.get_best_chain()
        self.assertTrue(main.connect_chunk(0, b"".join(pad_header(raw) for raw in self.raws)))
        versions = (V_EQUIHASH, V_AUXPOW, V_EQUIHASH, V_SHA256D, V_EQUIHASH)
        branch_raws = make_chain(block_id(self.raws[fork_height - 1]), fork_height, versions, salt=7)
        branch = main.fork(deserialize_header(branch_raws[0], fork_height))
        for height, raw in enumerate(branch_raws[1:], start=fork_height + 1):
            branch.save_header(deserialize_header(raw, height))
        longest = self.raws[:fork_height] + branch_raws
        self.assertIsNone(branch.parent)
        self.assertIs(branch, main.parent)
        self.assertEqual(block_id(self.raws[fork_height]), main.get_id())
        self._check_stored(branch, longest)
        self._check_stored(main, self.raws)
        # both are found again after a restart
        mgr = BlockchainManager.from_config(self.config)
        self._check_stored(mgr.get_best_chain(), longest)
        self.assertEqual(2, len(mgr.blockchains))
        self._check_stored([c for c in mgr.blockchains.values() if c.parent][0], self.raws)

    def test_a_longer_branch_takes_over_from_an_equihash_block(self):
        self.assertEqual(241, len(self.raws[5]))
        self._check_branch_takes_over(5)

    def test_a_longer_branch_takes_over_from_a_short_header(self):
        self.assertEqual(80, len(self.raws[7]))
        self._check_branch_takes_over(7)

    def test_bitcoin_keeps_its_file_format(self):
        constants.BitcoinMainnet.set_as_network()
        self.assertEqual(80, constants.net.HEADER_RECORD_SIZE)
        self.assertEqual(GENESIS_HEADER, pad_header(GENESIS_HEADER))


class LimitedSession(ToyServerSession):
    """Serves a number of bytes and then ends the session in one of the ways that a server or a network does."""

    async def handle_request(self, request):
        self.connection.max_response_size = self.svr.max_response_size
        return await super().handle_request(request)

    async def _handle_block_headers(self, start_height, count):
        if self.svr.bytes_left <= 0:
            if self.svr.ending == 'error':  # what ElectrumX does: this becomes an error reply, then it disconnects
                raise ExcessiveSessionCostError
            elif self.svr.ending == 'silence':  # the client gives up after its timeout
                await asyncio.sleep(3600)
            await self.close(force_after=0)
            return {}
        res = await super()._handle_block_headers(start_height, count)
        self.svr.bytes_left -= sum(len(h) for h in res['headers'])
        return res


class TestHeaderDownload(argentumTestCase):
    """The real client code against a server, over a local connection."""
    NET = EquihashNet
    PROOF = AUXPOW_HEADER[80:]

    def setUp(self):
        super().setUp()
        self.config = SimpleConfig({'electrum_path': self.electrum_path})
        patcher = mock.patch.object(PaddedRSTransport, "WAIT_FOR_BUFFER_GROWTH_SECONDS", 0)
        patcher.start()
        self.addCleanup(patcher.stop)

    async def asyncSetUp(self):
        await super().asyncSetUp()
        # one in four merge-mined, one in four Equihash
        versions = [(V_SHA256D, V_AUXPOW, V_SHA256D, V_EQUIHASH)[i % 4] for i in range(5 * 2016 + 300)]
        self.raws = [GENESIS_HEADER] + make_chain(constants.net.GENESIS, 1, versions)
        self.server = ToyServer()
        self.server._blocks = [
            SimpleNamespace(header=raw + (self.PROOF if raw[1] & 0x01 else b""), txids=()) for raw in self.raws]
        self.server.ending = 'error'
        self.server.max_response_size = 0  # no limit
        self.server.asyncio_server = await aiorpcx.serve_rs(
            lambda *args, **kwargs: LimitedSession(*args, toyserver=self.server, **kwargs), "127.0.0.1")
        self.server.server_port = self.server.asyncio_server.sockets[0].getsockname()[1]
        self.network = ToyNetwork(config=self.config)

    async def asyncTearDown(self):
        await self.network.stop()
        await self.server.stop()
        await super().asyncTearDown()

    async def _connect_once(self, *, bytes_left: int) -> int:
        """Connects, downloads until in sync or cut off, and returns the height that a restarted wallet finds on disk."""
        self.server.bytes_left = bytes_left
        self.network.interface = interface = Interface(
            network=self.network, server=ServerAddr(host="127.0.0.1", port=self.server.server_port, protocol="t"))
        tip = len(self.raws) - 1
        async with util.async_timeout(20):
            while not interface.got_disconnected.is_set() and self.network.bc_mgr.get_best_chain().height() < tip:
                await asyncio.sleep(0.01)
        await interface.close()
        return BlockchainManager.from_config(self.config).get_best_chain().height()

    def _check_chain_on_disk(self):
        chain = BlockchainManager.from_config(self.config).get_best_chain()
        self.assertEqual(len(self.raws) - 1, chain.height())
        for height in (*range(0, 12), *range(2010, 2022), *range(len(self.raws) - 12, len(self.raws))):
            self.assertEqual(block_id(self.raws[height]), chain.get_hash(height), msg=height)

    async def test_without_a_limit(self):
        self.assertEqual(len(self.raws) - 1, await self._connect_once(bytes_left=10 ** 9))
        self._check_chain_on_disk()

    async def test_goes_on_after_every_disconnect(self):
        # The rule: a connection that brings at least one whole group of 2016 headers gets the wallet further, however
        # it ends. Otherwise a wallet that is always cut off at the same point never finishes.
        group = sum(len(block.header) * 2 for block in self.server._blocks[:2016])
        self.network.get_network_timeout_seconds = lambda request_type=None: 2
        for ending, groups in (('error', 1), ('error', 2), ('error', 3), ('error', 5), ('silence', 1), ('silence', 3),
                               ('dropped', 1), ('dropped', 3)):
            with self.subTest(ending=ending, groups=groups):
                self.server.ending = ending
                self.config = SimpleConfig({'electrum_path': os.path.join(self.electrum_path, f"{ending}{groups}")})
                self.network.config = self.config
                self.network.bc_mgr = BlockchainManager.from_config(self.config)
                heights = [0]
                while heights[-1] < len(self.raws) - 1:
                    heights.append(await self._connect_once(bytes_left=groups * group))
                    self.assertGreater(heights[-1], heights[-2], msg=f"no progress: {heights}")
                self.assertGreater(len(heights), 2, msg="control: the server did cut the connection")
                self._check_chain_on_disk()


    async def test_smaller_requests_if_the_reply_is_too_large(self):
        # On mainnet, 17 groups of 2016 headers are larger than the 10 MB that ElectrumX sends by default
        group = sum(len(block.header) * 2 for block in self.server._blocks[:2016])
        for limit in (2 * group, group * 2 // 3, group // 5):
            with self.subTest(limit=limit / group):
                self.config = SimpleConfig({'electrum_path': os.path.join(self.electrum_path, str(limit))})
                self.network.config = self.config
                self.network.bc_mgr = BlockchainManager.from_config(self.config)
                self.server.max_response_size = limit
                self.assertEqual(len(self.raws) - 1, await self._connect_once(bytes_left=10 ** 9))
                self._check_chain_on_disk()

    async def test_gives_up_on_a_server_that_calls_every_reply_too_large(self):
        session = mock.Mock(send_request=mock.AsyncMock(side_effect=aiorpcx.RPCError(-32600, "response too large (over 1 bytes")))
        interface = mock.Mock(session=session, active_protocol_tuple=(1, 6), tip=10 ** 6)
        interface._is_holding_bhi_lock_too_long.return_value = False
        interface.get_block_headers = lambda **kwargs: Interface.get_block_headers(interface, **kwargs)
        with self.assertRaises(aiorpcx.RPCError):
            await interface.get_block_headers(start_height=0, count=2016)
        self.assertLess(session.send_request.call_count, 10)
        # another error is not a reason to try again
        session.send_request = mock.AsyncMock(side_effect=aiorpcx.RPCError(-101, "excessive resource usage"))
        with self.assertRaises(aiorpcx.RPCError):
            await interface.get_block_headers(start_height=0, count=2016)
        self.assertEqual(1, session.send_request.call_count)


class TestPowHashes(argentumTestCase):
    # src/test/algo_hash_tests.cpp in argentum's source: one header, the hash of each algorithm
    HEADER = (struct.pack("<I", 0x20000000)
              + bytes.fromhex("00000000000000000001a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f7")[::-1]
              + bytes.fromhex("0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0")[::-1]
              + struct.pack("<III", 1700000000, 0x1e0fffff, 2083236893))
    KNOWN = {
        argpow.SHA256D: "d842972bea31c6f4ff3c159a59d323d65628e9c1062183e669ba6b7f411408ed",
        argpow.SCRYPT: "6f71ddb42cfade1560774e8f947c3bc21e1b3d074d4aa361be134955b608323c",
        argpow.LYRA2RE2: "9d7ff4203fef8c671a1d2ea40216a2aef640182a50eb6581c5ed49e2e02c44b3",
        argpow.GROESTL: "0b79af4e9f23e7b48c8dea87da82ca03147094af85a668d054058c20b8c6d583",
        argpow.ARGON2D: "afe1902c0ca77b2962f209ba52eb297684714fb27456b0246cac2a84a667c487",
        argpow.YESCRYPT: "f795207dcd74f57107f9afa0c8304bb4d60757ab7529024d35b2b4fcda45c499",
    }
    # Real mainnet blocks, one native (not merge-mined) block per algorithm. Source: the wallet's own headers file, synced
    # from genesis and matched with all 3,695 checkpoints; picked and link-checked (sha256d of each = prev-hash of the
    # next block). The nearest native sha256d block is far below the tip.
    REAL = {
        argpow.SCRYPT: (7_465_247, "0400df235e1c6a7f9ce29201ea83bb2dd42e552f5449e12e6db44aa8460d55f1d2b2f3bab3f9602d572ddfd6"
                        "f1995eac8777b6fec9a96c21ba5931075e2d2c57bb5d42d150ec166b5d2f141b00586b6c"),
        argpow.SHA256D: (6_938_767, "0402a324f735297c81fba3a9accef3744c69f6b3c3ff62f505dcfea58f7df39991c558c463d4cc50bd9c8abe"
                         "479e5d2690e4410be0a26ed06e98cadd686a2662d99d2feebb7050688446611ab6063b38"),
        argpow.LYRA2RE2: (7_472_636, "0404df237066360e90cc4cedb367202e06cd2c2fa5f6ca678cf3b4cd1373581a864a3f92a8f947bfa6ab7a24"
                          "4a880fbcf1311fcaadf59c89af517453934affe9f9f96c284e7d1d6bcf63011d0440811d"),
        argpow.GROESTL: (7_472_643, "0406df237b0ee4defd68468091dcde0a56c1f0f0632455bc0c163218040d30fd754ee141c92007504bebc4fe"
                         "99ac71613ddb4c77935f9de13ff34a7c41aaeb323a8e97aca57e1d6b5bbd1d1bdbe3f8d1"),
        argpow.YESCRYPT: (7_450_058, "040adf2384b6a4854a42ce47ee117aef900206d03025bad2a2c18c57b3de18a3939dffc09952c06f79fff247"
                          "40b95cb7a1ebe7cc3e136150adf7d877499b1a013842f05ad2e80b6b5485011ed6666666"),
        argpow.ARGON2D: (7_450_060, "0408df23e15e9e888a09460bc913d4f0f63f4dd388ab021d1505f427ad2a978d6d97ece6ff565dbedf6fd196"
                         "b09dd36d26b65adbe9e32e7693b1669c8af6d68df169d347d7e80b6bfeee011e0002b838"),
    }

    def test_known_answers(self):
        for algo, want in self.KNOWN.items():
            with self.subTest(algo=argpow.ALGO_NAMES[algo]):
                self.assertEqual(want, argpow.pow_hash(algo, self.HEADER)[::-1].hex())
                # control: another nonce gives another hash
                self.assertNotEqual(want, argpow.pow_hash(algo, self.HEADER[:-1] + b"\x00")[::-1].hex())
        self.assertEqual(6, len({argpow.pow_hash(algo, self.HEADER) for algo in self.KNOWN}))

    def test_real_blocks_meet_their_target(self):
        for algo, (height, raw) in self.REAL.items():
            with self.subTest(algo=argpow.ALGO_NAMES[algo]):
                raw = bytes.fromhex(raw)
                self.assertEqual(algo, argpow.algo_of(int.from_bytes(raw[:4], "little")))
                target = Blockchain.bits_to_target(int.from_bytes(raw[72:76], "little"))
                self.assertLessEqual(int.from_bytes(argpow.pow_hash(algo, raw), "little"), target)
                broken = raw[:76] + bytes([raw[76] ^ 1]) + raw[77:]
                self.assertGreater(int.from_bytes(argpow.pow_hash(algo, broken), "little"), target)

    def test_real_blocks_cover_every_algorithm(self):
        self.assertEqual(set(argpow.ALGO_NAMES), set(self.REAL))

    def test_algo_of(self):
        # argentum's GetAlgo (src/primitives/pureheader.cpp) over nVersion bits 9-11. These are the nVersion VALUES
        # (scrypt 0, sha256d 1), not argentum's ALGO_* enum (sha256d 0, scrypt 1). Values 6 and 7 have no case: scrypt.
        for value, algo in [(0, argpow.SCRYPT), (1, argpow.SHA256D), (2, argpow.LYRA2RE2), (3, argpow.GROESTL),
                            (4, argpow.ARGON2D), (5, argpow.YESCRYPT), (6, argpow.SCRYPT), (7, argpow.SCRYPT)]:
            with self.subTest(value=value):
                self.assertEqual(algo, argpow.algo_of(value << 9))
                # the other fields do not count: merge-mining bit 8, chain ID, BIP9 bits, low bits
                self.assertEqual(algo, argpow.algo_of(value << 9 | 0x20000000 | 0x00df0000 | 0x100 | 0xff | 0xf000))

    def test_self_test(self):
        argpow.self_test()  # the real library
        wrong = mock.Mock()
        wrong.argpow_hash.return_value = 0  # leaves the output zero: a wrong hash
        with mock.patch.object(argpow, "_lib", wrong):
            with self.assertRaises(argpow.ArgpowWrongHash):
                argpow.self_test()
        failing = mock.Mock()
        failing.argpow_hash.return_value = -1
        with mock.patch.object(argpow, "_lib", failing):
            with self.assertRaises(ValueError):
                argpow.pow_hash(argpow.GROESTL, self.HEADER)
        # the module keeps its own copy of the known answers: it must equal argentum's, kept here
        self.assertEqual(self.KNOWN, argpow.KNOWN_ANSWERS)
        self.assertEqual(self.HEADER, argpow.KNOWN_ANSWER_HEADER)

    def test_build_check_uses_only_the_named_file(self):
        # contrib/argpow/build.sh runs argpow.py on the library it just built. It must not fall back to another copy.
        def check(path):
            return subprocess.run([sys.executable, "-I", "-B", argpow.__file__, path], capture_output=True, text=True)
        good = os.path.join(os.path.dirname(argpow.__file__), "libargpow.so")
        r = check(good)
        self.assertEqual(0, r.returncode, r.stderr)
        self.assertIn("6 of 6 known answers", r.stdout)
        r = check("/nonexistent/libargpow.so")
        self.assertNotEqual(0, r.returncode)
        self.assertIn("ArgpowLibraryMissing", r.stderr)

    def test_android_recipe_builds_the_pinned_source(self):
        # contrib/android/p4a_recipes/libargpow downloads argentum's source and runs build.sh on it: both must name the
        # same commit, and the app's requirements must name the recipe, or the APK is built without the library
        root = os.path.dirname(os.path.dirname(os.path.abspath(argpow.__file__)))
        with open(os.path.join(root, "contrib", "argpow", "build.sh")) as f:
            pinned = re.search(r'^ARGENTUM_VERSION="([0-9a-f]{40})"', f.read(), re.M).group(1)
        with open(os.path.join(root, "contrib", "android", "p4a_recipes", "libargpow", "__init__.py")) as f:
            self.assertIn(f'version = "{pinned}"', f.read())
        with open(os.path.join(root, "contrib", "android", "buildozer_qml.spec")) as f:
            requirements = re.search(r'^requirements =\n((?:[ \t]+\S.*\n)+)', f.read(), re.M).group(1)
        self.assertIn("libargpow", [r.strip(" ,\t") for r in requirements.splitlines()])

    def test_environment_names_the_library_first(self):
        # no module reload: a reload makes new classes, and objects made from the old ones (constants.py) stop comparing equal
        with mock.patch.dict(os.environ, {"ELECTRUM_ARGPOW_LIBRARY": "/somewhere/libargpow.so"}):
            self.assertEqual("/somewhere/libargpow.so", argpow._default_library_paths()[0])
        with mock.patch.dict(os.environ, {}):
            os.environ.pop("ELECTRUM_ARGPOW_LIBRARY", None)
            self.assertEqual(os.path.join(os.path.dirname(argpow.__file__), "libargpow.so"),
                             argpow._default_library_paths()[0])

    def test_refuses_what_it_cannot_hash(self):
        with self.assertRaises(ValueError):
            argpow.pow_hash(6, self.HEADER)  # verushash: reserved, not decoded
        with self.assertRaises(ValueError):
            argpow.pow_hash(argpow.SCRYPT, self.HEADER[:79])

    def test_library_name_per_platform(self):
        # the names contrib/argpow/build.sh writes; a PyInstaller app (its spec puts electrum/*.dll, *.dylib in the bundle's
        # top folder) also looks there
        package = os.path.dirname(argpow.__file__)
        with mock.patch.dict(os.environ, {}):
            os.environ.pop("ELECTRUM_ARGPOW_LIBRARY", None)
            for platform, name in (("linux", "libargpow.so"), ("win32", "libargpow.dll"), ("darwin", "libargpow.dylib")):
                with self.subTest(platform=platform), mock.patch.object(argpow.sys, "platform", platform):
                    self.assertEqual([os.path.join(package, name), name], argpow._default_library_paths())
                    with mock.patch.object(argpow.sys, "frozen", True, create=True), \
                            mock.patch.object(argpow.sys, "_MEIPASS", "/bundle", create=True):
                        self.assertEqual([os.path.join(package, name), os.path.join("/bundle", name), name],
                                         argpow._default_library_paths())

    def test_missing_library_is_an_error(self):
        with mock.patch.object(argpow, "_lib", None), \
                mock.patch.object(argpow, "LIBRARY_PATHS", ["/nonexistent/libargpow.so"]):
            with self.assertRaises(argpow.ArgpowLibraryMissing):
                argpow.pow_hash(argpow.LYRA2RE2, self.HEADER)
            self.assertTrue(argpow.pow_hash(argpow.SHA256D, self.HEADER))  # these need no library


class TestPowHashThreads(argentumTestCase):
    """Before hashing runs on several threads: the hashes of libargpow give the same results
    when called from several threads at once. ctypes releases the GIL during the call, so the C code runs in parallel;
    shared buffers or other global state in one of the hashes would give wrong results here."""

    def test_eight_threads_agree_with_one(self):
        import concurrent.futures
        import random
        by_algo = collections.defaultdict(list)
        for raw in TestDigiShield.real_headers():
            algo = argpow.algo_of(int.from_bytes(raw[:4], "little"))
            if len(by_algo[algo]) < 50:
                by_algo[algo].append(raw)
        self.assertEqual(set(argpow.ALGO_NAMES), set(by_algo))
        jobs = [(algo, raw) for algo, raws in by_algo.items() for raw in raws]  # 300 real headers, 50 per algorithm
        want = {job: argpow.pow_hash(*job) for job in jobs}  # one thread
        self.assertEqual(len(jobs), len(set(want.values())))  # all different: a mix-up would show

        def worker(seed):
            order = jobs[:]
            random.Random(seed).shuffle(order)
            return {job: argpow.pow_hash(*job) for job in order}
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(worker, range(8)))
        for got in results:
            self.assertEqual(want, got)


class TestDigiShield(argentumTestCase):
    # argentum's difficulty rule since block 2,977,000: src/pow.cpp DigiShield.
    # Real headers 7,447,104 to 7,451,119: the group below checkpoint 7,449,119 and 2,000 blocks after it (written and
    # checked against the checkpoint).
    FIRST, CHECKPOINT = 7_447_104, 7_449_119
    # Made-up cases, expected bits from argentum's own DigiShield and arith_uint256 compiled unchanged
    # (the same code gives the real bits of all 2,000 blocks above):
    # (prev algo bits or None, prev algo height, last height, mtp last, mtp first, powLimit shift, up, down, local, cap)
    ORACLE = [
        ((0x1e0fffff, 81501, 200000, 13176, 0, 20, 12, 22, 12, False), 0x1e01ef75),  # 256-bit overflow, gap 118,504
        ((0x1e0fffff, 81500, 200000, 13176, 0, 20, 12, 22, 12, False), 0x1e022ae9),  # gap 118,505
        ((0x1e0fffff, 81499, 200000, 13176, 0, 20, 12, 22, 12, False), 0x1e026d80),  # gap 118,506
        ((0x1e0fffff, 705, 1000, 13176, 0, 16, 12, 22, 12, True), 0x1f00ffff),  # testnet cap
        # powLimit 2^256 - 1 (shift 0): the timespan multiply passes 2^256 and its mask decides the result
        ((0x2100ffff, 999, 1000, 10100, 10000, 0, 12, 22, 12, False), 0x1f0eddcd),
        ((0x1e0fffff, 198290, 200000, 13176, 0, 16, 12, 22, 12, True), 0x1f00ffff),  # cap matters: 0x1e3e4873 without
        ((None, 0, 1000, 5000, 0, 20, 12, 22, 12, False), 0x1e0fffff),  # no earlier block of the algorithm
        ((0x1b7fffff, 995, 1000, 2699, 0, 20, 12, 22, 12, False), 0x1b7fffff),  # int64 division toward zero
        ((0x1e0fffff, 990, 1000, 13176, 0, 20, 12, 22, 12, False), 0x1e0fffff),  # clamped to powLimit
    ]

    @classmethod
    def real_headers(cls):
        path = os.path.join(os.path.dirname(__file__), "argentum_headers_7447104.bin")
        with open(path, "rb") as f:
            data = f.read()
        return [data[i:i + 80] for i in range(0, len(data), 80)]

    def test_params_are_argentums(self):
        # src/kernel/chainparams.cpp: powLimit, nMaxAdjustUpV2, nMaxAdjustDown, nLocalDifficultyAdjustment,
        # fCapEasierStepsAtPowLimit (default false, testnet true), nPowTargetSpacingV2, nAveragingInterval, NUM_ALGOS2
        m, t = constants.argentumMainnet.DIGISHIELD, constants.argentumTestnet.DIGISHIELD
        self.assertEqual(argpow.DigiShieldParams(pow_limit=(1 << 256) - 1 >> 20, max_adjust_up=12, max_adjust_down=22,
                                                 local_adjustment=12, cap_easier_steps_at_pow_limit=False,
                                                 start_height=2_977_000), m)
        self.assertEqual(argpow.DigiShieldParams(pow_limit=(1 << 256) - 1 >> 16, max_adjust_up=12, max_adjust_down=22,
                                                 local_adjustment=12, cap_easier_steps_at_pow_limit=True,
                                                 start_height=0, allow_min_difficulty_blocks=True), t)
        self.assertEqual((45, 10, 6), (m.spacing, m.averaging_interval, m.n_algos))
        self.assertEqual((45, 10, 6), (t.spacing, t.averaging_interval, t.n_algos))
        # nBIP146Height (DigiShield from the block after it), fPowAllowMinDifficultyBlocks, nTargetSpacing
        self.assertEqual((2_977_000, False, 45), (m.start_height, m.allow_min_difficulty_blocks, m.target_spacing))
        self.assertEqual((0, True, 45), (t.start_height, t.allow_min_difficulty_blocks, t.target_spacing))
        self.assertEqual(("digishield", "digishield", "easy", "bitcoin"),
                         (constants.argentumMainnet.DIFFICULTY_RULE, constants.argentumTestnet.DIFFICULTY_RULE,
                          constants.argentumRegtest.DIFFICULTY_RULE, constants.BitcoinMainnet.DIFFICULTY_RULE))
        # regtest sets fEasyPow: every block has powLimit, ~0 >> 1; not testnet's rule
        self.assertEqual((1 << 256) - 1 >> 1, constants.argentumRegtest.DIGISHIELD.pow_limit)

    def test_real_blocks_after_the_checkpoint(self):
        # This test gathers the inputs itself (median times, last block of the algorithm) from real headers, so it
        # proves the arithmetic of argpow.digishield_bits, not the wallet's gathering (tested with blockchain.py).
        H = self.real_headers()
        V = [int.from_bytes(h[:4], "little") for h in H]
        T = [int.from_bytes(h[68:72], "little") for h in H]
        B = [int.from_bytes(h[72:76], "little") for h in H]
        last = {}
        for i in range(self.CHECKPOINT - self.FIRST + 1):
            last[argpow.algo_of(V[i])] = i
        checked = 0
        for i in range(self.CHECKPOINT - self.FIRST + 1, len(H)):
            algo, p = argpow.algo_of(V[i]), i - 1
            got = argpow.digishield_bits(
                constants.argentumMainnet.DIGISHIELD, last_height=self.FIRST + p,
                mtp_last=argpow.median_time_past(T[p - 10:p + 1]), mtp_first=argpow.median_time_past(T[p - 70:p - 59]),
                prev_algo=(self.FIRST + last[algo], B[last[algo]]))
            self.assertEqual(B[i], got, f"block {self.FIRST + i}")
            last[algo] = i
            checked += 1
        self.assertEqual(2000, checked)

    def test_oracle_cases(self):
        for (bits, ph, lh, ml, mf, shift, up, down, loc, cap), want in self.ORACLE:
            with self.subTest(prev=ph, last=lh, shift=shift):
                params = argpow.DigiShieldParams(pow_limit=(1 << 256) - 1 >> shift, max_adjust_up=up,
                                                 max_adjust_down=down, local_adjustment=loc,
                                                 cap_easier_steps_at_pow_limit=cap)
                prev = None if bits is None else (ph, bits)
                self.assertEqual(want, argpow.digishield_bits(params, last_height=lh, mtp_last=ml, mtp_first=mf,
                                                              prev_algo=prev))

    def test_no_block_60_below(self):
        # pindexFirst == nullptr (fewer than 60 blocks below the last): powLimit
        params = constants.argentumTestnet.DIGISHIELD
        self.assertEqual(argpow.get_compact(params.pow_limit),
                         argpow.digishield_bits(params, last_height=59, mtp_last=100, mtp_first=None,
                                                prev_algo=(50, 0x1d00ffff)))

    def test_compact(self):
        # argentum's arith_uint256 SetCompact and GetCompact, compared with the wallet's Bitcoin Core copies on real bits
        for h in self.real_headers()[::97]:
            bits = int.from_bytes(h[72:76], "little")
            target = argpow.set_compact(bits)
            self.assertEqual(Blockchain.bits_to_target(bits), target)
            self.assertEqual(bits, argpow.get_compact(target))
            self.assertEqual(Blockchain.target_to_bits(target + 12345), argpow.get_compact(target + 12345))
        self.assertEqual(0x12345600, argpow.set_compact(0x04923456))  # the sign bit is dropped, as SetCompact
        self.assertEqual(0, argpow.set_compact(0x23123456))  # shifted past 256 bits: nothing left, as SetCompact
        self.assertEqual(0, argpow.set_compact(0x01003456))  # size 1: the word shifted right by 16
        self.assertEqual(0x12, argpow.set_compact(0x01123456))

    def test_median_time_past(self):
        # src/chain.h GetMedianTimePast: up to 11 times, sorted, element count / 2
        self.assertEqual(6, argpow.median_time_past([11, 1, 10, 2, 9, 3, 8, 4, 7, 5, 6]))
        self.assertEqual(3, argpow.median_time_past([5, 1, 3, 2]))  # fewer than 11 (near genesis): index 2 of 4
        self.assertEqual(7, argpow.median_time_past([7]))
        with self.assertRaises(ValueError):
            argpow.median_time_past(list(range(12)))
        with self.assertRaises(ValueError):
            argpow.median_time_past([])


class argentumChainCase(argentumTestCase):
    """A mainnet chain with CHECK_POW on, the real headers from TestDigiShield.FIRST, their real merge-mining
    proofs, and blockchain.check_auxpow_work wrapped by a spy that calls it. Holds no tests."""
    FIRST, CHECKPOINT = TestDigiShield.FIRST, TestDigiShield.CHECKPOINT
    GROUP, AFTER = 3694, 3695  # chunk index of the group below the checkpoint, and of the blocks after it
    REAL_AUXPOW_CHECK = staticmethod(blockchain.check_auxpow_work)  # taken before setUp replaces it

    def setUp(self):
        super().setUp()
        self.raws = TestDigiShield.real_headers()
        self.auxpow_calls = []
        self.proofs = {h: proof for h, (header, proof) in TestAuxPow.real_proofs().items()}
        real_check = blockchain.check_auxpow_work

        def spy(header):
            self.auxpow_calls.append(header)
            return real_check(header)
        patches = [mock.patch.object(blockchain, "check_auxpow_work", spy)]  # CHECK_POW: mainnet's own value
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        self.chain = BlockchainManager.from_config(SimpleConfig({'electrum_path': self.electrum_path})).get_best_chain()

    def data(self, first, last, change=None):
        """Padded records of real heights first..last; change(height, bytearray) may alter one."""
        out = b""
        for height in range(first, last + 1):
            raw = bytearray(self.raws[height - self.FIRST])
            if change:
                change(height, raw)
            out += pad_header(bytes(raw))
        return out

    def connect_after(self, data, proofs=True):
        return self.chain.connect_chunk(self.AFTER, data, proofs=self.proofs if proofs else None)

    def verify_after(self, data):
        return self.chain.verify_chunk(self.AFTER, data, self.proofs)

    def store_group(self):
        self.assertEqual(self.CHECKPOINT, self.chain.height())
        self.assertTrue(self.chain.connect_chunk(self.GROUP, self.data(self.FIRST, self.CHECKPOINT)))

class TestDifficultyInChain(argentumChainCase):
    """The difficulty rule through the wallet's own entries: connect_chunk, verify_chunk, can_connect, and
    Blockchain.argentum_expected_bits reading the stored chain. Real mainnet headers (TestDigiShield.FIRST on).
    Merge-mined headers come with their real proofs (TestAuxPow.real_proofs) and get the real check;
    blockchain.check_auxpow_work is wrapped by a spy that calls it and records which headers reached it."""

    def test_the_group_below_the_checkpoint_is_proven_by_the_checkpoints(self):
        # no bits and no work are checked there: the hash links to the checkpoints at both ends are the proof
        self.store_group()
        self.assertEqual([], self.auxpow_calls)
        def other_time(height, raw):
            if height == self.FIRST + 5:
                raw[68] ^= 1
        self.assertFalse(self.chain.connect_chunk(self.GROUP, self.data(self.FIRST, self.CHECKPOINT, other_time)))

    def test_real_blocks_after_the_checkpoint(self):
        self.store_group()
        last = self.FIRST + len(self.raws) - 1
        self.assertTrue(self.connect_after(self.data(self.CHECKPOINT + 1, last)))
        self.assertEqual(last, self.chain.height())
        merge_mined = [h for h in range(self.CHECKPOINT + 1, last + 1)
                       if int.from_bytes(self.raws[h - self.FIRST][:4], "little") & blockchain.AUXPOW_VERSION_BIT]
        self.assertEqual(merge_mined, [header['block_height'] for header in self.auxpow_calls])
        self.assertEqual(636, len(merge_mined))

    def test_wrong_bits_are_refused(self):
        self.store_group()
        last = self.FIRST + len(self.raws) - 1
        heights = {self.CHECKPOINT + 1: "first after the checkpoint", self.CHECKPOINT + 2: "second",
                   self.CHECKPOINT + 70: "first whose medians are all above", self.CHECKPOINT + 1500: "late"}
        mm = next(h for h in range(self.CHECKPOINT + 1, last)
                  if int.from_bytes(self.raws[h - self.FIRST][:4], "little") & blockchain.AUXPOW_VERSION_BIT)
        heights[mm] = "merge-mined"
        for bad, why in heights.items():
            def wrong_bits(height, raw, bad=bad):
                if height == bad:
                    raw[72] ^= 1  # lowest byte of nBits: another, still valid, target
            with self.subTest(why):
                with self.assertRaisesRegex(InvalidHeader, "bits mismatch"):
                    self.verify_after(self.data(self.CHECKPOINT + 1, bad, wrong_bits))
                self.assertFalse(self.connect_after(self.data(self.CHECKPOINT + 1, bad, wrong_bits)))
                self.assertEqual(self.CHECKPOINT, self.chain.height())

    def test_merge_mined_without_proof_is_refused(self):
        self.store_group()
        mm = next(h for h in range(self.CHECKPOINT + 1, self.CHECKPOINT + 100) if h in self.proofs)
        with self.assertRaisesRegex(InvalidHeader, "without its merge-mining proof"):
            self.chain.verify_chunk(self.AFTER, self.data(self.CHECKPOINT + 1, mm))
        self.assertFalse(self.connect_after(self.data(self.CHECKPOINT + 1, mm), proofs=False))
        self.assertEqual(self.CHECKPOINT, self.chain.height())
        self.assertTrue(self.connect_after(self.data(self.CHECKPOINT + 1, mm)))  # control: with the proofs
        header = deserialize_header(self.raws[mm + 1 - self.FIRST], mm + 1)
        nxt = next(h for h in range(mm + 1, mm + 100) if h in self.proofs)
        for h in range(mm + 1, nxt):
            self.assertTrue(self.chain.can_connect(deserialize_header(self.raws[h - self.FIRST], h)))
            self.chain.save_header(deserialize_header(self.raws[h - self.FIRST], h))
        bare = deserialize_header(self.raws[nxt - self.FIRST], nxt)
        self.assertFalse(self.chain.can_connect(bare))  # one by one, without its proof
        self.assertTrue(self.chain.can_connect({**bare, 'auxpow_proof': self.proofs[nxt]}))

    def test_wrong_proof_is_refused(self):
        self.store_group()
        mm = next(h for h in range(self.CHECKPOINT + 1, self.CHECKPOINT + 100) if h in self.proofs)
        proof = bytearray(self.proofs[mm])
        proof[-1] ^= 1  # the parent's nonce
        self.proofs[mm] = bytes(proof)
        with self.assertRaisesRegex(InvalidHeader, "merge-mining proof"):
            self.verify_after(self.data(self.CHECKPOINT + 1, mm))

    def test_native_work_is_checked(self):
        self.store_group()
        native = next(h for h in range(self.CHECKPOINT + 1, self.CHECKPOINT + 100)
                      if not int.from_bytes(self.raws[h - self.FIRST][:4], "little") & blockchain.AUXPOW_VERSION_BIT)
        def other_nonce(height, raw):
            if height == native:
                raw[76] ^= 1
        with self.assertRaisesRegex(InvalidHeader, "insufficient proof of work"):
            self.verify_after(self.data(self.CHECKPOINT + 1, native, other_nonce))

    def test_one_by_one(self):
        self.store_group()
        for height in range(self.CHECKPOINT + 1, self.CHECKPOINT + 301):
            header = deserialize_header(self.raws[height - self.FIRST], height)
            if height in self.proofs:
                header['auxpow_proof'] = self.proofs[height]
            wrong = {**header, 'bits': header['bits'] ^ 1}
            self.assertFalse(self.chain.can_connect(wrong), height)
            self.assertTrue(self.chain.can_connect(header), height)
            self.chain.save_header(header)
        self.assertEqual(self.CHECKPOINT + 300, self.chain.height())

    def test_missing_group_is_not_invalid(self):
        # without the group below the checkpoint the wallet cannot tell: that is no reason to refuse, nor powLimit
        header = deserialize_header(self.raws[self.CHECKPOINT + 1 - self.FIRST], self.CHECKPOINT + 1)
        with self.assertRaises(blockchain.MissingPowContext):
            self.chain.can_connect(header)
        with self.assertRaises(blockchain.MissingPowContext):
            self.connect_after(self.data(self.CHECKPOINT + 1, self.CHECKPOINT + 10))
        self.assertEqual(self.CHECKPOINT, self.chain.height())
        # and at start: the headers file after the checkpoint is kept, not deleted, when the group is missing
        with mock.patch.object(constants.argentumMainnet, "CHECK_POW", False):
            self.chain.save_header(header)
        self.assertEqual(self.CHECKPOINT + 1, BlockchainManager.from_config(
            SimpleConfig({'electrum_path': self.electrum_path})).get_best_chain().height())

    def test_restart_keeps_a_stored_merge_mined_header(self):
        # at start the header after the checkpoint is checked again; stored headers keep no merge-mining proof, so that
        # check must not ask for the work. The real check_auxpow_work refuses a merge-mined header without its proof,
        # and a stored header has none.
        self.store_group()
        header = deserialize_header(self.raws[self.CHECKPOINT + 1 - self.FIRST], self.CHECKPOINT + 1)
        self.assertTrue(header['version'] & blockchain.AUXPOW_VERSION_BIT)  # 7,449,120 is merge-mined
        self.chain.save_header(header)
        with mock.patch.object(blockchain, "check_auxpow_work", self.REAL_AUXPOW_CHECK):
            with self.assertRaises(InvalidHeader):  # control: the real check refuses it
                blockchain.check_auxpow_work(header)
            self.assertEqual(self.CHECKPOINT + 1, BlockchainManager.from_config(
                SimpleConfig({'electrum_path': self.electrum_path})).get_best_chain().height())

    def test_restart_keeps_a_fork_that_cannot_be_checked_yet(self):
        # a fork whose first header cannot be judged without the group below the checkpoint is kept, not deleted
        real = deserialize_header(self.raws[self.CHECKPOINT + 1 - self.FIRST], self.CHECKPOINT + 1)
        other = {**real, 'timestamp': real['timestamp'] + 1}
        with mock.patch.object(constants.argentumMainnet, "CHECK_POW", False):
            self.chain.save_header(other)
            fork = self.chain.fork(real)
        manager = BlockchainManager.from_config(SimpleConfig({'electrum_path': self.electrum_path}))
        self.assertIn(fork.get_id(), manager.blockchains)
        self.assertEqual(2, len(manager.blockchains))

    def test_missing_hash_library_is_not_invalid(self):
        # without libargpow four algorithms cannot be checked: the wallet must stop, not call the headers invalid
        self.store_group()
        header = deserialize_header(self.raws[self.CHECKPOINT + 1 - self.FIRST], self.CHECKPOINT + 1)
        native = next(h for h in range(self.CHECKPOINT + 1, self.CHECKPOINT + 100)
                      if not int.from_bytes(self.raws[h - self.FIRST][:4], "little") & blockchain.AUXPOW_VERSION_BIT
                      and argpow.algo_of(int.from_bytes(self.raws[h - self.FIRST][:4], "little")) >= argpow.LYRA2RE2)
        with mock.patch.object(argpow, "_lib", None), \
                mock.patch.object(argpow, "LIBRARY_PATHS", ["/nonexistent/libargpow.so"]):
            with self.assertRaises(argpow.ArgpowLibraryMissing):
                self.connect_after(self.data(self.CHECKPOINT + 1, native))
            self.assertEqual(self.CHECKPOINT, self.chain.height())
            self.assertTrue(self.connect_after(self.data(self.CHECKPOINT + 1, native - 1)))
            native_header = deserialize_header(self.raws[native - self.FIRST], native)
            with self.assertRaises(argpow.ArgpowLibraryMissing):
                self.chain.can_connect(native_header)

    def test_no_target_per_group(self):
        # argentum has no target per group of 2016: get_target must not hand out Bitcoin's retarget when the check is on
        self.store_group()
        for index in (self.GROUP, self.AFTER):
            with self.subTest(index=index):
                with self.assertRaises(NotImplementedError):
                    self.chain.get_target(index)
        with mock.patch.object(constants.argentumMainnet, "CHECK_POW", False):
            self.assertEqual(0, self.chain.get_target(self.AFTER))  # check off: the stand-in stays

    def test_checkpoint_export_writes_target_zero(self):
        # the export (network.py, export_checkpoints) reaches get_target for every group above the last checkpoint.
        # Made-up groups under a short checkpoint list: the real headers end 16 blocks short of a full group.
        raws = [GENESIS_HEADER] + make_chain(constants.net.GENESIS, 1, [V_SHA256D] * (3 * 2016 - 1))
        net = type('Short', (constants.argentumMainnet,), {
            'KNOWN_BLOCK_HASHES': {}, '_cached_checkpoints': [(block_id(raws[2015]), 0)], 'CHECK_POW': True})
        net.set_as_network()
        path = os.path.join(self.electrum_path, "short")
        chain = BlockchainManager.from_config(SimpleConfig({'electrum_path': path})).get_best_chain()
        with mock.patch.object(net, "CHECK_POW", False):
            for index in (1, 2):
                self.assertTrue(chain.connect_chunk(index, b"".join(
                    pad_header(raw) for raw in raws[index * 2016:(index + 1) * 2016])))
        self.assertEqual(3 * 2016 - 1, chain.height())
        # upstream exports groups 0 to height // 2016 - 1; group 1 is above the last checkpoint, so it takes get_target's
        # computed branch (before this fix it carried Bitcoin's retarget there)
        self.assertEqual([(block_id(raws[i * 2016 + 2015]), 0) for i in range(2)], chain.get_checkpoints())

    def test_chain_work_is_argentums_not_bitcoins(self):
        # with the check on, argentum's own chain work (TestChainWork); Bitcoin's formula never
        # stands in for it (get_target refuses on argentum, test_no_target_per_group)
        self.store_group()
        self.assertEqual(0, self.chain.get_chainwork())  # counted from the block after the checkpoint
        self.assertTrue(self.connect_after(self.data(self.CHECKPOINT + 1, self.CHECKPOINT + 60)))
        self.assertEqual(TestChainWork.SUM_TO_60, self.chain.get_chainwork())
        with mock.patch.object(constants.argentumMainnet, "CHECK_POW", False):
            self.assertEqual(self.CHECKPOINT + 60, self.chain.get_chainwork())  # check off (testnet): the length

    # A chunk is never judged against another branch in the file: verify_chunk compares each header with one stored at
    # its height. The heights of a chunk in flight are not stored, so a gather that read the file there would raise
    # MissingPowContext and fail test_real_blocks_after_the_checkpoint.


class TestPaymentProof(argentumChainCase):
    """A server's proof that a payment is in a block, through verifier.SPV._request_and_verify_single_proof, on the real
    chain after the checkpoint (stored by connect_chunk with every check on). The proof is real: the transaction at
    position 2 of block 7,449,147 and its merkle branch, from an argentum ElectrumX server (public chain data), checked
    against the header's merkle root. Stand-ins: the server's answer (interface.get_merkle_for_transaction), the lock, and the
    wallet object that records a verified payment. The verification and the header read are the wallet's own."""
    HEIGHT, POS = 7_449_147, 2
    TXID = "fa3b4cf29d317360adb16ac64ccf5c0e2a978def34dea0b0912612e0c5e1a26e"
    BRANCH = ["ec05a2d03aea6b41296a09ae1c481bd89c1b45ef2536d80f6728af0378e264bc",
              "3f7af7cc7a0e216efd0a76207c78dbb13d7fed871a8ea33d97a09ade5fb6e7f2",
              "3c2b1dc1ba45924d433458d676e5f0221049f70f872391acbe49cbece145d460"]

    def setUp(self):
        super().setUp()
        self.store_group()
        self.assertTrue(self.connect_after(self.data(self.CHECKPOINT + 1, self.HEIGHT + 5)))

    async def check(self, *, txid=None, pos=None, branch=None, height=None, server_chain=None):
        """The server answers with this proof; returns the payments the wallet was told are verified. server_chain: the
        chain the server is on, if it is not the one the proofs of the wallet are for."""
        txid = txid or self.TXID
        proof = {'block_height': height or self.HEIGHT, 'pos': self.POS if pos is None else pos,
                 'merkle': self.BRANCH if branch is None else branch}
        verified = []
        spv = verifier.SPV.__new__(verifier.SPV)
        spv.logger = logging.getLogger("test")

        async def get_merkle_for_transaction(tx_hash, tx_height):
            return proof

        class Lock:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *exc):
                return False
        chain = self.chain
        spv.blockchain = chain
        spv.interface = SimpleNamespace(get_merkle_for_transaction=get_merkle_for_transaction,
                                        blockchain=lambda: server_chain or chain)
        spv.network = SimpleNamespace(bhi_lock=lambda priority: Lock(), blockchain=lambda: chain,
                                      config=SimpleNamespace(NETWORK_SKIPMERKLECHECK=False))
        spv.wallet = SimpleNamespace(add_verified_tx=lambda tx_hash, info: verified.append((tx_hash, info)))
        spv._requests_sent = spv._requests_answered = 0
        spv._network_request_semaphore = asyncio.Semaphore(1)
        spv.requested_merkle, spv.merkle_roots = {txid}, {}
        self.spv = spv
        await spv._request_and_verify_single_proof(txid, self.HEIGHT)
        return verified

    async def test_real_proof(self):
        verified = await self.check()
        self.assertEqual([self.TXID], [tx_hash for tx_hash, info in verified])
        info = verified[0][1]
        self.assertEqual((self.HEIGHT, self.POS), (info._height, info.txpos))  # height() needs a confirmation count
        self.assertEqual(self.chain.get_hash(self.HEIGHT), info.header_hash)

    async def test_false_proofs(self):
        other = self.BRANCH[0][:-1] + ("0" if self.BRANCH[0][-1] != "0" else "1")
        cases = {
            "another payment": dict(txid="ab" * 32),
            "another position": dict(pos=self.POS + 1),
            "a changed branch": dict(branch=[other] + self.BRANCH[1:]),
            "a shorter branch": dict(branch=self.BRANCH[:-1]),
            "another block": dict(height=self.HEIGHT + 1),
        }
        for name, change in cases.items():
            with self.subTest(name):
                with self.assertRaisesRegex(GracefulDisconnect, "merkle verification failed"):
                    await self.check(**change)

    async def test_server_is_on_another_chain(self):
        # the proof is dropped and asked for again later. A proof that fits only the server's chain is no reason to disconnect.
        # Stand-in: the server's chain. Control: test_real_proof, the same proof with the server on our chain.
        for name, change in {"fits our chain": {}, "does not fit our chain": dict(height=self.HEIGHT + 1)}.items():
            with self.subTest(name):
                self.assertEqual([], await self.check(server_chain=object(), **change))
                self.assertEqual((set(), {}), (self.spv.requested_merkle, self.spv.merkle_roots))

    async def test_chain_changes_while_the_proof_is_checked(self):
        # the check can ask the server for more, and the chain can change meanwhile. Stand-in: the change itself.
        # Control: test_real_proof, the same proof without the change.
        real_check = verifier.verify_tx_is_in_block_with_network_fallback

        async def check_then_reorg(*args, **kwargs):
            await real_check(*args, **kwargs)
            self.spv.blockchain = object()
        with mock.patch.object(verifier, "verify_tx_is_in_block_with_network_fallback", check_then_reorg):
            self.assertEqual([], await self.check())
        self.assertEqual((set(), {}), (self.spv.requested_merkle, self.spv.merkle_roots))

    GONE = "ab" * 32

    def wallet_with_two_verified_payments(self):
        """The real payment, and one above it in a block that our chain does not have. Real: the wallet database and
        AddressSynchronizer. Stand-in: the second payment and its block, made up."""
        adb = AddressSynchronizer(WalletDB('', storage=None, upgrade=False), SimpleConfig({'electrum_path': self.electrum_path}))
        for txid, height, block in ((self.TXID, self.HEIGHT, self.chain.get_hash(self.HEIGHT)), (self.GONE, self.HEIGHT + 1, "cd" * 32)):
            adb.add_verified_tx(txid, TxMinedInfo(_height=height, timestamp=0, txpos=self.POS, header_hash=block))
        self.assertEqual({self.TXID, self.GONE}, set(adb.db.list_verified_tx()))
        return adb

    async def test_stored_proofs_are_checked_at_start(self):
        # the chain changed while the wallet was closed: the payment in a block that is gone is not verified any more.
        # Real: SPV.__init__. Stand-in: the network, which only hands over our chain. Control: the real payment stays verified.
        adb = self.wallet_with_two_verified_payments()
        verifier.SPV(SimpleNamespace(blockchain=lambda: self.chain, interface=None, asyncio_loop=asyncio.get_running_loop()), adb)
        self.assertEqual({self.TXID}, set(adb.db.list_verified_tx()))
        self.assertEqual({self.GONE: self.HEIGHT + 1}, adb.unverified_tx)

    async def test_stored_proofs_are_checked_when_the_server_changes_its_chain(self):
        # Real: SPV._maybe_undo_verifications. Stand-ins: the chain before and the server connection.
        # Control: the real payment stays verified and keeps its proof.
        spv = verifier.SPV.__new__(verifier.SPV)
        spv.logger = logging.getLogger("test")
        spv.wallet = self.wallet_with_two_verified_payments()
        spv.blockchain = object()  # the chain before
        spv.interface = SimpleNamespace(blockchain=lambda: self.chain)
        spv.merkle_roots = {self.TXID: "kept", self.GONE: "asked for again"}
        spv._maybe_undo_verifications()
        self.assertIs(self.chain, spv.blockchain)
        self.assertEqual({self.TXID}, set(spv.wallet.db.list_verified_tx()))
        self.assertEqual({self.GONE: self.HEIGHT + 1}, spv.wallet.unverified_tx)
        self.assertEqual({self.TXID: "kept"}, spv.merkle_roots)


class argentumWebCase(argentumTestCase):
    """A web server on this computer. Holds no tests."""

    async def serve(self, answer) -> int:
        """answer: the handler for every request. Returns the port."""
        app = aiohttp.web.Application()
        app.router.add_route('*', '/{path:.*}', answer)
        runner = aiohttp.web.AppRunner(app)
        await runner.setup()
        self.addAsyncCleanup(runner.cleanup)
        await aiohttp.web.TCPSite(runner, '127.0.0.1', 0).start()
        return runner.addresses[0][1]


class TestAnswerSize(argentumWebCase):
    """The size limit for the answer of a web service, through Network.async_send_http_on_proxy. Real: the wallet's web
    session and a web server on this computer."""

    async def test_limit(self):
        async def answer(request):
            response = aiohttp.web.Response(body=bytes(int(request.query['size'])))
            if 'packed' in request.query:
                response.enable_compression(aiohttp.web.ContentCoding.gzip)
            return response
        url = f"http://127.0.0.1:{await self.serve(answer)}/"
        for packed in ({}, {'packed': '1'}):  # packed, the answer is small until it is unpacked
            with self.subTest(packed=bool(packed)):
                body = await Network.async_send_http_on_proxy('get', url, params={'size': '1000000', **packed})  # control
                self.assertEqual(1_000_000, len(body))
                with self.assertRaisesRegex(aiohttp.ClientPayloadError, "exceeds 1000000 bytes"):
                    await Network.async_send_http_on_proxy('get', url, params={'size': '1000001', **packed})


    async def test_limit_of_the_crash_report(self):
        # Real: BaseCrashReporter.do_post. Stand-in: the object it is called on. Control: a small answer is read.
        async def answer(request):
            return aiohttp.web.Response(body=b" " * size)
        url = f"http://127.0.0.1:{await self.serve(answer)}/"
        size = 0
        self.assertEqual("", await BaseCrashReporter.do_post(None, None, url, "data"))
        size = 1_000_001
        with self.assertRaisesRegex(aiohttp.ClientPayloadError, "exceeds 1000000 bytes"):
            await BaseCrashReporter.do_post(None, None, url, "data")


    async def test_notifier_does_not_read_the_answer(self):
        # the daemon tells a web address of a change at a watched address; that server could answer without end.
        # Real: Notifier._on_address_status. Stand-in: the notifier it runs on. Control: the answer arrives and is logged.
        async def answer(request):
            response = aiohttp.web.StreamResponse()
            await response.prepare(request)
            for i in range(3000):  # 30 seconds, far longer than the test waits
                await response.write(bytes(65536))
                await asyncio.sleep(0.01)
            return response
        url = f"http://127.0.0.1:{await self.serve(answer)}/"
        notifier = SimpleNamespace(watched_addresses={"address": [url]}, logger=logging.getLogger("test"), network=SimpleNamespace(proxy=None))
        with self.assertLogs("test", level="INFO") as logs:
            await asyncio.wait_for(Notifier._on_address_status(notifier, "address", "status"), timeout=5)
        self.assertIn("Got Response for address", "".join(logs.output))


class TestChainOfAConnection(argentumTestCase):
    """Interface moves itself to the chain with the most work that holds the newest header of its server. Stand-ins: the
    chains and the look up (BlockchainManager.check_header has tests of its own)."""

    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.iface = test_network.MockInterface(SimpleConfig({'electrum_path': self.electrum_path}))
        self.old, self.new = (SimpleNamespace(forkpoint=0, height=lambda: 5) for i in range(2))
        self.iface._blockchain, self.iface.tip_header = self.old, {'block_height': 5}
        self.iface.bc_mgr = SimpleNamespace(check_header=lambda header: self.new)

    async def test_not_while_headers_are_handled(self):
        self.iface._bhi_lock_taken_time = time.monotonic()
        util.trigger_callback('blockchain_updated')
        self.assertIs(self.old, self.iface.blockchain())
        self.iface._bhi_lock_taken_time = None  # control
        util.trigger_callback('blockchain_updated')
        self.assertIs(self.new, self.iface.blockchain())

    async def test_others_are_told(self):
        told = []

        def listener(*args):  # kept in a name: the register holds it weakly
            told.append(self.iface.blockchain())
        util.register_callback(listener, ['blockchain_updated'])
        self.iface.bc_mgr.check_header = lambda header: self.old  # control: the chain stays, nobody is told
        self.iface._maybe_reassign_chain_based_on_tip()
        self.assertEqual([], told)
        self.iface.bc_mgr.check_header = lambda header: self.new
        self.iface._maybe_reassign_chain_based_on_tip()
        self.assertEqual([self.new], told)

    async def test_a_closed_connection_does_not_listen(self):
        async def down(interface):
            pass

        async def lost(interface):
            raise GracefulDisconnect("lost")
        self.iface.network.connection_down = down
        util.trigger_callback('blockchain_updated')  # control: while connected it listens
        self.assertIs(self.new, self.iface.blockchain())
        self.iface._blockchain = self.old
        await Interface.handle_disconnect(lost)(self.iface)
        util.trigger_callback('blockchain_updated')
        self.assertIs(self.old, self.iface.blockchain())


class TestWizardLog(argentumTestCase):

    def test_no_password_of_the_proxy(self):
        # Real: the three steps of ServerConnectWizard. Stand-in: the daemon (the one of the wizard's tests).
        wizard = ServerConnectWizard(test_wizard.DaemonMock(SimpleConfig({'electrum_path': self.electrum_path})))
        data = {'autoconnect': True, 'server': '', 'proxy': {'enabled': False, 'user': 'alice', 'password': 'proxy-secret'}}
        for step in (wizard.do_configure_proxy, wizard.do_configure_server, wizard.do_enable_autoconnect):
            with self.subTest(step.__name__):
                with self.assertLogs('electrum.wizard', level='DEBUG') as logs:
                    step(data)
                self.assertNotIn('proxy-secret', '\n'.join(logs.output))
                if step == wizard.do_configure_proxy:  # control: the proxy itself is in the log
                    self.assertIn('alice', '\n'.join(logs.output))


class TestChainWork(argentumChainCase):
    """argentum's chain work (src/chain.cpp GetGeometricMeanPrevWork2, from nBIP146Height), added up from the
    block after the last checkpoint. Expected values: MEASURED by argentum's own code, cut out of chain.cpp and
    arith_uint256.cpp unchanged and compiled, run once on these inputs; here they are constants. The wallet's chain work
    was also compared with that code on every real block from nBIP146Height to the tip of a synced headers file."""
    # the oracle on the 2,000 real blocks after the checkpoint
    WORK = {7_449_120: 0x796437af4e00, 7_449_121: 0x78961d4e4300, 7_449_219: 0x4a57a533d900, 7_451_119: 0xac4ba7f1c000}
    SUM_2000 = 0x342431a3fda5d00
    SUM_TO_60 = 0x19c7ddf54a9e00  # 7,449,120 to 7,449,179

    def window(self, blocks):
        """(version, bits) oldest first -> the window chain_work_of_block takes (algorithm, bits), newest first. Not cut
        to 101: the function itself must look no further than 100 back."""
        return [(argpow.algo_of(v), b) for v, b in reversed(blocks)]

    def test_vectors(self):
        v = {a: 0x24A30004 | a << 9 for a in range(6)}
        cases = {  # the oracle's value for the last block of each made-up sequence
            "target 1, the decay multiply wraps at 2^256": ([(v[a % 6], 0x03000001) for a in range(12)],
                                                            0x66666666666666666666666666666666666666666600),
            "own bits invalid (negative): no work": ([(v[a % 6], 0x1c00ffff) for a in range(20)] + [(v[0], 0x04800001)], 0),
            "another algorithm 99 back still counts": ([(v[1], 0x1b0404cb)] + [(v[0], 0x1c00ffff)] * 99, 0x256500),
            "100 back it does not": ([(v[1], 0x1b0404cb)] + [(v[0], 0x1c00ffff)] * 100, 0x6500),
            "101 back: outside the walk": ([(v[1], 0x1b0404cb)] + [(v[0], 0x1c00ffff)] * 101, 0x6500),
            "one factor: still the 6th root": ([(v[3], 0x1d00ffff)], 0x2800),
        }
        for name, (blocks, want) in cases.items():
            with self.subTest(name):
                self.assertEqual(want, argpow.chain_work_of_block(self.window(blocks)))

    def test_sum_reaches_99_back_from_the_first_block(self):
        # Blockchain._argentum_work_between fills its window below the first block it adds: sha256d 99 back must count
        v = {a: 0x24A30004 | a << 9 for a in range(6)}
        blocks = [(v[1], 0x1b0404cb)] + [(v[0], 0x1c00ffff)] * 99  # the last one is at height 99
        headers = [{'version': ver, 'bits': bits} for ver, bits in blocks]
        self.assertEqual(0x256500, Blockchain._argentum_work_between(lambda h: headers[h], 99, 99))
        self.assertEqual(sum(argpow.chain_work_of_block(self.window(blocks[:i + 1])) for i in range(97, 100)),
                         Blockchain._argentum_work_between(lambda h: headers[h], 97, 99))

    def test_root(self):
        # NthRootOfProduct (the oracle, root mode): exact floor at k^6 and k^6 - 1
        m = argpow.M256
        self.assertEqual(1000, argpow._nth_root_floor(1000 ** 6, 6))
        self.assertEqual(999, argpow._nth_root_floor(1000 ** 6 - 1, 6))
        self.assertEqual(m, argpow._nth_root_floor(m ** 6, 6))
        self.assertEqual(m - 1, argpow._nth_root_floor(m ** 5 * (m - 1), 6))
        self.assertEqual(0, argpow._nth_root_floor(0, 6))

    def test_base_work_flags(self):
        # GetBlockProofBase: 0 when SetCompact flags the bits negative or overflowing, or the target is 0
        self.assertEqual(0, argpow.block_proof_base(0x04800001))  # negative
        self.assertEqual(0, argpow.block_proof_base(0x23000001 | 0x100))  # overflow (size 35)
        self.assertEqual(0, argpow.block_proof_base(0x217fffff))  # overflow (size 33, word above 0xffff): its target
        self.assertNotEqual(0, argpow.set_compact(0x217fffff))  # within 256 bits is not 0, so only the flag gives 0
        self.assertEqual(0, argpow.block_proof_base(0x01003456))  # target 0
        self.assertEqual(0x100010001, argpow.block_proof_base(0x1d00ffff))  # Bitcoin's first target
        self.assertEqual(2 ** 255, argpow.block_proof_base(0x03000001))  # target 1

    def test_real_blocks(self):
        self.store_group()
        self.assertTrue(self.connect_after(self.data(self.CHECKPOINT + 1, self.CHECKPOINT + 2000)))
        self.assertEqual(self.SUM_2000, self.chain.get_chainwork())
        self.assertEqual(0, self.chain.get_chainwork(self.CHECKPOINT))
        for height, work in self.WORK.items():
            self.assertEqual(work, self.chain.get_chainwork(height) - self.chain.get_chainwork(height - 1), height)

    def test_running_totals_by_group(self):
        # the totals kept at group ends (here groups of 100, so that the real sample holds many) give the same sums
        self.store_group()
        self.assertTrue(self.connect_after(self.data(self.CHECKPOINT + 1, self.CHECKPOINT + 2000)))
        with mock.patch.object(blockchain, "CHUNK_SIZE", 100):
            self.assertEqual(self.SUM_2000, self.chain.get_chainwork())
            kept = dict(blockchain._ARGENTUM_CHAINWORK_CACHE)
            self.assertEqual(20, len(kept))  # group ends 7,449,199 ... 7,451,099
            self.assertEqual(self.SUM_TO_60, self.chain.get_chainwork(self.CHECKPOINT + 60))
            with mock.patch.object(blockchain.Blockchain, "_argentum_work_between",
                                   side_effect=AssertionError("summed again")) as summed:
                self.assertEqual(kept[self.chain.get_hash(self.CHECKPOINT + 2000 - 20)],
                                 self.chain.get_chainwork(self.CHECKPOINT + 2000 - 20))  # 7,451,099: a group end
            self.assertEqual(0, summed.call_count)
            self.assertEqual(self.SUM_2000, self.chain.get_chainwork())  # from the kept totals

    def test_look_back_not_stored(self):
        # a headers file from before the checks: blocks after the checkpoint, no group below it
        self.chain.save_chunk(self.AFTER, self.data(self.CHECKPOINT + 1, self.CHECKPOINT + 10))
        self.assertEqual(self.CHECKPOINT + 10, self.chain.height())
        with self.assertRaises(blockchain.MissingPowContext):
            self.chain.get_chainwork()
        self.assertEqual(0, self.chain.get_chainwork(self.CHECKPOINT))  # reads nothing

    def test_no_rule_below_digishield(self):
        p = dataclasses.replace(constants.argentumMainnet.DIGISHIELD, start_height=self.CHECKPOINT + 2)
        self.store_group()
        self.assertTrue(self.connect_after(self.data(self.CHECKPOINT + 1, self.CHECKPOINT + 2)))
        with mock.patch.object(constants.argentumMainnet, "DIGISHIELD", p):
            self.assertEqual(0, self.chain.get_chainwork(self.CHECKPOINT))  # no block counted: no rule needed
            with self.assertRaisesRegex(blockchain.argentumRuleMissing, "no chain work rule for block 7449120"):
                self.chain.get_chainwork()

    def fork_at(self, height, algo):
        """A made-up native header at `height` on the real chain below it, with the bits argentum requires (its nonce
        is not mined: the work check is replaced for it), and the per-block work of it and of the real block there."""
        real = deserialize_header(self.raws[height - self.FIRST], height)
        header = {**real, 'version': 0x24A30004 | algo << 9, 'merkle_root': "11" * 32, 'nonce': 0}
        header['bits'] = self.chain.argentum_expected_bits(header)
        below = [deserialize_header(self.raws[h - self.FIRST], h) for h in range(height - 100, height)]
        hist = [(b['version'], b['bits']) for b in below]
        fork_work = argpow.chain_work_of_block(self.window(hist + [(header['version'], header['bits'])]))
        real_work = argpow.chain_work_of_block(self.window(hist + [(real['version'], real['bits'])]))
        return header, fork_work, real_work

    def test_a_fork_takes_over_on_more_work_not_on_length(self):
        # one block against one block: by length the parent stays (a tie); by argentum's work the fork with more takes
        # over, the one with less does not. At 7,449,139 (a real argon2d block) the six made-up forks give both cases;
        # at 7,449,179 all six have more work than the real block
        height = self.CHECKPOINT + 20
        self.store_group()
        self.assertTrue(self.connect_after(self.data(self.CHECKPOINT + 1, height)))
        found = {}
        for algo in (argpow.LYRA2RE2, argpow.GROESTL, argpow.ARGON2D, argpow.YESCRYPT, argpow.SCRYPT, argpow.SHA256D):
            header, fork_work, real_work = self.fork_at(height, algo)
            if fork_work != real_work:
                found.setdefault(fork_work > real_work, (algo, header))
        self.assertEqual({True, False}, set(found))  # the sample gives both cases
        for more in (False, True):
            algo, header = found[more]
            with self.subTest(more_work=more), mock.patch.object(blockchain, "check_native_work", lambda h, b: None):
                fork = self.chain.fork(header)
                best = self.chain.bc_mgr.get_best_chain()
                self.assertEqual(more, best.get_hash(height) == hash_header(header))
                self.assertEqual(height, best.height())

    def test_cannot_count_yet_is_not_a_crash(self):
        # a chain whose look-back is not stored: no swap (the parent stays, as on equal work), and in the order of
        # chains it comes after every chain that can be counted
        self.store_group()
        height = self.CHECKPOINT + 60
        self.assertTrue(self.connect_after(self.data(self.CHECKPOINT + 1, height)))
        header, fork_work, real_work = self.fork_at(height, argpow.LYRA2RE2)
        with mock.patch.object(blockchain, "check_native_work", lambda h, b: None), \
                mock.patch.object(blockchain.Blockchain, "_swap_with_parent", lambda chain: False):
            fork = self.chain.fork(header)
        mgr = self.chain.bc_mgr
        main = mgr.get_best_chain()
        self.assertEqual([main, fork], list(mgr.blockchains.values()))  # the order the sort starts from

        def work_where(uncounted):  # get_chainwork as it behaves when that chain's look-back is not stored
            def get_chainwork(chain, height=None):
                if chain is uncounted:
                    raise blockchain.MissingPowContext(self.CHECKPOINT)
                return 0  # even no work at all comes before a chain that cannot be counted
            return mock.patch.object(Blockchain, "get_chainwork", get_chainwork)
        for uncounted in (fork, main):
            with work_where(uncounted):
                self.assertFalse(fork._swap_with_parent())
        with work_where(main):  # it goes after the chain that can be counted, though it comes first
            self.assertEqual([fork, main], mgr.get_chains_that_contain_header(height - 1, main.get_hash(height - 1)))


class TestCheckSwitch(argentumTestCase):
    """The check switch itself, read from the classes. The other mining check tests run on mainnet's own value
    (none of them sets CHECK_POW to True), so they fail too when it is off."""

    def test_switch_per_network(self):
        # mainnet on; testnet off, set on the class itself, since it would inherit mainnet's
        # value; regtest inherits testnet's
        self.assertIs(True, constants.argentumMainnet.CHECK_POW)
        self.assertIs(True, constants.net.CHECK_POW)  # the network the tests run on
        self.assertIs(False, constants.argentumTestnet.CHECK_POW)
        self.assertIn("CHECK_POW", vars(constants.argentumTestnet))
        self.assertIs(False, constants.argentumRegtest.CHECK_POW)
        self.assertEqual("bitcoin", constants.BitcoinMainnet.DIFFICULTY_RULE)  # Bitcoin keeps its own rule


class TestChecksOn(argentumChainCase):
    """The checks are on for argentum mainnet only, and argentum forms of upstream's five TestVerifyHeader
    tests (tests/test_blockchain.py) on a real native block after the checkpoint (7,449,124, yescrypt)."""
    BASE = 7_449_124

    def setUp(self):
        super().setUp()
        self.store_group()
        self.assertTrue(self.connect_after(self.data(self.CHECKPOINT + 1, self.BASE - 1)))
        self.header = deserialize_header(self.raws[self.BASE - self.FIRST], self.BASE)
        self.assertEqual(0, self.header['version'] & 0x100)  # native: its own work is checked
        self.prev_hash = self.chain.get_hash(self.BASE - 1)
        self.bits = self.chain.argentum_expected_bits(self.header)

    def verify(self, header, prev_hash=None, **kwargs):
        Blockchain.verify_header(header, prev_hash or self.prev_hash, None, argentum_bits=self.bits, **kwargs)

    def test_valid_header(self):
        self.verify(self.header)

    def test_expected_hash_mismatch(self):
        with self.assertRaisesRegex(InvalidHeader, "hash mismatches with expected"):
            self.verify(self.header, expected_header_hash="foo")

    def test_prev_hash_mismatch(self):
        with self.assertRaisesRegex(InvalidHeader, "prev hash mismatch"):
            self.verify(self.header, prev_hash="foo")

    def test_bits_mismatch(self):
        with self.assertRaisesRegex(InvalidHeader, "bits mismatch"):
            self.verify({**self.header, 'bits': self.bits ^ 1})

    def test_insufficient_pow(self):
        with self.assertRaisesRegex(InvalidHeader, "insufficient proof of work"):
            self.verify({**self.header, 'nonce': 42})


class TestHeaderRules(argentumChainCase):
    """Blockchain.argentum_check_rules, the rules of argentum's ContextualCheckBlockHeader that need no hash
    (src/validation.cpp). A refusal is asserted by the rule's own message: an altered real header also fails its work
    check, so a bare refusal would not show which rule refused it. Base: the real native yescrypt block 7,449,124, which
    carries 0x24A3 (most native blocks of the sample carry 0x23DF), on the real stored chain below it. Rules b and c
    are not in force at the sample's heights (7,650,000 on mainnet): their heights are patched down to reach them, and
    real data above 7,650,000 does not exist yet."""
    BASE = 7_449_124

    def setUp(self):
        super().setUp()
        self.store_group()
        self.assertTrue(self.connect_after(self.data(self.CHECKPOINT + 1, self.BASE - 1)))
        self.base = deserialize_header(self.raws[self.BASE - self.FIRST], self.BASE)
        self.assertEqual((0x24A3, argpow.YESCRYPT, 0), (self.base['version'] >> 16, argpow.algo_of(self.base['version']),
                                                        self.base['version'] & 0x100))
        self.chain.argentum_check_rules(self.base)  # control: the real header passes every rule

    def check(self, header, **kwargs):
        return self.chain.argentum_check_rules(header, **kwargs)

    def with_version(self, version):
        return {**self.base, 'version': version}

    def strict(self, attr, height):
        return mock.patch.object(constants.argentumMainnet, attr, height)

    def test_values_per_network(self):
        # argentum src/kernel/chainparams.cpp: nStrictAlgoFieldHeight 225/505/808, nStrictChainIdHeight 226/506/809,
        # nBlockSequentialAlgo* 227-230/507-510 (regtest 810-813, skipped there by MineBlocksOnDemand), nAuxpowChainId
        # 234/514/817
        main, test, reg = constants.argentumMainnet, constants.argentumTestnet, constants.argentumRegtest
        self.assertEqual((7_650_000, 0, 0x7FFFFFFF), (main.STRICT_ALGO_FIELD_HEIGHT, test.STRICT_ALGO_FIELD_HEIGHT,
                                                      reg.STRICT_ALGO_FIELD_HEIGHT))
        self.assertEqual((7_650_000, 0, 0x7FFFFFFF), (main.AUXPOW_STRICT_CHAIN_ID_HEIGHT,
                                                      test.AUXPOW_STRICT_CHAIN_ID_HEIGHT, reg.AUXPOW_STRICT_CHAIN_ID_HEIGHT))
        self.assertEqual(((1_930_000, 2_032_000, 3, 6), (0, 1, 3, 6), None),
                         (main.SEQUENTIAL_ALGO, test.SEQUENTIAL_ALGO, reg.SEQUENTIAL_ALGO))
        # StrictChainIdField per network: the node's own test, src/test/auxpow_tests.cpp:978-981
        for net, field in ((main, 0x24A3), (test, 0x24A3), (reg, 0x205A)):
            with mock.patch.object(constants, "net", net):
                self.assertEqual(field, auxpow.strict_chain_id_field(), net.NET_NAME)

    def test_algorithm_value(self):
        v = self.base['version'] & ~0xE00
        for value in (6, 7):
            with self.strict("STRICT_ALGO_FIELD_HEIGHT", self.BASE), \
                    self.assertRaisesRegex(InvalidHeader, f"no assigned value: {value}"):
                self.check(self.with_version(v | value << 9))
            with self.strict("STRICT_ALGO_FIELD_HEIGHT", self.BASE + 1):
                self.check(self.with_version(v | value << 9))  # below the height it is read as scrypt, as the node does
        with self.strict("STRICT_ALGO_FIELD_HEIGHT", self.BASE):
            for value in range(6):
                try:
                    self.check(self.with_version(v | value << 9))
                except InvalidHeader as e:  # another algorithm may meet another rule, never this one
                    self.assertNotIn("assigned", str(e))

    def test_chain_id(self):
        other = self.base['version'] & 0xFFFF | 0x23DF << 16  # the chain ID of most real native blocks today
        with self.strict("AUXPOW_STRICT_CHAIN_ID_HEIGHT", self.BASE):
            self.check(self.base)
            with self.assertRaisesRegex(InvalidHeader, "does not carry our chain ID: 0x23df"):
                self.check(self.with_version(other))
            with self.assertRaisesRegex(InvalidHeader, "does not carry our chain ID: -0x"):
                self.check(self.with_version(self.base['version'] | 0x80000000))  # GetChainId is signed
            self.check(self.with_version(1))  # legacy: no chain ID asked of it
            with mock.patch.object(constants.argentumMainnet, "AUXPOW_CHAIN_ID", 0x005A), \
                    self.assertRaisesRegex(InvalidHeader, "does not carry our chain ID: 0x24a3"):
                self.check(self.base)  # the field comes from the network (regtest 0x205A)
        with self.strict("AUXPOW_STRICT_CHAIN_ID_HEIGHT", self.BASE + 1):
            self.check(self.with_version(other))  # below the height any chain ID passes

    def real_chain_ids_refused_from(self, height_patch):
        """Run the rules over the 2,000 real blocks after the checkpoint, as verify_chunk reads them, with the strict
        heights set to the first of them. Returns the heights refused, with their messages."""
        headers, refused = [], {}
        start = self.CHECKPOINT + 1
        with self.strict("STRICT_ALGO_FIELD_HEIGHT", height_patch), \
                self.strict("AUXPOW_STRICT_CHAIN_ID_HEIGHT", height_patch):
            for height in range(start, start + 2000):
                header = deserialize_header(self.raws[height - self.FIRST], height)
                try:
                    self.check(header, chunk_start=start, chunk_headers=headers)
                except InvalidHeader as e:
                    refused[height] = str(e)
                headers.append(header)
        return refused

    def test_real_blocks_under_the_strict_rules(self):
        # MEASURED on real data: with both strict rules moved down, every one of the 2,000 real blocks after the
        # checkpoint that does not carry 0x24A3 is refused for its chain ID, and no other block, for any rule
        start = self.CHECKPOINT + 1
        refused = self.real_chain_ids_refused_from(start)
        expected = {h for h in range(start, start + 2000) if self.raws[h - self.FIRST][2:4] != b"\xa3\x24"}
        self.assertEqual(expected, set(refused))
        self.assertEqual({"block does not carry our chain ID: 0x23df"}, set(refused.values()))
        self.assertEqual(1455, len(refused))  # counted from the sample (0x23DF), not from the code under test
        self.assertEqual({}, self.real_chain_ids_refused_from(constants.argentumMainnet.STRICT_ALGO_FIELD_HEIGHT))

    def run_of(self, algo, count, *, chunk_start=None, top=None, extra=()):
        """A header of `algo` after `count` made-up headers of `algo` (valid in every other rule), on the stored chain.
        Returns (header, chunk_headers)."""
        chunk_start = self.BASE if chunk_start is None else chunk_start
        headers = []
        t = self.base['timestamp']
        for i in range(count):
            headers.append({**self.base, 'version': 0x24A30004 | algo << 9, 'timestamp': t + 45 * i,
                            'block_height': chunk_start + i})
        for i, version in enumerate(extra):
            headers[i]['version'] = version
        header = {**self.base, 'version': 0x24A30004 | algo << 9, 'timestamp': t + 45 * count,
                  'block_height': chunk_start + count}
        return header, headers

    def test_blocks_in_a_row(self):
        last_stored = argpow.algo_of(int.from_bytes(self.raws[self.BASE - 1 - self.FIRST][:4], "little"))
        self.assertEqual(argpow.SHA256D, last_stored)  # read from the sample
        algo = argpow.LYRA2RE2  # not the algorithm of the last stored block: the run starts in the chunk
        header, headers = self.run_of(algo, 6)
        with self.assertRaisesRegex(InvalidHeader, "more than 6 blocks in a row"):
            self.check(header, chunk_start=self.BASE, chunk_headers=headers)
        header, headers = self.run_of(algo, 5)
        self.check(header, chunk_start=self.BASE, chunk_headers=headers)  # the sixth in a row: allowed
        # value 7 is read as scrypt, so it continues a run of scrypt (GetAlgo, not the raw field)
        header, headers = self.run_of(argpow.SCRYPT, 6, extra=[0x24A30004 | 7 << 9])
        with self.assertRaisesRegex(InvalidHeader, "more than 6 blocks in a row"):
            self.check(header, chunk_start=self.BASE, chunk_headers=headers)
        # MaxCount1 from RuleStart1, MaxCount2 from RuleStart2; none at or below RuleStart1
        header, headers = self.run_of(algo, 3)
        h = header['block_height']
        with mock.patch.object(constants.argentumMainnet, "SEQUENTIAL_ALGO", (0, h, 3, 6)), \
                self.assertRaisesRegex(InvalidHeader, "more than 3 blocks in a row"):
            self.check(header, chunk_start=self.BASE, chunk_headers=headers)
        with mock.patch.object(constants.argentumMainnet, "SEQUENTIAL_ALGO", (0, h - 1, 3, 6)):
            self.check(header, chunk_start=self.BASE, chunk_headers=headers)
        header, headers = self.run_of(algo, 6)
        h = header['block_height']
        with mock.patch.object(constants.argentumMainnet, "SEQUENTIAL_ALGO", (h, h, 3, 6)):
            self.check(header, chunk_start=self.BASE, chunk_headers=headers)
        with mock.patch.object(constants.argentumMainnet, "SEQUENTIAL_ALGO", (h - 1, h, 3, 6)), \
                self.assertRaisesRegex(InvalidHeader, "more than 3 blocks in a row"):
            self.check(header, chunk_start=self.BASE, chunk_headers=headers)
        with mock.patch.object(constants.argentumMainnet, "SEQUENTIAL_ALGO", None):
            self.check(header, chunk_start=self.BASE, chunk_headers=headers)  # regtest: no limit

    def test_blocks_in_a_row_reach_into_the_stored_chain(self):
        def algo_at(h):
            return argpow.algo_of(int.from_bytes(self.raws[h - self.FIRST][:4], "little"))
        last = algo_at(self.BASE - 1)
        run = 0
        while algo_at(self.BASE - 1 - run) == last:
            run += 1
        self.assertLessEqual(run, 6)
        header, headers = self.run_of(last, 6 - run)
        with self.assertRaisesRegex(InvalidHeader, "more than 6 blocks in a row"):
            self.check(header, chunk_start=self.BASE, chunk_headers=headers)
        header, headers = self.run_of(last, 5 - run)
        self.check(header, chunk_start=self.BASE, chunk_headers=headers)

    def test_regtest_has_no_limit_and_testnet_has(self):
        genesis_time = 1_700_000_000
        chunk = [{'version': 0x24A30004, 'timestamp': genesis_time + 45 * i, 'block_height': i, 'bits': 0,
                  'prev_block_hash': "00" * 32, 'merkle_root': "00" * 32, 'nonce': 0} for i in range(12)]
        header = {**chunk[-1], 'timestamp': genesis_time + 45 * 12, 'block_height': 12}
        with mock.patch.object(constants, "net", constants.argentumRegtest):
            self.chain.argentum_check_rules(header, chunk_start=0, chunk_headers=chunk)
        with mock.patch.object(constants, "net", constants.argentumTestnet), \
                self.assertRaisesRegex(InvalidHeader, "more than 6 blocks in a row"):
            self.chain.argentum_check_rules(header, chunk_start=0, chunk_headers=chunk)

    def test_one_by_one_a_broken_rule_is_a_refusal(self):
        # can_connect answers yes or no: a header that breaks a rule gives False, never an exception (the restart, which
        # catches only "cannot tell", would stop on one)
        # A REAL block that carries another chain ID (0x23DF): its work is genuine, so with the chain-ID rule moved
        # down to it only that rule can refuse it, and without the rule it is taken. (A made-up chain ID would change
        # the hash and fail the work check too, so it could not show that the rule runs here.)
        h = next(h for h in range(self.BASE, self.FIRST + len(self.raws))
                 if self.raws[h - self.FIRST][2:4] == b"\xdf\x23" and not self.raws[h - self.FIRST][1] & 0x01)
        self.assertTrue(self.connect_after(self.data(self.CHECKPOINT + 1, h - 1)))
        header = deserialize_header(self.raws[h - self.FIRST], h)
        with self.strict("AUXPOW_STRICT_CHAIN_ID_HEIGHT", h):
            with self.assertRaisesRegex(InvalidHeader, "does not carry our chain ID: 0x23df"):
                self.check(header)  # the rule that refuses it
            self.assertIs(False, self.chain.can_connect(header))
        self.assertIs(True, self.chain.can_connect(header))  # control: the same real block, the rule not in force

    def test_a_chunk_with_a_broken_rule_is_refused(self):
        # the same through verify_chunk: the real chunk after the checkpoint holds real blocks with chain ID 0x23DF;
        # with the chain-ID rule moved down to its start, the chunk is refused (setUp took it without the rule)
        data = self.data(self.CHECKPOINT + 1, self.BASE - 1)
        self.assertTrue(any(raw[2:4] == b"\xdf\x23" for raw in self.raws[1 + self.CHECKPOINT - self.FIRST:self.BASE - self.FIRST]))
        with self.strict("AUXPOW_STRICT_CHAIN_ID_HEIGHT", self.CHECKPOINT + 1), \
                self.assertRaisesRegex(InvalidHeader, "does not carry our chain ID: 0x23df"):
            self.verify_after(data)
        with self.strict("AUXPOW_STRICT_CHAIN_ID_HEIGHT", self.CHECKPOINT + 1):
            self.assertFalse(self.connect_after(data))
        self.assertTrue(self.connect_after(data))  # control: the same chunk, the rule not in force

class RealWindow:
    """The toy server's block list for real mainnet heights: only TestDigiShield's window is held."""

    def __init__(self, blocks: dict, tip: int):
        self.blocks, self.tip = blocks, tip

    def __len__(self):
        return self.tip + 1

    def __getitem__(self, height):
        return self.blocks[height]  # KeyError for a height outside the window: the client must not ask for it


class WindowSession(ToyServerSession):
    async def _handle_block_headers(self, start_height, count):
        if start_height in self.svr.withheld:
            raise aiorpcx.RPCError(1, "withheld")
        return await super()._handle_block_headers(start_height, count)


class TestDifficultyFromServer(argentumTestCase):
    """A fresh mainnet wallet syncs above the checkpoint from a server: the real client code over a local connection.
    It must fetch the group below the checkpoint first. Merge-mined headers above the checkpoint carry their real
    proofs and get the real check (check_auxpow_work is wrapped by a spy that calls it)."""
    FIRST, CHECKPOINT = TestDigiShield.FIRST, TestDigiShield.CHECKPOINT

    def setUp(self):
        super().setUp()
        self.config = SimpleConfig({'electrum_path': self.electrum_path})
        self.auxpow_calls = []
        real_check = blockchain.check_auxpow_work

        def spy(header):
            self.auxpow_calls.append(header)
            return real_check(header)
        for p in (mock.patch.object(PaddedRSTransport, "WAIT_FOR_BUFFER_GROWTH_SECONDS", 0),
                  mock.patch.object(blockchain, "check_auxpow_work", spy)):  # CHECK_POW: mainnet's own value
            p.start()
            self.addCleanup(p.stop)

    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.raws = TestDigiShield.real_headers()[:2016 + 300]  # the group and 300 blocks after it
        self.tip = self.FIRST + len(self.raws) - 1
        proofs = {h: proof for h, (header, proof) in TestAuxPow.real_proofs().items()}
        # above the checkpoint: the real proofs. Below it no work is checked (the checkpoints prove the group), and the
        # sample has no proofs there: those merge-mined headers carry another block's proof, which nothing reads.
        stand_in = AUXPOW_HEADER[80:]
        self.server = ToyServer()
        self.server.withheld = set()
        self.server._blocks = RealWindow({self.FIRST + i: SimpleNamespace(
            header=raw + (proofs.get(self.FIRST + i, stand_in) if raw[1] & 0x01 else b""), txids=())
            for i, raw in enumerate(self.raws)}, self.tip)
        self.server.asyncio_server = await aiorpcx.serve_rs(
            lambda *args, **kwargs: WindowSession(*args, toyserver=self.server, **kwargs), "127.0.0.1")
        self.server.server_port = self.server.asyncio_server.sockets[0].getsockname()[1]
        self.network = ToyNetwork(config=self.config)

    async def asyncTearDown(self):
        await self.network.stop()
        await self.server.stop()
        await super().asyncTearDown()

    async def connect(self) -> Interface:
        self.network.interface = interface = Interface(
            network=self.network, server=ServerAddr(host="127.0.0.1", port=self.server.server_port, protocol="t"))
        async with util.async_timeout(20):
            while not interface.got_disconnected.is_set() and self.network.bc_mgr.get_best_chain().height() < self.tip:
                await asyncio.sleep(0.01)
        await interface.close()
        return interface

    async def test_fresh_wallet_fetches_the_group_first(self):
        self.assertIsNone(self.network.bc_mgr.get_best_chain().read_header(self.CHECKPOINT))
        # the headers after the checkpoint must come in as a chunk, with their proofs: if that chunk failed, the client
        # would fall back to one header at a time (interface.sync_until -> step) and still arrive, only slowly
        real_connect, results = blockchain.Blockchain.connect_chunk, []

        def connect_spy(chain, idx, data, **kwargs):
            ok = real_connect(chain, idx, data, **kwargs)
            results.append((idx, ok))
            return ok
        with mock.patch.object(blockchain.Blockchain, "connect_chunk", connect_spy):
            await self.connect()
        self.assertIn((self.CHECKPOINT // 2016 + 1, True), results)
        self.assertNotIn(False, [ok for idx, ok in results])
        chain = BlockchainManager.from_config(self.config).get_best_chain()
        self.assertEqual(self.tip, chain.height())
        self.assertEqual(block_id(self.raws[0]), chain.get_hash(self.FIRST))  # the group is stored
        self.assertEqual(block_id(self.raws[-1]), chain.get_hash(self.tip))
        self.assertEqual({}, self.network.argentum_warnings.get())  # a normal sync shows no warning
        merge_mined = [self.FIRST + i for i, raw in enumerate(self.raws) if i >= 2016 and raw[1] & 0x01]
        # each merge-mined header reaches the work check (some more than once: the client looks at the first header
        # after the checkpoint again), and no other header does
        self.assertEqual(merge_mined, sorted({header['block_height'] for header in self.auxpow_calls}))
        self.assertGreater(len(merge_mined), 0)

    async def test_a_new_block_that_is_merge_mined(self):
        # a wallet that is in sync gets one new block, with its proof, and takes it from the announcement alone. Without the
        # proof it would ask for a whole group. Control: test_fresh_wallet_fetches_the_group_first, where groups are asked for.
        tip = max(i for i, raw in enumerate(self.raws) if raw[1] & 0x01)
        self.assertGreater(tip, 2016)  # above the checkpoint, so its proof is checked
        blocks, self.tip = self.server._blocks.blocks, self.FIRST + tip - 1
        self.server._blocks = RealWindow(blocks, self.tip)
        await self.connect()
        self.auxpow_calls.clear()
        self.tip += 1
        self.server._blocks = RealWindow(blocks, self.tip)
        with mock.patch.object(blockchain.Blockchain, "connect_chunk") as group:
            interface = await self.connect()
        group.assert_not_called()
        self.assertEqual(block_id(self.raws[tip]), self.network.bc_mgr.get_best_chain().get_hash(self.tip))
        self.assertEqual({self.tip}, {header['block_height'] for header in self.auxpow_calls})
        self.assertEqual(blocks[self.tip].header[80:], interface.tip_header['auxpow_proof'])

    async def test_a_single_header_keeps_its_proof(self):
        # Real: Interface.get_block_header. Stand-in: the session, which hands over a real header with its proof.
        height, (header, proof) = next(iter(TestAuxPow.real_proofs().items()))

        async def send_request(method, params, timeout):
            return (header + proof).hex()
        interface = test_network.MockInterface(self.config)
        interface.network.get_network_timeout_seconds = lambda kind: 5
        interface.session = SimpleNamespace(send_request=send_request)
        got = await Interface.get_block_header(interface, height, mode=ChainResolutionMode.CATCHUP)
        self.assertEqual((block_id(header), proof), (hash_header(got), got['auxpow_proof']))

    async def test_protocol_asked_of_the_server(self):
        # before 1.6 a server sends headers as one string, which cannot be cut where merge-mining proofs are in it
        asked = []
        real = ToyServerSession._handle_server_version

        async def handler(session, client_name='', protocol_version=None, *args):
            asked.append(protocol_version)
            return await real(session, client_name, protocol_version, *args)
        with mock.patch.object(ToyServerSession, "_handle_server_version", handler):
            await self.connect()
        self.assertEqual([['1.6', '1.6']], asked)
        self.assertEqual('1.4', version.PROTOCOL_VERSION_MIN)  # control: what Electrum asks for

    async def test_group_requested_elsewhere_is_not_taken_as_stored(self):
        # request_chunk_below_max_checkpoint returns at once when that group is already being fetched (by the payment
        # verifier): the interface must see that the group is still missing and stop. No connection is needed for
        # that path, so the interface is built without one; the fetch itself is test_fresh_wallet_fetches_the_group_first.
        interface = Interface.__new__(Interface)
        interface.logger = logging.getLogger("test")
        interface._blockchain = self.network.bc_mgr.get_best_chain()
        interface.requested_chunks = {self.CHECKPOINT // 2016}
        with self.assertRaises(GracefulDisconnect):
            await interface._fetch_pow_context()
        self.assertIsNone(interface._blockchain.read_header(self.CHECKPOINT))

    async def test_server_that_withholds_the_group(self):
        self.server.withheld.add(self.FIRST)
        interface = await self.connect()
        self.assertTrue(interface.got_disconnected.is_set())
        chain = BlockchainManager.from_config(self.config).get_best_chain()
        self.assertEqual(self.CHECKPOINT, chain.height())  # nothing above the checkpoint was taken
        self.assertEqual([], self.auxpow_calls)

    async def connect_until_stuck(self, below: int) -> None:
        """Connect until the client is disconnected, reaches the tip, or holds at `below` or higher, unchanged for one
        second (a client that took the lie would go on to the tip within that time)."""
        self.network.interface = interface = Interface(
            network=self.network, server=ServerAddr(host="127.0.0.1", port=self.server.server_port, protocol="t"))
        chain = self.network.bc_mgr.get_best_chain
        last, since, seen = None, None, []
        try:
            async with util.async_timeout(30):
                while not interface.got_disconnected.is_set() and chain().height() < self.tip:
                    height = chain().height()
                    if height != last:
                        last, since = height, time.monotonic()
                        seen.append(height)
                    elif height >= below and time.monotonic() - since >= 1.0:
                        break
                    await asyncio.sleep(0.01)
        except TimeoutError:
            raise AssertionError(f"no steady state; heights seen: {seen[:10]} ... {seen[-10:]} ({len(seen)})")
        finally:
            await interface.close()

    async def test_run_without_checkpoints_is_refused(self):
        # not supported: refused before any header is judged, with a clear message
        with mock.patch.object(constants.argentumMainnet, "_cached_checkpoints", []), \
                self.assertLogs(level="INFO") as logs:
            interface = await self.connect()
        self.assertTrue(interface.got_disconnected.is_set())
        self.assertTrue(any("a run without checkpoints at or above it is not supported" in line for line in logs.output),
                        logs.output)
        self.assertIsNone(BlockchainManager.from_config(self.config).get_best_chain().read_header(self.CHECKPOINT + 1))

    LIES = {  # what the server changes in the real header at the height lied about; the rule that must refuse it
        "bits": lambda raw, proof: (raw[:72] + bytes([raw[72] ^ 1]) + raw[73:], proof),
        "native work (nonce)": lambda raw, proof: (raw[:76] + bytes([raw[76] ^ 1]) + raw[77:], proof),
        "merge-mining proof (parent nonce)": lambda raw, proof: (raw, proof[:-1] + bytes([proof[-1] ^ 1])),
        "no merge-mining proof": lambda raw, proof: (raw, b""),
    }

    async def test_a_server_that_lies(self):
        # each lie at one height above the checkpoint: the real client stores the blocks before it and never the lie
        for name in self.LIES:
            merge_mined = "merge-mining" in name
            # near the checkpoint: after the chunk with the lie fails, the client fetches one header at a time from the
            # start of that chunk, about 4 a second here
            lie_height = next(h for h in range(self.CHECKPOINT + 20, self.tip)
                              if bool(self.raws[h - self.FIRST][1] & 0x01) == merge_mined)
            change = self.LIES[name]
            with self.subTest(name):
                self.config = SimpleConfig({'electrum_path': os.path.join(self.electrum_path, "lie%d" % len(name))})
                await self.network.stop()
                self.network = ToyNetwork(config=self.config)
                served = self.server._blocks.blocks
                real = served[lie_height]
                raw, proof = real.header[:80], real.header[80:]
                bad_raw, bad_proof = change(raw, proof)
                served[lie_height] = SimpleNamespace(header=bad_raw + bad_proof, txids=())
                try:
                    await self.connect_until_stuck(lie_height - 1)
                finally:
                    served[lie_height] = real
                chain = BlockchainManager.from_config(self.config).get_best_chain()
                self.assertEqual(block_id(self.raws[lie_height - 1 - self.FIRST]), chain.get_hash(lie_height - 1))
                self.assertLess(chain.height(), lie_height)  # the lie is not stored
                self.assertFalse(any(b.check_hash(lie_height, block_id(bad_raw))
                                     for b in BlockchainManager.from_config(self.config).blockchains.values()))

    async def test_server_that_sends_a_wrong_group(self):
        wrong = bytearray(self.raws[1000])
        wrong[68] ^= 1  # another time: the links to the checkpoints break
        self.server._blocks.blocks[self.FIRST + 1000] = SimpleNamespace(header=bytes(wrong), txids=())
        interface = await self.connect()
        self.assertTrue(interface.got_disconnected.is_set())
        chain = BlockchainManager.from_config(self.config).get_best_chain()
        self.assertEqual(self.CHECKPOINT, chain.height())
        self.assertIsNone(chain.read_header(self.FIRST))  # the wrong group was not stored


class TestDifficultyOtherNetworks(argentumTestCase):
    """Testnet's two min-difficulty rules, regtest's easy rule, and mainnet below DigiShield, through
    Blockchain.argentum_expected_bits over a stored chain of made-up headers (no real testnet headers exist here).
    The expected answers here are DERIVED from reading src/pow.cpp (GetNextWorkRequired, GetLastBlockIndexForAlgo).
    The two testnet rules were also MEASURED, outside this suite, on argentum's real testnet (blocks 1 to 123, read from
    a node): the wallet's code gives the real bits of all 123; without the walk's skip 2 blocks differ,
    without both rules 12."""
    NET = constants.argentumTestnet

    def chain_of(self, rows):
        """rows: (version, time, bits) for heights 0, 1, ...; saved without checks."""
        self.n_chains = getattr(self, "n_chains", 0) + 1  # each chain in a folder of its own
        path = os.path.join(self.electrum_path, "chain%d" % self.n_chains)
        chain = BlockchainManager.from_config(SimpleConfig({'electrum_path': path})).get_best_chain()
        prev = "00" * 32
        for height, (version, time_, bits) in enumerate(rows):
            header = {'version': version, 'prev_block_hash': prev, 'merkle_root': "11" * 32, 'timestamp': time_,
                      'bits': bits, 'nonce': height, 'block_height': height}
            chain.save_header(header)
            prev = hash_header(header)
        return chain

    def next_header(self, chain, version, time_):
        height = chain.height() + 1
        return {'version': version, 'prev_block_hash': chain.get_hash(height - 1), 'merkle_root': "11" * 32,
                'timestamp': time_, 'bits': 0, 'nonce': 0, 'block_height': height}

    V = {algo: 0x20000000 | algo << 9 for algo in range(6)}  # header values: scrypt 0, sha256d 1, ...

    def rows(self, n, gap=45):
        """n blocks, the six algorithms in turn, `gap` seconds apart, each with its own bits."""
        return [(self.V[h % 6], 1_700_000_000 + h * gap, 0x1d00ffff + h) for h in range(n)]

    def test_min_difficulty_block(self):
        p = constants.net.DIGISHIELD
        limit = argpow.get_compact(p.pow_limit)
        rows = self.rows(100)
        chain = self.chain_of(rows)
        last_time = rows[-1][1]
        self.assertEqual(limit, chain.argentum_expected_bits(self.next_header(chain, self.V[2], last_time + 91)))
        self.assertNotEqual(limit, chain.argentum_expected_bits(self.next_header(chain, self.V[2], last_time + 90)))

    def test_walk_skips_min_difficulty_blocks(self):
        rows = self.rows(100)
        # the last sha256d block before the tip (height 97) is a min-difficulty block: more than 90 s after its parent
        rows[97] = (rows[97][0], rows[96][1] + 91, rows[97][2])
        rows[98:] = [(v, t + 91, b) for v, t, b in rows[98:]]
        chain = self.chain_of(rows)
        new = self.next_header(chain, self.V[1], rows[-1][1] + 45)
        times = [r[1] for r in rows]
        def expected(prev_height):
            return argpow.digishield_bits(constants.net.DIGISHIELD, last_height=99,
                                          mtp_last=argpow.median_time_past(times[89:100]),
                                          mtp_first=argpow.median_time_past(times[29:40]),
                                          prev_algo=(prev_height, rows[prev_height][2]))
        self.assertNotEqual(expected(97), expected(91))  # control: the choice changes the answer
        self.assertEqual(expected(91), chain.argentum_expected_bits(new))
        with mock.patch.object(constants.argentumTestnet, "DIGISHIELD",
                               dataclasses.replace(constants.net.DIGISHIELD, allow_min_difficulty_blocks=False)):
            self.assertEqual(expected(97), chain.argentum_expected_bits(new))  # mainnet does not skip

    def test_window_offsets(self):
        rows = self.rows(100)
        rows = [(v, t + (h * h) % 37, b) for h, (v, t, b) in enumerate(rows)]  # uneven times
        chain = self.chain_of(rows)
        times = [r[1] for r in rows]
        new = self.next_header(chain, self.V[4], rows[-1][1] + 45)
        want = argpow.digishield_bits(constants.net.DIGISHIELD, last_height=99,
                                      mtp_last=argpow.median_time_past(times[89:100]),
                                      mtp_first=argpow.median_time_past(times[29:40]), prev_algo=(94, rows[94][2]))
        self.assertEqual(want, chain.argentum_expected_bits(new))

    def test_near_genesis(self):
        limit = argpow.get_compact(constants.net.DIGISHIELD.pow_limit)
        chain = self.chain_of(self.rows(30))
        # fewer than 60 blocks below the last: no pindexFirst, powLimit
        self.assertEqual(limit, chain.argentum_expected_bits(self.next_header(chain, self.V[0], self.rows(30)[-1][1] + 45)))
        # no earlier block of the algorithm at all (value 5 shows up at heights 5, 11, ...; value 6 reads as scrypt):
        rows = [(self.V[1], 1_700_000_000 + h * 45, 0x1d00ffff) for h in range(100)]
        chain2 = self.chain_of(rows)
        self.assertEqual(limit, chain2.argentum_expected_bits(self.next_header(chain2, self.V[5], rows[-1][1] + 45)))

    def test_regtest_is_easy(self):
        constants.argentumRegtest.set_as_network()
        rows = self.rows(100)
        chain = self.chain_of(rows)
        # 45 s after the last block: not a min-difficulty block, so fEasyPow is the only reason for powLimit here
        new = self.next_header(chain, self.V[1], rows[-1][1] + 45)
        self.assertEqual(0x207fffff, chain.argentum_expected_bits(new))
        with mock.patch.object(constants.argentumRegtest, "DIFFICULTY_RULE", "digishield"):  # control
            self.assertNotEqual(0x207fffff, chain.argentum_expected_bits(new))

    def test_mainnet_below_digishield_has_no_rule(self):
        net = type('NoCheckpoints', (constants.argentumMainnet,),
                   {'_cached_checkpoints': [], 'KNOWN_BLOCK_HASHES': {}, 'CHECK_POW': True})
        net.set_as_network()
        chain = self.chain_of(self.rows(100))
        new = self.next_header(chain, self.V[1], self.rows(100)[-1][1] + 45)
        # a run without checkpoints is not supported: "cannot tell", never "invalid", because
        # the restart deletes a headers file whose first header after the checkpoint is invalid
        with self.assertRaisesRegex(blockchain.argentumRuleMissing, "no difficulty rule .* not supported"):
            chain.argentum_expected_bits(new)
        with self.assertRaises(blockchain.argentumRuleMissing):
            chain.can_connect(new)
        # the restart: with this made-up chain's genesis as the network's, block 1 links, and only the rule is missing
        net.GENESIS = hash_header(chain.read_header(0))
        height = chain.height()
        restarted = BlockchainManager.from_config(SimpleConfig({'electrum_path': os.path.join(
            self.electrum_path, "chain%d" % self.n_chains)})).get_best_chain()
        self.assertEqual(height, restarted.height())  # the headers file is kept


MERGED_MINING_HEADER = b"\xfa\xbemm"
V_AUX_SHA256D = 0x24A30004 | 1 << 9 | 1 << 8  # our chain ID 0x24A3, sha256d, merge-mined
V_AUX_SCRYPT = 0x24A30004 | 1 << 8


def merkle_root_of(leaf: bytes, branch, index: int) -> bytes:
    """src/auxpow.cpp CheckMerkleBranch, written again here from the source (internal byte order)."""
    for entry in branch:
        leaf = sha256d(entry + leaf) if index & 1 else sha256d(leaf + entry)
        index >>= 1
    return leaf


def expected_index(nonce: int, chain_id: int, h: int) -> int:
    """src/auxpow.cpp getExpectedIndex, written again here (uint32 arithmetic)."""
    r = (nonce * 1103515245 + 12345) & 0xffffffff
    r = (r + chain_id) & 0xffffffff
    r = (r * 1103515245 + 12345) & 0xffffffff
    return r % (1 << h)


def compact_size(n: int) -> bytes:
    if n < 253:
        return bytes([n])
    if n <= 0xffff:
        return b"\xfd" + struct.pack("<H", n)
    return b"\xfe" + struct.pack("<I", n)


def make_coinbase(script_sig: bytes, *, witness: bool = False, inputs: int = 1) -> Tuple[bytes, bytes]:
    """A parent coinbase: (serialized transaction, txid in internal byte order). The txid never covers a witness."""
    vin = compact_size(inputs) + (bytes(32) + b"\xff" * 4 + compact_size(len(script_sig)) + script_sig
                                  + b"\xff" * 4) * inputs
    # no inputs: no outputs either, so that the node's reader takes the 0 after the empty input list as "no flags"
    vout = b"\x01" + bytes(8) + b"\x01\x51" if inputs else b"\x00"
    base = struct.pack("<i", 1) + vin + vout + bytes(4)
    txid = sha256d(base)
    if not witness:
        return base, txid
    return struct.pack("<i", 1) + b"\x00\x01" + vin + vout + (b"\x01\x20" + bytes(32)) * inputs + bytes(4), txid


def make_auxpow(header80: bytes, *, chain_branch_len: int = 3, nonce: int = 7, written_nonce: int = None,
                index_shift: int = 0, script=None, parent_version: int = 0x20000000, algo: int = argpow.SHA256D,
                mine: Optional[bool] = True, parent_branch=(), witness: bool = False, inputs: int = 1,
                size_override: int = None, with_header: bool = True, tamper_parent_root: bool = False) -> bytes:
    """A valid merge-mining proof for header80, built from scratch like the node's CAuxpowBuilder
    (src/test/auxpow_tests.cpp). Arguments break one rule at a time."""
    chain_id = struct.unpack("<i", header80[:4])[0] // 65536 if struct.unpack("<i", header80[:4])[0] >= 0 \
        else -((-struct.unpack("<i", header80[:4])[0]) // 65536)
    h = chain_branch_len
    index = (expected_index(nonce, chain_id, h) + index_shift) % (1 << h) if h else 0
    chain_branch = [bytes([0x40 + i]) * 32 for i in range(h)]
    root = merkle_root_of(sha256d(header80), chain_branch, index)
    data = (MERGED_MINING_HEADER if with_header else b"") + root[::-1] + struct.pack(
        "<II", (1 << h) if size_override is None else size_override, nonce if written_nonce is None else written_nonce)
    script_sig = script(data) if script else bytes([len(data)]) + data
    coinbase, txid = make_coinbase(script_sig, witness=witness, inputs=inputs)
    parent_root = merkle_root_of(txid, list(parent_branch), 0)
    if tamper_parent_root:
        parent_root = bytes([parent_root[0] ^ 1]) + parent_root[1:]
    parent = bytearray(struct.pack("<I", parent_version) + bytes(32) + parent_root + struct.pack("<III", 1, 0x207fffff, 0))
    if mine is not None:  # True: the parent meets the block's target under the block's algorithm; False: it does not
        target = Blockchain.bits_to_target(int.from_bytes(header80[72:76], "little"))
        while (int.from_bytes(argpow.pow_hash(algo, bytes(parent)), "little") <= target) != mine:
            parent[76:80] = (int.from_bytes(parent[76:80], "little") + 1).to_bytes(4, "little")
    return (coinbase + bytes(32) + compact_size(len(parent_branch)) + b"".join(parent_branch) + bytes(4)
            + compact_size(h) + b"".join(chain_branch) + struct.pack("<i", index) + bytes(parent))


def made_up_header(version: int = V_AUX_SHA256D, bits: int = 0x207fffff) -> bytes:
    return struct.pack("<I", version) + bytes([0x11]) * 64 + struct.pack("<III", 1_800_000_000, bits, 0)


class TestAuxPow(argentumTestCase):
    """argentum's merge-mining proof: src/auxpow.cpp CAuxPow::check, src/validation.cpp CheckAuxPowProofOfWork and
    CheckStrictChainIdProof. Real proofs: tests/argentum_auxpow_7449120.bin (636, from an argentum ElectrumX server, headers
    equal to the headers file). Made-up proofs (make_auxpow) break one rule each: those refusals are DERIVED from the source."""
    FIRST = TestDigiShield.FIRST

    @classmethod
    def real_proofs(cls):
        path = os.path.join(os.path.dirname(__file__), "argentum_auxpow_7449120.bin")
        with open(path, "rb") as f:
            data = f.read()
        headers = TestDigiShield.real_headers()
        out, i = {}, 0
        while i < len(data):
            height, n = struct.unpack("<IH", data[i:i + 6])
            out[height] = (headers[height - cls.FIRST], data[i + 6:i + 6 + n])
            i += 6 + n
        return out

    def check(self, header80, proof, height=7_449_200):
        auxpow.check_merge_mined(header80, height, proof)

    def test_real_proofs(self):
        proofs = self.real_proofs()
        self.assertEqual(636, len(proofs))
        algos = collections.Counter()
        for height, (header, proof) in proofs.items():
            with self.subTest(height=height):
                self.assertEqual(len(proof), auxpow.parse(proof).length)  # nothing left over
                self.check(header, proof, height)
                algos[argpow.algo_of(int.from_bytes(header[:4], "little"))] += 1
        self.assertEqual({argpow.SCRYPT: 313, argpow.SHA256D: 323}, dict(algos))

    def test_the_parent_hash_is_of_the_blocks_algorithm(self):
        # a real scrypt block and a real sha256d block side by side: each parent meets the target under its own block's
        # algorithm only (the two numberings must not be mixed)
        proofs = self.real_proofs()
        for algo, other in ((argpow.SCRYPT, argpow.SHA256D), (argpow.SHA256D, argpow.SCRYPT)):
            with self.subTest(algo=argpow.ALGO_NAMES[algo]):
                header, proof = next(p for p in proofs.values() if argpow.algo_of(int.from_bytes(p[0][:4], "little")) == algo)
                parent = auxpow.parse(proof).parent_header
                target = Blockchain.bits_to_target(int.from_bytes(header[72:76], "little"))
                self.assertLessEqual(int.from_bytes(argpow.pow_hash(algo, parent), "little"), target)
                self.assertGreater(int.from_bytes(argpow.pow_hash(other, parent), "little"), target)
                self.check(header, proof)

    def test_changed_real_proof_is_refused(self):
        header, proof = next(iter(self.real_proofs().values()))
        p = auxpow.parse(proof)
        for name, offset in (("coinbase script", p.script_offset), ("chain branch", p.chain_branch_offset),
                             ("chain index", p.chain_index_offset), ("parent merkle root", p.parent_offset + 36),
                             ("parent nonce", p.parent_offset + 76)):
            with self.subTest(name):
                changed = bytearray(proof)
                changed[offset] ^= 1
                with self.assertRaises(auxpow.AuxPowError):
                    self.check(header, bytes(changed))
        changed = bytearray(header)
        changed[76] ^= 1  # the block itself: its hash is in the chain merkle tree
        with self.assertRaisesRegex(auxpow.AuxPowError, "missing chain merkle root"):
            self.check(bytes(changed), proof)

    def test_ignored_fields(self):
        # hashBlock and nIndex are read and not used (src/auxpow.h): changing them changes nothing
        header, proof = next(iter(self.real_proofs().values()))
        p = auxpow.parse(proof)
        changed = bytearray(proof)
        changed[p.hash_block_offset] ^= 0xff
        changed[p.index_offset] ^= 0x05
        self.check(header, bytes(changed))

    def test_made_up_proof_passes(self):
        # control for every made-up refusal below
        header = made_up_header()
        self.check(header, make_auxpow(header))
        self.check(header, make_auxpow(header, chain_branch_len=30))  # the longest allowed chain branch
        self.check(header, make_auxpow(header, chain_branch_len=0))
        self.check(header, make_auxpow(header, with_header=False))  # old form: root in the first 20 bytes
        scrypt_header = made_up_header(V_AUX_SCRYPT)
        self.check(scrypt_header, make_auxpow(scrypt_header, algo=argpow.SCRYPT))
        # the parent's own merkle branch has no length limit (only the chain branch has)
        self.check(header, make_auxpow(header, parent_branch=[bytes([i]) * 32 for i in range(40)]))

    def test_made_up_refusals(self):
        # each case breaks one rule of a valid made-up proof; the message is the rule's own (src/auxpow.cpp, validation.cpp)
        header = made_up_header()
        def root_at(start):  # where the root starts, without a mining header before it
            return lambda data: bytes([start - 2]) + bytes(start - 2) + bytes([len(data)]) + data
        cases = [
            ("chain merkle branch too long", dict(chain_branch_len=31)),
            ("merkle branch size does not match", dict(size_override=4)),
            ("wrong index", dict(index_shift=1)),  # the block in another slot of the chain tree
            ("wrong index", dict(written_nonce=10)),  # a nonce that the slot was not chosen for
            ("merkle root incorrect", dict(tamper_parent_root=True)),
            ("coinbase has no inputs", dict(inputs=0)),
            ("must start in the first 20 bytes", dict(with_header=False, script=root_at(21))),
            ("parent block has auxpow version", dict(parent_version=0x20000100)),
            ("proof of work", dict(mine=False)),
            ("missing chain merkle tree size and nonce", dict(script=lambda d: bytes([len(d) - 1]) + d[:-1])),
        ]
        for message, kwargs in cases:
            with self.subTest(message, **{k: str(v)[:20] for k, v in kwargs.items()}):
                with self.assertRaisesRegex(auxpow.AuxPowError, message):
                    self.check(header, make_auxpow(header, **kwargs))
        self.check(header, make_auxpow(header, with_header=False, script=root_at(20)))  # control: the last place allowed
        no_flag = made_up_header(V_SHA256D)
        with self.assertRaisesRegex(auxpow.AuxPowError, "flag not set"):
            self.check(no_flag, make_auxpow(no_flag))

    def test_two_roots_smuggled_in(self):
        # src/test/auxpow_tests.cpp: the merged-mining header picks the root; without one, the first root counts
        header = made_up_header()
        good = make_auxpow(header)
        p = auxpow.parse(good)
        script = good[p.script_offset:p.script_offset + p.script_length]
        data = script[1:]  # MM header, root, size, nonce
        other = data[:4] + bytes([data[4] ^ 1]) + data[5:]  # another root, with the header
        for name, new_script, ok in (("second header after", script + bytes([len(other)]) + other, "Multiple"),
                                     ("second header before", bytes([len(other)]) + other + script, "Multiple")):
            with self.subTest(name):
                proof = make_auxpow(header, script=lambda d, s=new_script: s)
                with self.assertRaisesRegex(auxpow.AuxPowError, ok):
                    self.check(header, proof)
        # the header not right before the root
        proof = make_auxpow(header, script=lambda d: bytes([len(d) + 1]) + d[:4] + b"\x00" + d[4:])
        with self.assertRaisesRegex(auxpow.AuxPowError, "not just before"):
            self.check(header, proof)

    def test_only_sha256d_and_scrypt_may_be_merge_mined(self):
        for algo in (argpow.LYRA2RE2, argpow.GROESTL, argpow.ARGON2D, argpow.YESCRYPT):
            with self.subTest(algo=argpow.ALGO_NAMES[algo]):
                header = made_up_header(0x24A30004 | algo << 9 | 1 << 8)
                with self.assertRaisesRegex(auxpow.AuxPowError, "not allowed on this algo"):
                    self.check(header, make_auxpow(header, mine=False))

    def test_strict_chain_id_of_the_parent(self):
        # from nStrictChainIdHeight (mainnet 7,650,000) the parent may not carry our chain ID 0x24A3
        header = made_up_header()
        proof = make_auxpow(header, parent_version=0x24A30000)
        self.check(header, proof, height=7_649_999)
        with self.assertRaisesRegex(auxpow.AuxPowError, "carries our chain ID"):
            self.check(header, proof, height=7_650_000)
        self.check(header, make_auxpow(header, parent_version=0x24A40000), height=7_650_000)
        self.assertEqual((7_650_000, 0, 0x7FFFFFFF), (constants.argentumMainnet.AUXPOW_STRICT_CHAIN_ID_HEIGHT,
                                                      constants.argentumTestnet.AUXPOW_STRICT_CHAIN_ID_HEIGHT,
                                                      constants.argentumRegtest.AUXPOW_STRICT_CHAIN_ID_HEIGHT))

    def test_chain_id(self):
        # GetChainId: nVersion / 65536 on a signed 32-bit number, divided toward zero (C++)
        self.assertEqual(0x24A3, auxpow.chain_id_of(V_AUX_SHA256D))
        self.assertEqual(-1, auxpow.chain_id_of(0xFFFEFFFF))  # -65537: toward zero -1 (rounding down would give -2)
        self.assertEqual(0, auxpow.chain_id_of(0xFFFF0001))  # -65535
        self.assertEqual(-0x8000, auxpow.chain_id_of(0x80000000))

    def test_coinbase_witness(self):
        # a witness on the coinbase is covered by nothing: accepted, and the txid is without it (DERIVED: no real proof
        # in the sample has one)
        header = made_up_header()
        self.check(header, make_auxpow(header, witness=True))

    def test_malformed(self):
        header = made_up_header()
        good = make_auxpow(header)
        with self.assertRaisesRegex(auxpow.AuxPowError, "left over"):
            self.check(header, good + b"\x00")
        with self.assertRaisesRegex(auxpow.AuxPowError, "ends early"):
            self.check(header, good[:-1])
        with self.assertRaisesRegex(auxpow.AuxPowError, "ends early"):
            self.check(header, b"")
        # non-canonical compact size: the input count 1 written in 3, 5 and 9 bytes
        for one in (b"\xfd\x01\x00", b"\xfe\x01" + bytes(3), b"\xff\x01" + bytes(7)):
            with self.subTest(length=len(one)), self.assertRaisesRegex(auxpow.AuxPowError, "non-canonical"):
                self.check(header, good[:4] + one + good[5:])
        # a size above MAX_SIZE (0x04000000)
        with self.assertRaisesRegex(auxpow.AuxPowError, "too large"):
            auxpow.parse(good[:4] + b"\xfe" + struct.pack("<I", 0x04000001) + good[5:])
        # witness marker with an empty witness: refused (Superfluous witness record)
        coinbase, _ = make_coinbase(bytes(3))
        superfluous = coinbase[:4] + b"\x00\x01" + coinbase[4:-4] + b"\x00" + coinbase[-4:]
        with self.assertRaisesRegex(auxpow.AuxPowError, "Superfluous witness"):
            auxpow.parse(superfluous + bytes(200))
        # unknown flag
        with self.assertRaisesRegex(auxpow.AuxPowError, "Unknown transaction optional data"):
            auxpow.parse(coinbase[:4] + b"\x00\x02" + coinbase[4:] + bytes(200))


class TestUpdateCheck(argentumTestCase):
    # Real: UpdateCheckThread with its download, and the window. Stand-ins: a server on this computer, a key made for the test.

    KEY = ecc.ECPrivkey(b"\x07" * 32)
    ADDRESS = bitcoin.pubkey_to_address("p2pkh", KEY.get_public_key_hex(), net=constants.argentumMainnet)

    def announcement(self, version_num, *, signed=None, key=KEY, address=ADDRESS, net=constants.argentumMainnet):
        with mock.patch.object(constants, "net", net):
            sig = bitcoin.ecdsa_sign_usermessage(key, signed or version_num, is_compressed=True)
        return json.dumps({"version": version_num, "signatures": {address: base64.b64encode(sig).decode("ascii")}})

    async def ask(self, body, *, status=200, keys=(ADDRESS,)):
        """What the wallet makes of an answer: the version, or None if it does not believe the answer."""
        try:
            from PyQt6.QtCore import Qt
            from electrum.gui.qt import update_checker
        except ImportError as e:
            self.skipTest(f"no desktop gui: {e!r}")
        app = aiohttp.web.Application()
        app.router.add_get("/version", lambda request: aiohttp.web.Response(text=body, status=status))
        runner = aiohttp.web.AppRunner(app)
        await runner.setup()
        site = aiohttp.web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        port = site._server.sockets[0].getsockname()[1]
        try:
            with mock.patch.object(constants.net, "UPDATE_CHECK_URL", f"http://127.0.0.1:{port}/version"), \
                    mock.patch.object(update_checker.UpdateCheck, "VERSION_ANNOUNCEMENT_SIGNING_KEYS", keys):
                thread, got = update_checker.UpdateCheckThread(), []
                thread.network = SimpleNamespace(proxy=None, asyncio_loop=asyncio.get_running_loop())
                thread.checked.connect(got.append, Qt.ConnectionType.DirectConnection)
                thread.failed.connect(lambda: got.append(None), Qt.ConnectionType.DirectConnection)
                await asyncio.to_thread(thread.run)
        finally:
            await runner.cleanup()
        self.assertEqual(1, len(got))
        return got[0] and str(got[0])

    async def test_only_a_signed_version_is_believed(self):
        good = self.announcement("99.0.1")
        for net in (constants.argentumMainnet, constants.argentumTestnet, constants.argentumRegtest):  # one file for all
            net.set_as_network()
            with self.subTest(net=net.NET_NAME):
                self.assertEqual("99.0.1", await self.ask(good))
        constants.argentumMainnet.set_as_network()
        other = ecc.ECPrivkey(b"\x08" * 32)
        other_address = bitcoin.pubkey_to_address("p2pkh", other.get_public_key_hex())
        for name, body in (
                ("another version was signed", self.announcement("99.0.1", signed="4.9.0")),
                ("signed with another key", self.announcement("99.0.1", key=other)),
                ("another address", self.announcement("99.0.1", key=other, address=other_address)),
                ("signed as a Bitcoin message", self.announcement("99.0.1", net=constants.BitcoinMainnet)),
                ("no signature", json.dumps({"version": "99.0.1", "signatures": {}})),
                ("not a version", self.announcement("99.0.1 or newer")),
                ("not json", "<html></html>")):
            with self.subTest(name):
                self.assertIsNone(await self.ask(body))
        self.assertIsNone(await self.ask("404: Not Found", status=404))
        self.assertIsNone(await self.ask(good, keys=()))

    def test_nothing_leads_to_electrum(self):
        try:
            from electrum.gui.qt.update_checker import UpdateCheck
        except ImportError as e:
            self.skipTest(f"no desktop gui: {e!r}")
        repo = "https://github.com/argentum925/argentarium"
        self.assertEqual(repo + "/releases", UpdateCheck.download_url)
        self.assertEqual(repo.replace("github.com", "raw.githubusercontent.com") + "/refs/heads/master/version",
                         constants.net.UPDATE_CHECK_URL)
        for address in UpdateCheck.VERSION_ANNOUNCEMENT_SIGNING_KEYS:
            self.assertEqual(constants.net.ADDRTYPE_P2PKH, bitcoin.b58_address_to_hash160(address)[0])

    async def test_our_announcement_is_believed(self):
        # the file that wallets download, with the addresses that are in the wallet: a wrong one would go unnoticed
        from electrum.gui.qt.update_checker import UpdateCheck
        with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "version"), encoding="utf-8") as f:
            body = f.read()
        believed = await self.ask(body, keys=UpdateCheck.VERSION_ANNOUNCEMENT_SIGNING_KEYS)
        self.assertIsNotNone(believed)
        self.assertEqual(StrictVersion(json.loads(body)["version"]), StrictVersion(believed))  # 4.9.0 is 4.9 to the wallet

    def test_window_tells_about_a_new_version(self):
        # the real window, in a process of its own, with a wallet that has not chosen yet if it wants the check
        code = """if 1:
            import os, sys, threading, time
            try:
                from PyQt6.QtWidgets import QApplication
                from electrum.gui.qt import ElectrumGui, main_window, update_checker
            except ImportError as e:
                sys.exit(f"no desktop gui: {e!r}")
            from types import SimpleNamespace
            from unittest import mock
            from electrum import mnemonic, util
            from electrum._vendor.distutils.version import StrictVersion
            from electrum.daemon import Daemon
            from electrum.plugin import Plugins
            from electrum.simple_config import SimpleConfig
            from electrum.wallet import restore_wallet_from_text
            sys.excepthook = lambda *args: (sys.__excepthook__(*args), sys.stderr.flush(), os._exit(1))
            threading.Timer(50, os._exit, (2,)).start()  # a question box would wait for an answer
            folder, answer, latest = sys.argv[1:]
            loop = util.create_and_start_event_loop()[0]
            async def info(self):
                return StrictVersion(latest)
            update_checker.UpdateCheckThread.get_update_info = info  # the test above runs the real one
            update_checker.Network = SimpleNamespace(get_instance=lambda: SimpleNamespace(asyncio_loop=loop))
            question = main_window.ElectrumWindow.question = mock.Mock(return_value=answer == "yes")
            config = SimpleConfig({"electrum_path": folder, "offline": True, "cmd": "gui"})
            gui = ElectrumGui(config=config, daemon=Daemon(config, listen_jsonrpc=False), plugins=Plugins(config, "qt"))
            seed = mnemonic.Mnemonic("en").make_seed(seed_type="standard")
            path = os.path.join(folder, "wallet")
            window = gui._create_window_for_wallet(restore_wallet_from_text(seed, path=path, config=config, gap_limit=2)["wallet"])
            if window._update_check_thread:
                window._update_check_thread.wait()
            QApplication.processEvents()
            print("asked", question.call_count, "chosen", config.AUTOMATIC_CENTRALIZED_UPDATE_CHECKS)
            button = window.update_check_button
            print("button", not button.isHidden(), button.text())
            if not button.isHidden():
                button.click()
                dialog = gui._update_check
                print("dialog", dialog.windowTitle(), "|", dialog.detail_label.text())
            print("menu", "&Check for updates" in [a.text() for a in window.help_menu.actions()])
            sys.stdout.flush()
            os._exit(0)
        """
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        link = "https://github.com/argentum925/argentarium/releases"
        news = ["button True Update to argentarium 99.0.1 is available",
                f"dialog argentarium - Update Check | You can download the new version from <a href='{link}'>{link}</a>."]
        for answer, latest, want in (
                ("yes", "99.0.1", ["asked 1 chosen True", *news, "menu True"]),
                ("yes", version.ELECTRUM_VERSION, ["asked 1 chosen True", "button False ", "menu True"]),
                ("no", "99.0.1", ["asked 1 chosen False", "button False ", "menu True"])):
            folder = os.path.join(self.unittest_base_path, f"{answer}-{latest}")
            os.mkdir(folder)
            r = subprocess.run([sys.executable, "-B", "-c", code, folder, answer, latest], cwd=root, capture_output=True, text=True,
                               timeout=60, env=dict(os.environ, QT_QPA_PLATFORM="offscreen"))
            if "no desktop gui" in r.stderr:
                self.skipTest(r.stderr)
            with self.subTest(answer=answer, latest=latest):
                self.assertEqual(0, r.returncode, r.stderr[-2000:])
                self.assertEqual(want, r.stdout.splitlines()[-len(want):])


class TestGuiHelpers(argentumTestCase):

    def test_bug_reports_do_not_go_to_electrum(self):
        self.assertNotIn("spesmilo", constants.GIT_REPO_ISSUES_URL)

    def test_qml_amount_field(self):
        from electrum.gui.qml.qeconfig import QEConfig
        with mock.patch.object(QEConfig, "instance", None):  # QEConfig allows one: leave none behind for other tests
            qeconfig = QEConfig(SimpleConfig({'electrum_path': self.electrum_path}))
        self.assertIn("{0,8}", qeconfig._btcAmountRegex().pattern())

    def test_qml_units(self):
        path = os.path.join(os.path.dirname(util.__file__), "gui", "qml", "components", "Preferences.qml")
        with open(path, encoding="utf-8") as f:
            units = re.search(r"_baseunits: (\[.*\])", f.read()).group(1)
        self.assertEqual(util.base_units_list, json.loads(units.replace("'", '"')))


class TestWarnings(argentumTestCase):
    """Problems that stop the wallet from following argentum's chain are shown to the user: libargpow missing or
    hashing wrongly."""

    def hidden_library(self):
        return mock.patch.multiple(argpow, _lib=None, LIBRARY_PATHS=["/nonexistent/libargpow.so"])

    def wrong_library(self, value: int):
        lib = mock.Mock()
        lib.argpow_hash.return_value = value  # 0: output left zero, a wrong hash; -1: the library refuses
        return mock.patch.object(argpow, "_lib", lib)

    def test_library_problem(self):
        self.assertIsNone(argpow.library_problem())  # the real library
        with self.hidden_library():
            self.assertIn("libargpow is missing", argpow.library_problem())
        with self.wrong_library(0):
            self.assertIn("lyra2re2 gives", argpow.library_problem())
        with self.wrong_library(-1):
            self.assertIn("could not hash", argpow.library_problem())

    def test_python_without_scrypt(self):
        # hashlib has scrypt only when Python's OpenSSL has it (hashlib.py: "OpenSSL's scrypt requires OpenSSL 1.1+")
        no_scrypt = SimpleNamespace(sha256=argpow.hashlib.sha256)
        with mock.patch.object(argpow, "hashlib", no_scrypt):
            with self.assertRaises(argpow.ArgpowLibraryMissing):  # "cannot tell", as for a missing libargpow
                argpow.pow_hash(argpow.SCRYPT, argpow.KNOWN_ANSWER_HEADER)
            self.assertIn("hashlib.scrypt", argpow.library_problem())
            self.assertTrue(argpow.pow_hash(argpow.SHA256D, argpow.KNOWN_ANSWER_HEADER))

    def test_library_warning(self):
        from electrum.argentum_warnings import argentumWarnings, LIBRARY
        warnings = argentumWarnings()
        with mock.patch.object(util, "trigger_callback") as events:
            warnings.check_library()
            self.assertEqual({}, warnings.get())  # the real library
            self.assertEqual([], events.call_args_list)
            for problem in (self.hidden_library(), self.wrong_library(0), self.wrong_library(-1)):
                with problem:
                    warnings.check_library()
                self.assertIn(LIBRARY, warnings.get())
            self.assertIn("libargpow", warnings.get()[LIBRARY])
            self.assertIn("contrib/argpow/build.sh", warnings.get()[LIBRARY])  # how a user running from source fixes it
            events.reset_mock()
            with self.wrong_library(-1):
                warnings.check_library()  # the same problem again: no new event
            self.assertEqual([], events.call_args_list)
            warnings.check_library()  # the library is back
            self.assertEqual({}, warnings.get())
            self.assertEqual([mock.call('argentum_warning')], events.call_args_list)

    def test_no_library_warning_where_work_is_not_checked(self):
        from electrum.argentum_warnings import argentumWarnings
        for net in (constants.argentumTestnet, constants.BitcoinMainnet):  # testnet: work not checked; Bitcoin: hashlib
            with self.subTest(net=net.NET_NAME):
                net.set_as_network()
                warnings = argentumWarnings()
                with self.hidden_library():
                    warnings.check_library()
                self.assertEqual({}, warnings.get())

    async def test_network_checks_the_library_at_start(self):
        from electrum import network as network_module
        from electrum.argentum_warnings import LIBRARY
        from electrum.commands import Commands
        config = SimpleConfig({'electrum_path': self.electrum_path})
        with mock.patch.object(network_module, "_INSTANCE", None), self.hidden_library():
            network = Network(config)
        self.assertIn(LIBRARY, network.argentum_warnings.get())
        info = await Commands(config=config, network=network).getinfo()
        self.assertEqual([network.argentum_warnings.get()[LIBRARY]], info['argentum_warnings'])
        with mock.patch.object(network_module, "_INSTANCE", None):
            network = Network(config)
        self.assertEqual({}, network.argentum_warnings.get())
        self.assertEqual([], (await Commands(config=config, network=network).getinfo())['argentum_warnings'])

    def test_desktop_window_shows_the_warning(self):
        # in the status line, and once in a dialog. Real: ElectrumWindow.update_status. Stand-ins: the window and its network.
        try:
            from PyQt6.QtWidgets import QApplication
            from electrum.gui.qt import main_window
        except ImportError:
            self.skipTest("needs PyQt6")
        app = QApplication.instance() or QApplication([])
        window = mock.MagicMock(_argentum_warnings_shown=set())
        window.network.is_connected.return_value = False
        window.network.proxy = None
        window.num_tasks.return_value = 0

        def update(warnings):
            window.network.argentum_warnings.get.return_value = warnings
            main_window.ElectrumWindow.update_status(window)
            return window.balance_label.setText.call_args.args[0], window.show_warning.call_count
        with mock.patch.object(main_window.QTimer, "singleShot", lambda delay, func: func()):
            self.assertEqual(("Not connected", 0), update({}))  # control
            self.assertEqual(("Warning: this wallet cannot follow the chain", 1), update({"library": "cause"}))
            self.assertEqual("cause", window.show_warning.call_args.args[0])
            self.assertEqual(1, update({"library": "cause"})[1])  # not again for the same problem
            self.assertEqual(("Not connected", 1), update({}))
            self.assertEqual(2, update({"library": "cause"})[1])  # it went and came back

    async def test_qml_network_shows_the_warning(self):  # async: the event needs the running loop
        from electrum.argentum_warnings import argentumWarnings
        from electrum.gui.qml.qeconfig import QEConfig
        from electrum.gui.qml.qenetwork import QENetwork
        warnings = argentumWarnings()
        stub = SimpleNamespace(get_local_height=lambda: 0, get_server_height=lambda: 0, argentum_warnings=warnings)
        with mock.patch.object(QEConfig, "instance", None):  # its own: QEConfig allows one, and other tests make one
            QEConfig(SimpleConfig({'electrum_path': self.electrum_path}))
            qenetwork = QENetwork(stub)
        # delete it here: left to the garbage collector, its destroyed signal runs on_destroy on a half-collected
        # object and the process crashes at exit; in the app it has a parent and lives until exit
        from PyQt6 import sip
        self.addCleanup(sip.delete, qenetwork)
        changes = []
        qenetwork.argentumWarningChanged.connect(lambda: changes.append(qenetwork.argentumWarning))
        self.assertEqual("", qenetwork.argentumWarning)
        with self.hidden_library():
            warnings.check_library()
        qenetwork.on_event_argentum_warning()
        self.assertIn("mining work", qenetwork.argentumWarning)
        qenetwork.on_event_argentum_warning()  # unchanged: no signal
        with mock.patch.object(QEConfig, "instance", None):  # a GUI started while a warning stands shows it at once
            QEConfig(SimpleConfig({'electrum_path': self.electrum_path}))
            started_late = QENetwork(stub)
        self.addCleanup(sip.delete, started_late)
        self.assertIn("mining work", started_late.argentumWarning)
        warnings.check_library()  # the library is found again: the warning goes
        qenetwork.on_event_argentum_warning()
        self.assertEqual("", qenetwork.argentumWarning)
        self.assertEqual(2, len(changes))


class TestOutsideServices(argentumTestCase):
    """Nothing may reach a service for Bitcoin: it would get argentum data, or give a Bitcoin address."""

    def crash_report(self, description="what I did", *, earlier=""):
        """Real: BaseCrashReporter.send_report. Stand-ins: the crash window (a subclass with the user's text and the wallet
        type), and the posting of a report, which is recorded instead of sent."""
        class Window(BaseCrashReporter):
            def _get_traceback_str_to_display(self):
                return html.escape(super()._get_traceback_str_to_display())  # as both crash windows do

            def get_user_description(self):
                return description

            def get_wallet_type(self):
                return "standard"
        def fail():  # earlier: the text of an error raised before, which makes the traceback long; the error stays last
            try:
                if earlier:
                    raise KeyError(earlier)
            finally:
                raise ValueError("boom")
        try:
            fail()
        except ValueError as e:
            window = Window(type(e), e, e.__traceback__)
        posted = []

        def post(proxy, url, data):
            posted.append(url)
        sent = SimpleNamespace(result=lambda timeout: '{"status": "reported"}')
        with mock.patch.object(window, "do_post", post), \
                mock.patch("electrum.base_crash_reporter.asyncio.run_coroutine_threadsafe", lambda coro, loop: sent):
            response = window.send_report(None, None)
        return response, posted

    def test_crash_report_opens_a_new_issue_on_our_github(self):
        # Electrum asks forks not to send to its server, and refused to send at all. Now the user gets the report as a new
        # issue on our GitHub. The wallet sends nothing, but the report is in the link: GitHub gets it when the link is opened,
        # through the browser. The text has to say so before the link.
        response, posted = self.crash_report()
        self.assertEqual([], posted)
        self.assertTrue(response.url.startswith(constants.GIT_REPO_ISSUES_URL + "/new?"))
        body = urllib.parse.parse_qs(urllib.parse.urlparse(response.url).query)["body"][0]
        self.assertIn("what I did", body)
        self.assertIn("ValueError: boom", body)
        self.assertRegex(html.unescape(body), 'File ".*test_argentum.py", line')  # escaped once: GitHub shows it as text
        shown = response.as_html()
        for told in ("Opening the link gives your report to GitHub", "not through the proxy of this wallet", "becomes public when you submit it"):
            self.assertIn(told, shown[:shown.index("<a ")])
        long, posted = self.crash_report("x" * 50_000, earlier="y" * 50_000)  # a link longer than about 8,000 characters is cut
        self.assertEqual([], posted)
        self.assertLessEqual(len(long.url), 8000)
        body = urllib.parse.parse_qs(urllib.parse.urlparse(long.url).query)["body"][0]
        self.assertIn("[...]", body)  # cut in the middle: the start of the traceback and the error at its end stay
        self.assertIn("Traceback (most recent call last)", body)
        self.assertIn("ValueError: boom", body)
        with mock.patch.object(constants, "GIT_REPO_URL", "https://github.com/spesmilo/electrum"):  # control: Electrum itself
            constants.BitcoinMainnet.set_as_network()
            try:
                response, posted = self.crash_report()
            finally:
                self.NET.set_as_network()
        self.assertEqual(["https://crashhub.electrum.org/crash.json"], posted)
        self.assertEqual("reported", response.status)

    def test_a_click_opens_the_crash_report_with_its_text(self):
        # Real: the message box of the crash window and Qt. Stand-in: a mouse that clicks all over the text
        try:
            from PyQt6.QtCore import QPoint, Qt
            from PyQt6.QtTest import QTest
            from PyQt6.QtWidgets import QApplication, QLabel, QMessageBox
            from electrum.gui.qt.util import custom_message_box
        except ImportError as e:
            self.skipTest(f"no desktop gui: {e!r}")
        app = QApplication.instance() or QApplication([])
        response, posted = self.crash_report()
        opened = []

        def click(box):
            box.show()
            app.processEvents()
            label = next(label for label in box.findChildren(QLabel) if label.text() == response.as_html())
            label.setOpenExternalLinks(False)  # no browser: the link comes to us
            label.linkActivated.connect(opened.append)
            for x in range(0, label.width(), 8):
                for y in range(4, label.height(), 8):
                    QTest.mouseClick(label, Qt.MouseButton.LeftButton, pos=QPoint(x, y))
            box.close()
            return 0
        with mock.patch.object(QMessageBox, "exec", click):
            custom_message_box(icon=QMessageBox.Icon.Information, parent=None, title="Crash report", text=response.as_html(), rich_text=True)
        self.assertEqual({response.url}, set(opened))
        self.assertEqual({"title", "body"}, set(urllib.parse.parse_qs(urllib.parse.urlparse(opened[0]).query)))

    async def test_openalias_gives_no_bitcoin_address(self):
        # a Bitcoin P2SH address is also a valid argentum address
        btc, arg = "3K4PQ954Li5ndE3rXxfC1RVtxCXS1yfnpQ", "AGeuPifcou5qeZCTF7vYhpXKGPK83Yaunj"
        self.assertTrue(bitcoin.is_address(btc))

        def answer(*texts):
            async def query(url, rtype):
                return dns.rrset.from_text("x.", 1, "IN", "TXT", *[f'"{t}"' for t in texts]), True
            return mock.patch("electrum.contacts.dnssec.query", query)
        btc_txt = f"oa1:btc recipient_address={btc}; recipient_name=Me;"
        with answer(btc_txt):
            self.assertIsNone(await Contacts._resolve_openalias("x"))
        with answer(btc_txt, f"oa1:arg recipient_address={arg}; recipient_name=Me;"):
            self.assertEqual((arg, "Me"), await Contacts._resolve_openalias("x"))

    def test_no_block_explorer_of_bitcoin(self):
        config = SimpleConfig({'electrum_path': self.electrum_path})
        self.assertIsNone(util.block_explorer(config))
        self.assertIsNone(util.block_explorer_URL(config, 'tx', '00' * 32))
        config.BLOCK_EXPLORER_CUSTOM = "https://explorer.example/"
        self.assertEqual("https://explorer.example/tx/ab", util.block_explorer_URL(config, 'tx', 'ab'))

    def test_desktop_wizard_offers_no_hardware_wallet(self):
        try:
            from PyQt6.QtWidgets import QApplication
            from electrum.gui.qt.wizard import wallet as pages
        except ImportError:
            self.skipTest("needs PyQt6")
        app = QApplication.instance() or QApplication([])
        for net, offered in ((constants.argentumMainnet, False), (constants.argentumTestnet, False),
                             (constants.argentumRegtest, False), (constants.BitcoinMainnet, True)):
            net.set_as_network()
            for page in (pages.WCKeystoreType, pages.WCExtendKeystore, pages.WCCosignerKeystore):
                with self.subTest(net=net.NET_NAME, page=page.__name__), \
                        mock.patch.object(pages, "ChoiceWidget", side_effect=pages.ChoiceWidget) as widget:
                    page(None, None)
                    keys = [choice.key for choice in widget.call_args.kwargs['choices']]
                    self.assertIn('haveseed', keys)
                    self.assertEqual(offered, 'hardware' in keys)

    def test_wizard_takes_no_two_factor_seed(self):
        # two-factor wallets need a service that knows only Bitcoin
        seed = {'wallet_type': 'standard', 'seed_type': '2fa'}
        for net, taken in ((constants.argentumMainnet, False), (constants.BitcoinMainnet, True)):  # Bitcoin: control
            net.set_as_network()
            with self.subTest(net=net.NET_NAME):
                wizard = NewWalletWizard(test_wizard.DaemonMock(SimpleConfig({'electrum_path': self.electrum_path})), mock.Mock())
                self.assertEqual(taken, wizard.wants_2fa(seed))

    def test_desktop_wizard_offers_no_segwit(self):
        # until SegWit is active, anyone can spend the coins of a SegWit address. Real: the pages.
        # Stand-ins: the wizard they are in, and the check of the derivation path.
        try:
            from PyQt6.QtWidgets import QApplication
            from electrum.gui.qt.wizard import wallet as pages
        except ImportError:
            self.skipTest("needs PyQt6")
        app = QApplication.instance() or QApplication([])
        wizard = SimpleNamespace(config=SimpleConfig({'electrum_path': self.electrum_path}))
        for net, segwit in ((constants.argentumMainnet, False), (constants.BitcoinMainnet, True)):  # Bitcoin: control
            net.set_as_network()
            with self.subTest(net=net.NET_NAME), \
                    mock.patch.object(pages, "wallet_types", ['standard', '2fa', 'multisig', 'imported']), \
                    mock.patch.object(pages.WCScriptAndDerivation, "validate", lambda page: None), \
                    mock.patch.object(pages, "ChoiceWidget", side_effect=pages.ChoiceWidget) as widget:
                self.assertEqual('segwit' if segwit else 'standard', pages.WCCreateSeed(None, wizard).seed_type)
                pages.WCWalletType(None, None)
                self.assertEqual(segwit, '2fa' in [choice.key for choice in widget.call_args.kwargs['choices']])
                for wallet_type in ('standard', 'multisig'):
                    page = pages.WCScriptAndDerivation(None, wizard)
                    page.wizard_data = {'wallet_type': wallet_type, 'keystore_type': 'haveseed', 'seed_variant': 'electrum', 'seed_extend': False}
                    page.on_ready()
                    kinds = [choice.key for choice in widget.call_args.kwargs['choices']]
                    self.assertEqual(3 if segwit else 1, len(kinds))
                    self.assertIn('standard', kinds)
                    self.assertEqual(segwit, widget.call_args.kwargs['default_key'] != 'standard')

    def test_plugins(self):
        config = SimpleConfig({'electrum_path': self.electrum_path})
        plugins = Plugins(config, 'qt')
        try:
            names = set(plugins.descriptions)
            for name in ("ledger", "trezor", "keepkey", "coldcard", "jade", "bitbox02", "trustedcoin", "swapserver", "nwc",
                         "labels", "timelock_recovery"):
                with self.subTest(name=name):
                    self.assertNotIn(name, names)
            self.assertIn("revealer", names)  # control: plugins without a Bitcoin service stay
            self.assertEqual([], plugins.get_hardware_support())
        finally:
            plugins.stop()
            plugins.stopped_event.wait()


class TestLeftoversOfBitcoin(argentumTestCase):
    """Places that upstream wrote for Bitcoin only."""

    async def test_no_hint_to_switch_on_exchange_rates(self):
        # there are none for argentum, so switching the setting on changes nothing
        from electrum.commands import Commands
        from electrum.exchange_rate import FxThread
        from electrum.util import UserFacingException
        for net, setting, want in ((constants.argentumMainnet, False, "no exchange rates for argentum"),
                                   (constants.argentumMainnet, True, "no exchange rates for argentum"),
                                   (constants.BitcoinMainnet, False, "setconfig use_exchange_rate true")):  # Bitcoin: control
            with self.subTest(net=net.NET_NAME, setting=setting):
                net.set_as_network()
                config = SimpleConfig({"electrum_path": self.electrum_path})
                config.FX_USE_EXCHANGE_RATE = setting
                daemon = mock.Mock()
                daemon.fx.config = config
                daemon.fx.is_enabled = lambda fx=daemon.fx: FxThread.is_enabled(fx)
                self.assertFalse(daemon.fx.is_enabled())
                with self.assertRaises(UserFacingException) as e:
                    await Commands(config=config, daemon=daemon, network=mock.Mock()).convert_currency(from_ccy="EUR")
                self.assertIn(want, str(e.exception))

    def test_settings_and_menus_of_the_desktop_offer_no_exchange_rates(self):
        # the real dialog, in a process of its own: a QApplication would stay for the tests after this one
        code = """if 1:
            import sys
            from types import SimpleNamespace
            from unittest import mock
            try:
                from PyQt6.QtWidgets import QApplication, QCheckBox, QHBoxLayout, QTabWidget
                from electrum.gui.qt.address_list import AddressList
                from electrum.gui.qt.history_list import HistoryList
                from electrum.gui.qt.my_treeview import create_toolbar_with_menu
                from electrum.gui.qt.settings_dialog import SettingsDialog
            except ImportError as e:
                sys.exit(f"no desktop gui: {e!r}")
            from electrum import constants
            from electrum.simple_config import SimpleConfig
            app = QApplication([])
            for net in (constants.argentumMainnet, constants.BitcoinMainnet):
                net.set_as_network()
                config = SimpleConfig({"electrum_path": sys.argv[1]})
                window = SimpleNamespace(network=None, app=mock.MagicMock(), fx=None, wallet=mock.MagicMock())
                tabs = SettingsDialog(window, config).findChild(QTabWidget)
                print([tabs.tabText(i) for i in range(tabs.count())] + [box.text() for box in tabs.findChildren(QCheckBox) if "msat" in box.text()])
                for tab in (AddressList, HistoryList):  # the menu that the real tab builds
                    toolbar, menu = create_toolbar_with_menu(config, "")
                    view = mock.MagicMock()
                    view.create_toolbar_with_menu.return_value = toolbar, menu
                    view.create_toolbar_buttons.return_value = QHBoxLayout()
                    view.main_window.fx.can_have_history.return_value = view.main_window.fx.has_history.return_value = False
                    view.update_toolbar_menu = lambda: HistoryList.update_toolbar_menu(view)
                    tab.create_toolbar(view, config)
                    print([a.text() for a in menu.actions() if a.isVisible()])
        """
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        r = subprocess.run([sys.executable, "-B", "-c", code, self.electrum_path], cwd=root, capture_output=True, text=True, timeout=60,
                           env=dict(os.environ, QT_QPA_PLATFORM="offscreen"))
        if "no desktop gui" in r.stderr:
            self.skipTest(r.stderr)
        self.assertEqual(0, r.returncode, r.stderr)
        shown = [ast.literal_eval(line) for line in r.stdout.splitlines()]
        argentum, bitcoin = shown[:3], shown[3:]
        self.assertEqual([["Appearance", "Units", "Misc"],
                          ["Show Filter"],
                          ["Filter by Date", "&Plot", "&Export"]], argentum)
        self.assertEqual([["Appearance", "Units", "Fiat", "Lightning", "Misc", "Show Lightning amounts with msat precision"],
                          ["Show Filter", "Show Fiat balances"],
                          ["Filter by Date", "Show Fiat Values", "Show Capital Gains", "&Summary", "&Plot", "&Export"]], bitcoin)  # control

    def test_settings_of_the_phone_offer_no_exchange_rates(self):
        try:
            from electrum.gui.qml.qefx import QEFX
        except ImportError as e:
            self.skipTest(f"needs the phone gui: {e!r}")
        for net, want in ((constants.argentumMainnet, False), (constants.BitcoinMainnet, True)):  # Bitcoin: control
            with self.subTest(net=net.NET_NAME):
                net.set_as_network()
                self.assertIs(want, QEFX.available.fget(None))
        path = os.path.join(os.path.dirname(util.__file__), "gui", "qml", "components", "Preferences.qml")
        with open(path, encoding="utf-8") as f:
            page = f.read()
        for item in ("id: fiatEnable", "id: currencies", "id: historicRates", "qsTr('Exchange rate provider')", "id: rateSources"):
            with self.subTest(item=item):  # the item itself, or the row that holds it, is hidden
                before = page[:page.index(item)]
                start = max(before.rfind("\n" + " " * 20 + kind) for kind in ("RowLayout {", "ElComboBox {", "Label {"))
                self.assertIn("visible: Daemon.fx.available", page[start:page.index("\n" + " " * 20 + "}", start)])

    def test_payment_link_with_only_a_lightning_part(self):
        from electrum.invoices import Request
        for net, scheme in ((constants.argentumMainnet, "argentum"), (constants.BitcoinMainnet, "bitcoin")):  # Bitcoin: control
            with self.subTest(net=net.NET_NAME):
                net.set_as_network()
                request = mock.Mock(message="coffee", time=0, exp=0)
                request.get_address.return_value = None
                request.get_amount_sat.return_value = 1000
                self.assertEqual(f"{scheme}:?lightning=lnxyz", Request.get_bip21_URI(request, lightning_invoice="lnxyz"))

    def test_help_for_private_keys(self):
        # the examples name only script types this network accepts, with its own prefixes. Real: the texts of both guis
        try:
            from electrum.gui.qml.qeconfig import QEConfig
            from electrum.gui.qt.wizard.wallet import wif_help_text
        except ImportError as e:
            self.skipTest(f"needs both guis: {e!r}")
        segwit = type("SegwitOn", (constants.argentumMainnet,), {"SEGWIT_ENABLED": True})
        for net, start_of_key, types in (  # expected starts: from the prefix bytes of each network
                (constants.argentumMainnet, "P", {"p2pkh": "A"}),
                (segwit, "P", {"p2pkh": "A", "p2wpkh": "ag1", "p2wpkh-p2sh": "3"}),
                (constants.BitcoinMainnet, "K", {"p2pkh": "1", "p2wpkh": "bc1", "p2wpkh-p2sh": "3"})):
            net.set_as_network()
            phone = re.sub("</?b>", "", QEConfig.privateKeyExamples(None)).split("<br/>")
            desktop = wif_help_text().split("\n")[3:]
            for name, lines in (("phone", phone), ("desktop", desktop)):
                with self.subTest(net=net.__name__, gui=name):
                    found = [re.fullmatch(r"([\w-]+):(\w+)\.\.\.\s+-> (\w+)\.\.\.", line).groups() for line in lines]
                    self.assertEqual(list(types), [script_type for script_type, key, address in found])
                    for script_type, key, address in found:
                        self.assertTrue(key.startswith(start_of_key), key)
                        self.assertTrue(address.startswith(types[script_type]), address)


class TestNoLightning(argentumTestCase):
    """Lightning is off on argentum for good. SegWit does not bring it back: here SegWit is on in every network. Control: the
    same network with Lightning on."""
    OFF = type('SegwitOn', (constants.argentumMainnet,), {'SEGWIT_ENABLED': True})
    ON = type('LightningOn', (OFF,), {'LIGHTNING_ENABLED': True})
    SEED = "bitter grass shiver impose acquire brush forget axis eager alone wine silver"
    ADDRESS = "AGeuPifcou5qeZCTF7vYhpXKGPK83Yaunj"

    def setUp(self):
        super().setUp()
        self.config = SimpleConfig({'electrum_path': self.electrum_path})

    def test_every_network(self):
        for net in (constants.argentumMainnet, constants.argentumTestnet, constants.argentumRegtest):
            self.assertIs(False, net.LIGHTNING_ENABLED, msg=net.NET_NAME)
        self.assertIs(True, constants.BitcoinMainnet.LIGHTNING_ENABLED)  # control

    async def test_wallet(self):
        texts = {}
        for net, has in ((self.OFF, False), (self.ON, True)):
            net.set_as_network()
            wallet = restore_wallet_from_text(self.SEED, path=None, config=self.config, gap_limit=2)['wallet']
            self.assertEqual('p2wpkh', wallet.txin_type)
            with self.subTest(lightning=has):
                self.assertEqual((has, has), (wallet.has_lightning(), wallet.can_have_lightning()))
                self.assertEqual(has, wallet.db.get('lightning_xprv') is not None)
                if not has:
                    with self.assertRaisesRegex(util.UserFacingException, "There is no Lightning on argentum"):
                        await Commands(config=self.config).list_channels(wallet=wallet)
            texts[has] = wallet.db.dump()
        # a wallet file that holds a Lightning key: it stays asleep
        for net, has in ((self.ON, True), (self.OFF, False)):
            net.set_as_network()
            with self.subTest("file with a key", lightning=has):
                wallet = Wallet(WalletDB(texts[True], storage=None, upgrade=False), config=self.config)
                self.assertEqual(has, wallet.has_lightning())

    def test_service(self):
        # it would look for other Lightning nodes. Real: Network.start_gossip. Stand-ins: the network object and the service.
        self.config.LIGHTNING_USE_GOSSIP = True  # a user can set this in the console
        for net, starts in ((self.OFF, False), (self.ON, True)):
            net.set_as_network()
            network = SimpleNamespace(config=self.config, lngossip=None)
            with self.subTest(lightning=starts), mock.patch("electrum.channel_db.ChannelDB"), \
                    mock.patch("electrum.lnrouter.LNPathFinder"), mock.patch("electrum.lnworker.LNGossip") as service:
                Network.start_gossip(network)
                self.assertEqual(starts, service.called)

    LNURL = "LNURL1DP68GURN8GHJ7UM9WFMXJCM99E5K7TELWY7NXENRXVMRGDTZXSENJCM98PJNWXQ96S9"

    def test_payment_texts(self):
        for text in ("lightning:" + self.ADDRESS, self.LNURL, "lightning:" + self.LNURL, "lnurlp://example.com/pay", "lnurlw://example.com/x"):
            with self.subTest(text=text[:20]):
                self.OFF.set_as_network()
                payment = PaymentIdentifier(None, text)
                self.assertEqual((False, False), (payment.is_valid(), payment.need_resolve()))
                self.assertIn("there is no Lightning on argentum", payment.error)
        for text in (self.LNURL, "lnurlp://example.com/pay"):  # control: here the wallet would ask that server
            self.ON.set_as_network()
            self.assertTrue(PaymentIdentifier(None, text).need_resolve())

    def test_link_with_a_lightning_part(self):
        # the address in it is used. Stand-ins: the link as read, and its Lightning part.
        for net, lightning in ((self.OFF, False), (self.ON, True)):
            net.set_as_network()
            for address in (self.ADDRESS, None):
                link = {'lightning': 'lnxyz', **({'address': address} if address else {})}
                with self.subTest(lightning=lightning, address=address), \
                        mock.patch("electrum.payment_identifier.parse_bip21_URI", return_value=link), \
                        mock.patch("electrum.invoices.Invoice.from_bech32") as invoice:
                    payment = PaymentIdentifier(None, "argentum:x")
                    self.assertEqual(lightning, invoice.called)
                    self.assertEqual(lightning, payment.is_lightning())
                    self.assertEqual(lightning or address is not None, payment.is_valid())

    async def test_name_at_a_domain(self):
        # Electrum asks the web server of the domain for a Lightning address first. Here only openalias is asked.
        for net, asked in ((self.OFF, False), (self.ON, True)):
            net.set_as_network()
            payment = PaymentIdentifier(None, "donate@example.com")
            self.assertTrue(payment.need_resolve())
            with self.subTest(lightning=asked), \
                    mock.patch("electrum.payment_identifier.try_resolve_lnurlpay", mock.AsyncMock(return_value=None)) as web, \
                    mock.patch.object(payment, "resolve_openalias", mock.AsyncMock(return_value={'address': self.ADDRESS, 'name': 'x'})):
                await payment._do_resolve()
                self.assertEqual(asked, web.called)
                self.assertEqual(PaymentIdentifierType.OPENALIAS, payment.type)

    def test_links_that_open_the_wallet(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

        def found(pattern, *path):
            with open(os.path.join(root, *path), encoding="utf-8") as f:
                return re.findall(pattern, f.read())
        self.assertEqual(["argentum"], found(r"x-scheme-handler/(\w+)", "argentarium.desktop"))
        self.assertEqual(["argentum"], found(r'android:scheme="(\w+)"', "contrib", "android", "bitcoin_intent.xml"))
        self.assertEqual(["'argentum', "], found(r"'CFBundleURLSchemes': \[(.*)\]", "contrib", "osx", "pyinstaller.spec"))
        # the installer for Windows must not delete the links of another wallet either
        self.assertEqual({"argentum"}, set(found(r'"Software\\Classes\\(\w+)', "contrib", "build-wine", "electrum.nsi")))

    def test_desktop_window(self):
        # the real window with a new wallet, offline, in a process of its own: every text that names Lightning
        code = """if 1:
            import os, re, sys, threading
            try:
                from PyQt6.QtWidgets import QAbstractButton, QDialog, QLabel, QWidget
                from electrum.gui.qt import ElectrumGui
            except ImportError as e:
                sys.exit(f"no desktop gui: {e!r}")
            from unittest import mock
            from electrum import constants, mnemonic, util
            from electrum.daemon import Daemon
            from electrum.plugin import Plugins
            from electrum.simple_config import SimpleConfig
            from electrum.wallet import restore_wallet_from_text
            sys.excepthook = lambda *args: (sys.__excepthook__(*args), sys.stderr.flush(), os._exit(1))
            threading.Timer(50, os._exit, (2,)).start()  # a question box would wait for an answer
            if sys.argv[2] == "on":
                type("On", (constants.net,), {"LIGHTNING_ENABLED": True}).set_as_network()
            util.create_and_start_event_loop()
            config = SimpleConfig({"electrum_path": sys.argv[1], "offline": True, "cmd": "gui"})
            config.GUI_QT_SHOW_TAB_CHANNELS = True  # a user can have switched it on
            config.AUTOMATIC_CENTRALIZED_UPDATE_CHECKS = False  # else the first window asks
            gui = ElectrumGui(config=config, daemon=Daemon(config, listen_jsonrpc=False), plugins=Plugins(config, "qt"))
            seed = mnemonic.Mnemonic("en").make_seed(seed_type="standard")
            path = os.path.join(sys.argv[1], "wallet")
            window = gui._create_window_for_wallet(restore_wallet_from_text(seed, path=path, config=config, gap_limit=2)["wallet"])
            from electrum.gui.qt.wallet_info_dialog import WalletInfoDialog
            pages = [window.send_tab, WalletInfoDialog(window, window=window)]
            with mock.patch.object(QDialog, "exec", lambda dialog: pages.append(dialog)):
                window.new_contact_dialog()
            texts = [window.tabs.tabText(i) for i in range(window.tabs.count())] + [a.text() for a in window.view_menu.actions()]
            print(sum("Channels" in text for text in texts))
            for page in pages:
                shown = [w for w in page.findChildren(QWidget) if w.isVisibleTo(page) and isinstance(w, (QLabel, QAbstractButton))]
                print(sum(bool(re.search("lightning|channel", w.text() + w.toolTip() + getattr(w, "help_text", ""), re.I)) for w in shown))
            from electrum.gui.qt import confirm_tx_dialog, contact_list
            payment = confirm_tx_dialog.ConfirmTxDialog(window=window, make_tx=mock.Mock(side_effect=util.NotEnoughFunds), output_value=1)
            print(sum(bool(re.search("lightning|submarine", a.text(), re.I)) for a in payment.pref_menu.actions()))
            window.query_choice = mock.Mock(return_value=None)
            window.receive_tab.expiry_dialog()
            print(window.query_choice.call_args.args[0].count("Lightning"))
            window.contacts["someone@example.com"] = ("lnaddress", "someone")  # a wallet file can hold one
            with mock.patch.object(contact_list, "read_QIcon", side_effect=contact_list.read_QIcon) as icon, \\
                    mock.patch.object(window.contact_list, "maybe_defer_update", return_value=False):  # the tab is not open
                window.contact_list.update()
            print(icon.call_args_list.count(mock.call("lightning")))
            sys.stdout.flush()
            os._exit(0)
        """
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        for switch in ("off", "on"):  # on: control
            folder = os.path.join(self.unittest_base_path, switch)
            os.mkdir(folder)
            r = subprocess.run([sys.executable, "-B", "-c", code, folder, switch], cwd=root, capture_output=True, text=True, timeout=60,
                               env=dict(os.environ, QT_QPA_PLATFORM="offscreen"))
            if "no desktop gui" in r.stderr:
                self.skipTest(r.stderr)
            self.assertEqual(0, r.returncode, r.stderr[-2000:])
            found = [int(line) for line in r.stdout.splitlines() if line.isdigit()]
            with self.subTest(lightning=switch):
                # tab and View menu, send, wallet information, new contact, Tools of a payment, expiry of a request, contact
                self.assertEqual(2 if switch == "on" else 0, found[0])
                self.assertEqual([switch == "on"] * 6, [n > 0 for n in found[1:]])

    def test_terminal_window(self):
        # the page for a new request. Real: ElectrumGui.print_receive_tab. Stand-in: the terminal
        try:
            from electrum.gui.text import ElectrumGui
        except ImportError as e:  # Windows has no curses
            self.skipTest(repr(e))
        for net, buttons in ((self.OFF, ["[Clear]", "[Onchain]"]), (self.ON, ["[Clear]", "[Onchain]", "[Lightning]"])):
            net.set_as_network()
            window = mock.Mock()
            window.wallet.get_unpaid_requests.return_value = []
            ElectrumGui.print_receive_tab(window)
            self.assertEqual(buttons, [call.args[2] for call in window.add_button.call_args_list])

    def test_gossip_setting_of_the_phone(self):
        # a settings file can have it on; the phone then shows a Lightning icon in its title line
        try:
            from electrum.gui.qml.qeconfig import QEConfig
        except ImportError:
            self.skipTest("needs PyQt6")
        config = SimpleConfig({"electrum_path": self.electrum_path})
        config.LIGHTNING_USE_GOSSIP = True
        for net, used in ((self.OFF, False), (self.ON, True)):
            net.set_as_network()
            self.assertIs(used, QEConfig.useGossip.fget(SimpleNamespace(config=config)))

    def test_link_opened_on_the_phone(self):
        try:
            from electrum.gui.qml.qeapp import QEAppController
        except ImportError:
            self.skipTest("needs PyQt6")
        for net, taken in ((self.OFF, False), (self.ON, True)):
            net.set_as_network()
            for scheme in ("lightning", "lnurlp", "lnurlw"):
                with self.subTest(lightning=taken, scheme=scheme):
                    app = mock.Mock(_app_started=True)
                    QEAppController.on_new_intent(app, mock.Mock(getDataString=lambda: "x", getScheme=mock.Mock(return_value=scheme)))
                    self.assertEqual(taken, app.uriReceived.emit.called)


class TestPhonePages(argentumTestCase):
    """The real phone app without a screen, with a new wallet and a network that is never started. It runs once for each
    setting, in processes of their own, all at the same time. The other settings are the controls: each differs in one
    point from argentum, "lightning" from "segwit". Stand-in: the library that reads the camera's picture."""

    SETTINGS = {
        "argentum": {},
        "segwit": {"SEGWIT_ENABLED": True},
        "fees": {"FLAT_FEERATE": None},
        "lightning": {"SEGWIT_ENABLED": True, "LIGHTNING_ENABLED": True},
        "library": {},  # argentum, and libargpow is missing when the app starts
    }
    APP = """if 1:
        import json, os, sys, threading, time
        from unittest import mock
        try:
            from PyQt6.QtCore import QTimer
            from PyQt6.QtQml import QQmlExpression, qmlContext
            from electrum.gui.qml import ElectrumGui
            from electrum.gui.qml.qetxfinalizer import QETxFinalizer
        except ImportError as e:
            sys.exit(f"no phone gui: {e!r}")
        from electrum import argpow, bitcoin, constants, mnemonic, util
        from electrum.address_synchronizer import TX_HEIGHT_UNCONFIRMED
        from electrum.daemon import Daemon
        from electrum.plugin import Plugins
        from electrum.simple_config import SimpleConfig
        from electrum.transaction import PartialTxOutput, Transaction
        from electrum.wallet import restore_wallet_from_text
        folder, setting, changes = sys.argv[1], sys.argv[2], json.loads(sys.argv[3])
        sys.excepthook = lambda *args: (sys.__excepthook__(*args), sys.stderr.flush(), os._exit(1))
        threading.Timer(80, os._exit, (2,)).start()
        type(constants.net.__name__, (constants.net,), changes).set_as_network()
        no_library = mock.patch.multiple(argpow, _lib=None, LIBRARY_PATHS=["/nonexistent/libargpow.so"])
        if setting == "library":
            no_library.start()
        mock.patch("electrum.gui.qml.qeqr.get_qr_reader").start()
        util.create_and_start_event_loop()
        config = SimpleConfig({"electrum_path": folder, "cmd": "gui", "gui": "qml", "server": "127.0.0.1:1:t", "oneserver": True, "auto_connect": False})
        config.CURRENT_WALLET = os.path.join(folder, "wallet")
        config.TERMS_OF_USE_ACCEPTED = 1000
        seed = mnemonic.Mnemonic("en").make_seed(seed_type="segwit" if constants.net.SEGWIT_ENABLED else "standard")
        restore_wallet_from_text(seed, path=config.CURRENT_WALLET, config=config, gap_limit=2)["wallet"].save_db()
        gui = ElectrumGui(config, Daemon(config, listen_jsonrpc=False, start_network=False), Plugins(config, "qml"))
        window = gui.app.engine.rootObjects()[0]
        seen = {}

        def js(code, scope=window):
            expression = QQmlExpression(qmlContext(scope), scope, code)
            value = expression.evaluate()
            if expression.hasError():
                raise Exception(code + ": " + expression.error().toString())
            return value[0] if isinstance(value, tuple) else value

        def wait(seconds=0.4):
            end = time.monotonic() + seconds
            while time.monotonic() < end:
                gui.app.processEvents()

        def texts(item):
            if not item.isVisible():
                return []
            text = item.property("text")
            found = [text] if isinstance(text, str) and text else []
            if "Slider" in item.metaObject().className():
                found.append("<slider>")
            return sum((texts(child) for child in item.childItems()), found)

        def every(item):
            return sum((every(child) for child in item.childItems()), [item])

        def look(name, item):
            wait()
            seen[name] = sorted(set(texts(item)))

        def look_at_all():
            while not js("Daemon.currentWallet ? true : false"):
                gui.app.processEvents()
            look("start", window.contentItem())  # with the dialogs
            main = js("stack.currentItem")
            js("menu.open()", main)
            look("menu", js("menu.contentItem", main))
            js("menu.close()", main)
            for name, code in (
                    ("payment", "confirmPaymentDialog.createObject(app, {satoshis: Daemon.currentWallet.confirmedBalance, address: ''})"),
                    ("scan", "Qt.createComponent('SendDialog.qml').createObject(app, {piResolver: {busy: false}})"),
                    ("request", "Qt.createComponent('ReceiveDetailsDialog.qml').createObject(app)"),
                    ("nostr", "Qt.createComponent('NostrConfigDialog.qml').createObject(app)")):
                dialog = js(code, main)
                js("open()", dialog)
                look(name, js("contentItem.parent", dialog))
                js("close()", dialog)
            wallet = gui.daemon.get_wallet(config.CURRENT_WALLET)
            script = bitcoin.address_to_script(wallet.get_receiving_addresses()[0])
            wallet.adb.receive_tx_callback(Transaction("01000000" "01" + "22" * 32 + "00000000" "00" "ffffffff" "01"
                + (200_000_000).to_bytes(8, "little").hex() + f"{len(script):02x}" + script.hex() + "00000000"), tx_height=TX_HEIGHT_UNCONFIRMED)
            wait()
            address = wallet.get_receiving_addresses()[1]
            dialog = js(f"confirmPaymentDialog.createObject(app, {{satoshis: Config.unitsToSats('0.5'), address: '{address}'}})", main)
            js("open()", dialog)
            wait()
            finalizer = js("finalizer", dialog)
            choice = next(i for i in every(js("contentItem", dialog)) if i.metaObject().className().startswith("FeeMethodComboBox"))
            seen["fee methods"] = js("Array.from({length: count}, (_, i) => textAt(i)).join()", choice)
            seen["fees"] = [finalizer.fee.satsInt]
            js("forceActiveFocus(); currentIndex = indexOfValue(FeeSlider.FSMethod.MANUAL)", choice)
            wait()
            rate, total = [i for i in every(js("contentItem", dialog)) if i.metaObject().className().startswith("TextField") and i.isVisible()]
            for field, text in ((total, "1000000"), (rate, "1000.0"), (total, "10000")):
                js(f"forceActiveFocus(); text = '{text}'; textEdited()", field)
                wait()
                seen["fees"].append(finalizer.fee.satsInt)
                seen["fee warning " + text] = finalizer.warning
                seen["can pay " + text] = finalizer.valid  # the "Pay..." button in ConfirmTxDialog.qml
            js("close()", dialog)
            if setting == "argentum":
                first, second = [bitcoin.hash160_to_p2pkh(bytes([n]) * 20) for n in (1, 2)]
                for name, recipients, typed in (
                        ("one", [(first, 1_000_000)], None),
                        ("one, max", [(first, "!")], None),
                        ("one, amount typed", [(first, 0)], "0.03"),
                        ("two", [(first, 1_000_000), (second, 2_000_000)], None),
                        ("two, max", [(first, 1_000_000), (second, "!")], None),
                        ("two, amount typed", [(first, 0), (second, 0)], "0.03"),
                        ("three", [(first, 1_000_000), (second, 2_000_000), (first, 3_000_000)], None)):
                    invoice = wallet.create_invoice(outputs=[PartialTxOutput.from_address_and_value(*r) for r in recipients], message=name, URI=None)
                    wallet.save_invoice(invoice)
                    dialog = js(f"openInvoice('{invoice.get_id()}')", main)  # as the list of saved payments does
                    pay = next(i for i in every(js("contentItem", dialog)) if i.property("text") == "Pay...")
                    if typed:
                        js(f"amountBtc.forceActiveFocus(); amountBtc.text = '{typed}'", pay)
                    look("saved payment, " + name, js("contentItem.parent", dialog))
                    before = main.findChildren(QETxFinalizer)
                    if pay.property("enabled"):
                        js("clicked()", pay)
                        wait()
                    paid = [f._tx for f in main.findChildren(QETxFinalizer) if f not in before]
                    seen["paid, " + name] = [[[o.address, o.value] for o in tx.outputs() if not wallet.is_mine(o.address)] for tx in paid]
                    js("close()", dialog)
                    wait()  # until it is gone: it shares its data with the next one
                seen["recipients"] = [first, second]
            sweep = js("Qt.createComponent('SweepDialog.qml').createObject(app)", main)
            js("open()", sweep)
            wait()
            js("clicked()", next(i for i in every(js("contentItem", sweep)) if isinstance(i.property("helptext"), str)))
            look("help for private keys", window.contentItem())
            js("close()", sweep)
            for page in ("Preferences", "WalletDetails", "BalanceDetails", "NetworkOverview"):
                js(f"stack.push(Qt.resolvedUrl('{page}.qml'), {{}}, 0)")
                look(page, js("stack.currentItem"))
            wizard = js("newWalletWizard.createObject(app)")
            js("open()", wizard)
            for name, view, data in (
                    ("wallet type", "wallet_type", {}),
                    ("one key", "script_and_derivation", {"wallet_type": "standard"}),
                    ("several keys", "script_and_derivation", {"wallet_type": "multisig", "multisig_participants": 2})):
                js(f"_loadNextComponent('{view}', {json.dumps(data)}); pages.currentIndex = pages.count - 1", wizard)
                page = js("pages.currentItem", wizard)
                look(name, page)
                seen[name + ", chosen"] = json.loads(js("apply(); JSON.stringify(wizard_data)", page))
            js("doReject()", wizard)
            if setting == "argentum":  # the library is found missing while the app is open
                with no_library:
                    gui.daemon.network.argentum_warnings.check_library()
                look("library gone", window.contentItem())
                look("library gone, network page", js("stack.currentItem"))
            print("SEEN" + json.dumps(seen))
            sys.stdout.flush()
            os._exit(0)
        QTimer.singleShot(0, look_at_all)
        gui.app.exec()
    """

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        cls.seen, started = {}, {}
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
            for setting, changes in cls.SETTINGS.items():
                os.mkdir(os.path.join(folder, setting))
                started[setting] = subprocess.Popen(
                    [sys.executable, "-B", "-c", cls.APP, os.path.join(folder, setting), setting, json.dumps(changes)],
                    cwd=root, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                    env=dict(os.environ, QT_QPA_PLATFORM="offscreen", QT_QUICK_BACKEND="software"))
            results = {setting: (*app.communicate(timeout=90), app.returncode) for setting, app in started.items()}
        for setting, (out, err, code) in results.items():
            if "no phone gui" in err:
                raise unittest.SkipTest(err)
            if code != 0:
                raise Exception(f"the phone app failed ({setting}, {code}): {err[-2000:]}")
            cls.seen[setting] = json.loads(out.partition("SEEN")[2])

    def test_no_lightning(self):
        pages = {  # a text that every setting shows, so the page did open
            "start": "Balance:", "menu": "Wallet details", "payment": "Mining fee", "scan": "Enter manually", "request": "Description",
            "nostr": "Enter the list of Nostr relays", "Preferences": "Language", "WalletDetails": "Derivation prefix",
            "BalanceDetails": "Total", "NetworkOverview": "Server:",
        }
        for setting in ("argentum", "segwit", "lightning"):
            for page, text in pages.items():
                with self.subTest(setting=setting, page=page):
                    seen = self.seen[setting][page]
                    self.assertTrue(any(text in t for t in seen), seen)
                    # the last three: the highest fee of a Lightning payment and its slider, trampoline "enabled"
                    named = [t for t in seen if re.search("lightning|channel|trampoline|onchain|lnurl|swap|% *<.b> of payment|<slider>|^enabled$", t, re.I)]
                    self.assertEqual(setting == "lightning" and page != "payment", bool(named), named)

    def test_fee_of_a_payment_can_be_changed(self):
        seen = self.seen["argentum"]
        self.assertEqual("Feerate,Manual", seen["fee methods"])
        # the flat fee, then what the user types: a fee, a fee rate, and a fee that no node relays. 226 bytes
        self.assertEqual([45_200, 1_000_000, 226_000, 10_000], seen["fees"])
        self.assertEqual("", seen["fee warning 1000.0"])
        self.assertIn("The lowest fee rate is 200 sat/vbyte", seen["fee warning 10000"])
        self.assertEqual([True, True, False], [seen["can pay " + text] for text in ("1000000", "1000.0", "10000")])
        free = self.seen["fees"]
        self.assertEqual("ETA,Mempool,Feerate,Manual", free["fee methods"])
        self.assertIn("requires a higher fee", free["fee warning 10000"])
        self.assertTrue(free["can pay 10000"])  # Electrum only warns

    def test_saved_payment_pays_its_recipients_or_nothing(self):
        seen = self.seen["argentum"]
        first, second = seen["recipients"]
        # one payment with exactly the recipient and the amount. Max: the 2 coins of the wallet without the fee of 192 bytes
        self.assertEqual([[[first, 1_000_000]]], seen["paid, one"])
        self.assertEqual([[[first, 200_000_000 - 38_400]]], seen["paid, one, max"])
        self.assertEqual([[[first, 3_000_000]]], seen["paid, one, amount typed"])
        refusal = "This payment has several recipients. You can only pay it with the desktop wallet."
        for name in ("one", "one, max", "one, amount typed"):
            self.assertNotIn(refusal, seen["saved payment, " + name])
        for name in ("two", "two, max", "two, amount typed", "three"):
            with self.subTest(name):
                self.assertEqual([], seen["paid, " + name])
                self.assertIn(refusal, seen["saved payment, " + name])

    def test_wizard_offers_no_segwit(self):
        legacy, segwit = (self.seen[setting] for setting in ("argentum", "segwit"))
        for seen, two_factors, seed_type in ((legacy, False, "standard"), (segwit, True, "segwit")):
            self.assertIn("Multi-signature wallet", seen["wallet type"])
            self.assertEqual(two_factors, "Wallet with two-factor authentication" in seen["wallet type"])
            self.assertEqual(seed_type, seen["wallet type, chosen"]["seed_type"])

        def offered(seen, page):
            return [t for t in seen[page] if re.search(r"\((p2|p2w).*\)", t)]
        self.assertEqual(["legacy (p2pkh)"], offered(legacy, "one key"))
        self.assertEqual(["legacy multisig (p2sh)"], offered(legacy, "several keys"))
        self.assertEqual((3, 3), (len(offered(segwit, "one key")), len(offered(segwit, "several keys"))))
        # what the wizard goes on with: a hidden button must not be the chosen one. 45: argentum's number in BIP 44
        for seen, page, script, path in (
                (legacy, "one key", "p2pkh", "m/44'/45'/0'"),
                (legacy, "several keys", "p2sh", "m/45'/0"),
                (segwit, "one key", "p2wpkh", "m/84'/45'/0'"),
                (segwit, "several keys", "p2wsh", "m/48'/45'/0'/2'")):
            chosen = seen[page + ", chosen"]
            self.assertEqual((script, path), (chosen["script_type"], chosen["derivation_path"]))

    def test_no_fee_targets(self):
        for setting, choice in (("argentum", False), ("fees", True)):
            seen = self.seen[setting]
            with self.subTest(setting=setting):
                self.assertIn("Fee rate", seen["payment"])
                self.assertEqual([choice, choice], [t in seen["payment"] for t in ("Target", "<slider>")])
                self.assertEqual(choice, "Mempool fees" in seen["NetworkOverview"])

    def test_help_for_private_keys(self):
        for setting, script_types in (("argentum", ["p2pkh"]), ("segwit", ["p2pkh", "p2wpkh", "p2wpkh-p2sh"])):
            text, = [t for t in self.seen[setting]["help for private keys"] if "WIF" in t]
            self.assertEqual(script_types, re.findall(r"<b>([^<]*)</b>:P[^<]* -> \w", text))

    def test_warning_box(self):
        def shown(setting, page):
            seen = self.seen[setting][page]
            return "Warning" in seen, any("cannot follow the chain" in t and "libargpow is missing" in t for t in seen)
        self.assertEqual((False, False), shown("argentum", "start"))
        self.assertEqual((False, False), shown("argentum", "NetworkOverview"))
        self.assertEqual((True, True), shown("library", "start"))  # found before the window opened
        self.assertEqual((False, True), shown("library", "NetworkOverview"))  # on the page itself, without the title of the box
        self.assertEqual((True, True), shown("argentum", "library gone"))  # found while it is open
        self.assertEqual((False, True), shown("argentum", "library gone, network page"))


class TestLore(argentumTestCase):

    OWL = "An owl has landed."

    def setUp(self):
        super().setUp()
        self.config = SimpleConfig({"electrum_path": self.electrum_path})

    def receive(self, wallet, value: int, n: int) -> Transaction:
        """Adds a real transaction from someone else to the wallet. n: makes it a different one"""
        tx = Transaction(None)
        tx._inputs = [TxInput(prevout=TxOutpoint(txid=bytes([n]) * 32, out_idx=0), script_sig=b"")]
        tx._outputs = [TxOutput.from_address_and_value(wallet.get_receiving_addresses()[0], value)]
        tx._locktime, tx._version = 0, 2
        tx = Transaction(tx.serialize())
        self.assertTrue(wallet.adb.add_transaction(tx))
        return tx

    def new_wallet(self):
        from electrum.wallet import restore_wallet_from_text
        return restore_wallet_from_text(
            "cram swing cover prefer miss modify ritual silly deliver chunk behind inform able", path=None, gap_limit=2, config=self.config)["wallet"]

    async def test_lines_below_a_received_payment(self):
        wallet = self.new_wallet()
        message = lambda value, n: wallet.get_user_notifications_for_new_txns([self.receive(wallet, value, n)])[0].split("\n")
        first = message(5 * COIN, 1)
        self.assertTrue(first[0].startswith("New transaction: received 5"), first)  # the real message stays first
        self.assertEqual([self.OWL], first[1:])
        for n, (value, lines) in enumerate((
                (5 * COIN, []),  # only the first coins bring the owl
                (47 * COIN, ["47. The number of silver."]),
                (925 * COIN, ["925. Sterling."]),
                (999 * COIN, ["999. As pure as it gets."]),
                (47 * COIN + 1, []), (47 * COIN - 1, []), (47, [])), start=2):
            with self.subTest(value=value):
                self.assertEqual(lines, message(value, n)[1:])

    async def test_both_lines_when_the_first_payment_is_a_special_one(self):
        wallet = self.new_wallet()
        self.assertEqual([self.OWL, "47. The number of silver."],
                         wallet.get_user_notifications_for_new_txns([self.receive(wallet, 47 * COIN, 1)])[0].split("\n")[1:])

    async def test_no_line_below_coins_that_come_from_the_wallet_itself(self):
        wallet = self.new_wallet()
        tx = self.receive(wallet, 47 * COIN, 1)
        delta = wallet.get_wallet_delta(tx)
        with mock.patch.object(wallet, "get_wallet_delta", return_value=delta._replace(is_any_input_ismine=True)):
            self.assertNotIn("\n", wallet.get_user_notifications_for_new_txns([tx])[0])

    async def test_the_switch_turns_everything_off(self):
        from electrum import lore
        self.assertTrue(self.config.GUI_SHOW_LORE)
        self.assertTrue(all(lore.line(self.config, key) for key in lore.LINES))
        self.config.GUI_SHOW_LORE = False
        self.assertEqual([""] * len(lore.LINES), [lore.line(self.config, key) for key in lore.LINES])
        wallet = self.new_wallet()
        self.assertNotIn("\n", wallet.get_user_notifications_for_new_txns([self.receive(wallet, 47 * COIN, 1)])[0])

    def test_places_in_the_desktop_wallet(self):
        code = """if 1:
            import sys
            from types import SimpleNamespace
            from unittest import mock
            try:
                from PyQt6.QtWidgets import QApplication, QCheckBox, QTabWidget, QWidget
                from electrum.gui.qt.history_list import HistoryList
                from electrum.gui.qt.main_window import ElectrumWindow
                from electrum.gui.qt.settings_dialog import SettingsDialog
            except ImportError as e:
                sys.exit(f"no desktop gui: {e!r}")
            from electrum.simple_config import SimpleConfig
            app = QApplication([])
            config = SimpleConfig({"electrum_path": sys.argv[1]})
            view = SimpleNamespace(config=config, wallet=mock.Mock(), hm=mock.Mock())
            window = SimpleNamespace(config=config, tabs=QTabWidget(), network=None, app=mock.MagicMock(), fx=None, wallet=mock.MagicMock())
            for name in ("history_tab", "send_tab", "receive_tab", "addresses_tab"):
                setattr(window, name, QWidget())
                window.tabs.addTab(getattr(window, name), name)
            def show():
                ElectrumWindow.update_lore(window)
                print([window.tabs.tabToolTip(i) for i in range(4)])
                for rows, synced in ((0, True), (1, True), (0, False)):
                    view.hm.rowCount.return_value = rows
                    view.wallet.is_up_to_date.return_value = synced
                    print([HistoryList.empty_line(view)])
            show()
            box, = [b for b in SettingsDialog(window, config).findChildren(QCheckBox) if b.text() == "Show silver lore"]
            assert box.isChecked()
            box.setChecked(False)
            show()
        """
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        r = subprocess.run([sys.executable, "-B", "-c", code, self.electrum_path], cwd=root, capture_output=True, text=True, timeout=60,
                           env=dict(os.environ, QT_QPA_PLATFORM="offscreen"))
        if "no desktop gui" in r.stderr:
            self.skipTest(r.stderr)
        self.assertEqual(0, r.returncode, r.stderr)
        shown = [ast.literal_eval(line) for line in r.stdout.splitlines()]
        self.assertEqual([["Silver remembers every hand it passes through.", "", "Leave the door open. The owl knows the way.", "Many doors, one treasure."],
                          ["The argentarium is empty. Your first silver is still on its way."], [""], [""]], shown[:4])  # nothing on Send
        self.assertEqual([[""] * 4, [""], [""], [""]], shown[4:])

    def test_line_in_the_empty_history_of_the_phone(self):
        try:
            from electrum.gui.qml.qeconfig import QEConfig
        except ImportError as e:
            self.skipTest(f"needs the phone gui: {e!r}")
        with mock.patch.object(QEConfig, "instance", None):  # QEConfig allows one: leave none behind for other tests
            qeconfig = QEConfig(self.config)
        self.assertEqual("The argentarium is empty. Your first silver is still on its way.", qeconfig.loreEmptyHistory)
        qeconfig.showLore = False
        self.assertFalse(self.config.GUI_SHOW_LORE)
        self.assertEqual("", qeconfig.loreEmptyHistory)


class TestNames(argentumTestCase):
    """The app is argentarium: its own name, its own identity on each system, and no text that speaks of Bitcoin."""

    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(argpow.__file__)))

    def read(self, *path) -> str:
        with open(os.path.join(self.ROOT, *path), encoding="utf-8") as f:
            return f.read()

    def test_jobs_that_run_automatically_on_github(self):
        # the tests, and the builds once a week, for now without macOS; Electrum's other jobs need its keys or a Bitcoin node, and
        # a merge can bring a new one
        folder = os.path.join(self.ROOT, ".github", "workflows")
        if not os.path.isdir(folder):
            self.skipTest("not in the source package")
        starts = {}
        for name in os.listdir(folder):
            section = re.search(r"^on:\n(.*?)^\S", self.read(folder, name), re.M | re.S).group(1)
            starts[name] = re.findall(r"^  (\w+):", section, re.M)
        self.assertEqual(["push", "pull_request", "workflow_dispatch"], starts.pop("tests.yml"))
        self.assertEqual(["schedule", "workflow_dispatch"], starts.pop("builds.yml"))
        builds = self.read(folder, "builds.yml")
        self.assertEqual(["30 2 * * 1"], re.findall(r"cron: '(.*?)'", builds))
        self.assertIn("  macos:\n    name: \"build: macOS\"\n    if: ${{ inputs.target == 'all' || inputs.target == 'macos' }}\n", builds)
        self.assertIn("regtest.yml", starts)
        self.assertEqual({name: ["workflow_dispatch"] for name in starts}, starts)

    def translated_texts(self):
        """(file, text) of each _("...") and qsTr("...") in the app, without the plugins that argentum refuses."""
        refused = [os.path.join("plugins", name) for name in constants.argentumMainnet.REFUSED_PLUGINS]
        package = os.path.join(self.ROOT, "electrum")
        for folder, _dirs, files in os.walk(package):
            if any(os.path.relpath(folder, package).startswith(p) for p in ("_vendor", "locale", *refused)):
                continue
            for name in files:
                path = os.path.join(folder, name)
                if name.endswith(".py"):
                    for node in ast.walk(ast.parse(self.read(path))):
                        if isinstance(node, ast.Call) and getattr(node.func, "id", None) == "_" and node.args \
                                and isinstance(node.args[0], ast.Constant):
                            yield os.path.relpath(path, package), node.args[0].value
                elif name.endswith(".qml"):
                    for m in re.finditer(r"""qsTr\(\s*("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')""", self.read(path)):
                        yield os.path.relpath(path, package), m.group(1)[1:-1]

    def test_no_text_speaks_of_bitcoin(self):
        not_shown = {
            os.path.join("gui", "qt", "main_window.py"): {"&Bitcoin Paper", "Fetching Bitcoin Paper..."},  # Bitcoin only
            os.path.join("hw_wallet", "plugin.py"): {"Invalid Bitcoin Address"},  # hardware wallets are refused
        }
        texts = list(self.translated_texts())
        self.assertGreater(len(texts), 1000)  # control: the scan finds the app's texts
        self.assertIn("&Bitcoin Paper", [text for _file, text in texts])
        found = [(file, text) for file, text in texts
                 if re.search(r"\bbitcoins?\b|\bm?btc\b", text, re.I) and text not in not_shown.get(file, ())
                 and not text.startswith("Electrum cannot pair with your {}.")]  # hardware wallets
        self.assertEqual([], found)

    def test_no_other_sentence_speaks_of_bitcoin(self):
        """Every string with a space in it, marked for translation or not. Left out: docstrings, the messages of asserts,
        and the plugins that argentum refuses."""
        refused = [os.path.join("plugins", name) for name in constants.argentumMainnet.REFUSED_PLUGINS]
        package = os.path.join(self.ROOT, "electrum")
        found, seen = [], 0
        for folder, _dirs, files in os.walk(package):
            if any(os.path.relpath(folder, package).startswith(p) for p in ("_vendor", "locale", "scripts", *refused)):
                continue
            for path in (os.path.join(folder, name) for name in files if name.endswith(".py")):
                nodes = list(ast.walk(ast.parse(self.read(path))))
                skip = {id(n.value) for n in nodes if isinstance(n, ast.Expr)}
                skip.update(id(part) for n in nodes if isinstance(n, ast.Assert) for part in ast.walk(n))
                for n in nodes:
                    if isinstance(n, ast.Constant) and isinstance(n.value, str) and " " in n.value and id(n) not in skip:
                        seen += 1
                        if re.search(r"\bbitcoins?\b|\bm?btc\b", n.value, re.I):
                            found.append((os.path.relpath(path, package), n.value))
        self.assertGreater(seen, 3000)  # control: the scan finds the strings
        not_shown = ("&Bitcoin Paper", "Fetching Bitcoin Paper...", "Invalid Bitcoin Address", "Electrum cannot pair with your {}.")
        self.assertEqual([], [(file, text) for file, text in found if not text.startswith(not_shown)])
        self.assertIn("plt.ylabel('ARG')", self.read("electrum", "plot.py"))  # one word, so not a sentence

    def test_window_title_and_wizards(self):
        from electrum.gui.qt.main_window import ElectrumWindow
        self.assertTrue(ElectrumWindow.get_app_name_and_version_str().startswith("argentarium "))
        texts = set(text for _file, text in self.translated_texts())
        for text in ("argentarium", "argentarium Terms of Use", "About argentarium", "Close argentarium?"):
            self.assertIn(text, texts)
        self.assertEqual({os.path.join("gui", "qt", "main_window.py"), os.path.join("gui", "qml", "components", "About.qml")},
                         {file for file, text in self.translated_texts() if text == "Based on Electrum."})
        self.assertEqual([], [text for text in texts if "Electrum-ARG" in text or "argentum wallet" in text])  # not the app's name

    def test_about_tells_where_the_name_comes_from(self):
        from electrum.gui import messages
        from electrum.gui.qt import main_window
        with mock.patch.object(main_window, "QMessageBox") as box, mock.patch.object(main_window, "QPixmap"):
            main_window.ElectrumWindow.show_about(mock.Mock())
        box.return_value.exec.assert_called_once_with()
        desktop, phone = box.return_value.setText.call_args.args[0], self.read("electrum", "gui", "qml", "components", "About.qml")
        for key in ("MSG_ARGENTARIUM_NAME", "MSG_ARGENTARIUM_LINE", "MSG_ARGENTARIUM_BOOK"):
            with self.subTest(key=key):
                self.assertIn(getattr(messages, key), desktop)
                self.assertIn(f"Config.getTranslatedMessage('{key}')", phone)
        picture = re.search(r"source: '.*/icons/(.*\.png)'", phone).group(1)
        self.assertEqual("electrum_about.png", picture)  # the logo for dark backgrounds, like the desktop's
        self.assertTrue(os.path.isfile(os.path.join(self.ROOT, "electrum", "gui", "icons", picture)))

    def test_about_shows_the_logo_of_argentum(self):
        # the eclipse is the wallet, the plain logo is the coin; the phone app is always dark
        from electrum.gui.qt import main_window
        shown = []
        for dark in (False, True):
            with mock.patch.object(main_window.ColorScheme, "dark_scheme", dark), mock.patch.object(main_window, "QMessageBox") as box, \
                    mock.patch.object(main_window, "QPixmap") as pixmap:
                main_window.ElectrumWindow.show_about(mock.Mock())
            box.return_value.setIconPixmap.assert_called_once_with(pixmap.return_value)
            shown.append(os.path.basename(pixmap.call_args.args[0]))
            self.assertTrue(os.path.isfile(pixmap.call_args.args[0]))
        self.assertEqual(["argentum.png", "argentum_dark.png"], shown)
        self.assertIn("/icons/argentum_dark.png'", self.read("electrum", "gui", "qml", "components", "About.qml"))

    def test_help_menu(self):
        from electrum.gui.qt import main_window
        for net, has_paper in ((constants.argentumMainnet, False), (constants.argentumTestnet, False),
                               (constants.BitcoinMainnet, True)):  # Bitcoin: control
            with self.subTest(net=net.NET_NAME):
                net.set_as_network()
                window = mock.MagicMock()
                with mock.patch.object(main_window, "QMenuBar"), mock.patch.object(main_window, "QAction"), \
                        mock.patch.object(main_window, "run_hook"), mock.patch.object(main_window, "webopen") as webopen:
                    main_window.ElectrumWindow.init_menubar(window)
                    actions = {c.args[0]: c.args[1] for c in window.help_menu.addAction.call_args_list if len(c.args) == 2}
                    actions["&Official website"]()
                self.assertEqual(has_paper, "&Bitcoin Paper" in actions)  # an argentum server does not have that tx
                webopen.assert_called_once_with(constants.GIT_REPO_URL)

    def test_app_icon_follows_the_theme(self):
        # the real app, window and start assistant, in a process of its own: their icon is the file for the theme
        code = """if 1:
            import os, sys, threading
            try:
                from electrum.gui.qt import ElectrumGui, util as qt_util
                from electrum.gui.qt.wizard.wallet import QENewWalletWizard
            except ImportError as e:
                sys.exit(f"no desktop gui: {e!r}")
            from electrum import mnemonic, util
            from electrum.daemon import Daemon
            from electrum.plugin import Plugins
            from electrum.simple_config import SimpleConfig
            from electrum.wallet import restore_wallet_from_text
            sys.excepthook = lambda *args: (sys.__excepthook__(*args), sys.stderr.flush(), os._exit(1))
            threading.Timer(50, os._exit, (2,)).start()  # a question box would wait for an answer
            folder, dark = sys.argv[1], sys.argv[2] == "dark"
            util.create_and_start_event_loop()
            config = SimpleConfig({"electrum_path": folder, "offline": True, "cmd": "gui"})
            plugins = Plugins(config, "qt")
            patch = qt_util.ColorScheme.update_from_widget
            # stand-in for the package qdarkstyle, which may be missing: only the outcome, a dark theme
            qt_util.ColorScheme.update_from_widget = staticmethod(lambda widget, force_dark=False: patch(widget, force_dark=dark))
            config.AUTOMATIC_CENTRALIZED_UPDATE_CHECKS = False  # else the first window asks
            gui = ElectrumGui(config=config, daemon=Daemon(config, listen_jsonrpc=False), plugins=plugins)
            seed = mnemonic.Mnemonic("en").make_seed(seed_type="standard")
            path = os.path.join(folder, "wallet")
            window = gui._create_window_for_wallet(restore_wallet_from_text(seed, path=path, config=config, gap_limit=2)["wallet"])
            wizard = QENewWalletWizard(config, gui.app, plugins, gui.daemon, os.path.join(folder, "new"))
            picture = lambda icon: icon.pixmap(128, 128).toImage()
            files = {name: picture(qt_util.read_QIcon(name)) for name in ("electrum.png", "argentarium_dark.png")}
            for icon in (gui.app.windowIcon(), window.windowIcon()):
                print([name for name, file in files.items() if file == picture(icon)])
            print([os.path.basename(wizard.icon_filename)])
            wizard.strt()  # its first page
            print([os.path.basename(wizard.icon_filename)])
            sys.stdout.flush()
            os._exit(0)
        """
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        for theme, want in (("light", "electrum.png"), ("dark", "argentarium_dark.png")):
            folder = os.path.join(self.unittest_base_path, theme)
            os.mkdir(folder)
            r = subprocess.run([sys.executable, "-B", "-c", code, folder, theme], cwd=root, capture_output=True, text=True, timeout=60,
                               env=dict(os.environ, QT_QPA_PLATFORM="offscreen"))
            if "no desktop gui" in r.stderr:
                self.skipTest(r.stderr)
            self.assertEqual(0, r.returncode, r.stderr[-2000:])
            with self.subTest(theme=theme):
                self.assertEqual([str([want])] * 4, r.stdout.splitlines()[-4:])

    def test_logo_of_the_first_page(self):
        # the red logo and name on a light background, the other look on a dark one, where red is hard to read
        try:
            from electrum.gui.qt.wizard import terms_of_use
        except ImportError as e:
            self.skipTest(f"needs the desktop gui: {e!r}")
        shown = {}
        for dark in (False, True):
            with mock.patch.object(terms_of_use.ColorScheme, "dark_scheme", dark), \
                    mock.patch.multiple(terms_of_use, QPixmap=mock.DEFAULT, QLabel=mock.DEFAULT, QHBoxLayout=mock.DEFAULT, WWLabel=mock.DEFAULT) as m, \
                    mock.patch.object(terms_of_use.WizardComponent, "__init__"):
                terms_of_use.WCTermsOfUseScreen.__init__(mock.Mock(), None, SimpleNamespace(config=SimpleConfig({"electrum_path": self.electrum_path})))
                shown[dark] = [c.args[0] for c in m["QPixmap"].call_args_list]
                m["QLabel"].return_value.setToolTip.assert_called_with("Pure silver. 999.")
        self.assertEqual(["electrum_darkblue_1.png", "electrum_text.png"], [os.path.basename(p) for p in shown[False]])
        self.assertEqual(["electrum_darkblue_1_dark.png", "electrum_text_dark.png"], [os.path.basename(p) for p in shown[True]])
        for path in shown[False] + shown[True]:
            self.assertTrue(os.path.isfile(path), path)

    def test_first_page_says_what_argentarium_is(self):
        from electrum.gui import messages
        self.assertIn("kept its silver", messages.MSG_ARGENTARIUM_NAME)
        phone = self.read("electrum", "gui", "qml", "components", "wizard", "WCTermsOfUseRequest.qml")
        line, terms = phone.find("Config.getTranslatedMessage('MSG_ARGENTARIUM_NAME')"), phone.find("wiz.termsOfUseText")
        self.assertTrue(0 < line < terms)  # it is there, above the terms
        try:
            from electrum.gui.qt.wizard import terms_of_use
        except ImportError as e:
            self.skipTest(f"needs the desktop gui: {e!r}")
        with mock.patch.multiple(terms_of_use, QPixmap=mock.DEFAULT, QLabel=mock.DEFAULT, QHBoxLayout=mock.DEFAULT, WWLabel=mock.DEFAULT) as m, \
                mock.patch.object(terms_of_use.WizardComponent, "__init__"):
            m["WWLabel"].side_effect = lambda *args: mock.Mock(first_text=args)
            page = mock.Mock()
            terms_of_use.WCTermsOfUseScreen.__init__(page, None, SimpleNamespace(config=SimpleConfig({"electrum_path": self.electrum_path})))
        added = [c.args[0] for c in page.layout().addWidget.call_args_list]
        self.assertEqual([(messages.MSG_ARGENTARIUM_NAME,), ()], [w.first_text for w in added])  # the line, then the terms
        added[1].setText.assert_called_once_with(messages.MSG_TERMS_OF_USE)

    def test_links_to_the_repository(self):
        self.assertEqual("https://github.com/argentum925/argentarium", constants.GIT_REPO_URL)
        for path in (("README.md",), ("setup.py",), ("contrib", "build-wine", "electrum.nsi"), ("electrum", "constants.py"),
                     ("electrum", "gui", "qml", "components", "About.qml"), ("io.github.argentum925.argentarium.metainfo.xml",),
                     ("fastlane", "metadata", "android", "en-US", "full_description.txt"), ("SECURITY.md",),
                     ("contrib", "build-wine", "README_windows.md"), ("contrib", "osx", "README_macos.md"),
                     ("contrib", "build-wine", "sign.sh"), ("contrib", "build-wine", "unsign.sh")):
            with self.subTest(path=path):
                names = set(re.findall(r"(?:github|githubusercontent)\.com/argentum925/([\w-]+)", self.read(*path)))
                self.assertEqual({"argentarium"}, names - {"argentum"})  # argentum: the node's repository

    def test_scripts_for_windows_files(self):
        for script in ("sign.sh", "unsign.sh"):
            text = self.read("contrib", "build-wine", script)
            self.assertNotRegex(text, r"electrum\.org|Electrum")
        self.assertEqual(2, text.count("https://github.com/argentum925/argentarium/releases/download/$version/$f"))

    def test_guides(self):
        windows = self.read("contrib", "build-wine", "README_windows.md")
        self.assertIn("### 3. Run argentarium:", windows)
        self.assertIn("./contrib/argpow/build.sh", windows)
        self.assertIn("`argentarium -g qml`", self.read("contrib", "android", "Readme.md"))
        self.assertIn("argentarium requires Python version", self.read("setup.py"))

    def test_translations_do_not_add_a_name(self):
        def translate(msg, translation):
            return i18n._ensure_translation_keeps_format_string_syntax_similar(lambda _msg: translation)(msg)
        for translation in ("&\u00dcber Electrum", "Bitcoinok", "wyp\u0142acanie BTC", "\ube44\ud2b8\ucf54\uc778 \uc8fc\uc18c", "\u6bd4\u7279\u5e01"):
            with self.subTest(translation):
                self.assertEqual("&About", translate("&About", translation))
        self.assertEqual("&\u00dcber", translate("&About", "&\u00dcber"))
        self.assertEqual("beruht auf Electrum", translate("based on Electrum", "beruht auf Electrum"))

    def test_example_script_uses_the_test_network(self):
        script = self.read("electrum", "scripts", "quick_start.py")
        options = ast.literal_eval(re.search(r"^config = SimpleConfig\((.*?)\)", script, re.M)[1])
        config = SimpleConfig({"electrum_path": self.electrum_path, **options})
        self.assertIs(constants.argentumTestnet, config.get_selected_chain())
        self.assertNotRegex(script, "(?m)^[^#]*gettransaction")

    def test_help_of_serialize_has_no_bitcoin_data(self):
        self.assertNotRegex(Commands.serialize.__doc__, "p2wpkh|tb1")

    def test_reports_come_to_us(self):
        # upstream's pages send security reports to its own developers and turn users of other coins away
        security = self.read("SECURITY.md")
        self.assertIn(constants.GIT_REPO_URL + "/security/advisories/new", security)
        self.assertNotIn("[AT]", security)
        self.assertNotIn("non-**Bitcoin**", self.read(".github", "ISSUE_TEMPLATE", "01_issue.yml"))
        config = self.read(".github", "ISSUE_TEMPLATE", "config.yml")
        self.assertNotIn("bitcointalk", config)
        # the link of a crash report fills in a plain issue, not the form
        self.assertRegex(config, r"(?m)^blank_issues_enabled: true$")

    def test_android_package(self):
        # its own id, or Android takes it for upstream's app; the id of a testnet build selects the network
        domain = re.search(r"^package\.domain = (\S+)$", self.read("contrib", "android", "buildozer_qml.spec"), re.M).group(1)
        self.assertNotEqual("org.electrum", domain)
        for package, want in ((f"{domain}.argentarium", {}), (f"{domain}.argtestnet.argentarium", {"argtestnet": True}),
                              ("org.electrum.testnet.electrum", {})):  # upstream's testnet app
            with self.subTest(package=package), mock.patch.object(util, "get_android_package_name", return_value=package):
                options = {}
                SimpleConfig.set_chain_config_opt_based_on_android_packagename(options)
                self.assertEqual(want, options)

    def test_windows_installer(self):
        # the installer removes what it finds under its own name: that must not be an upstream Electrum
        nsi = self.read("contrib", "build-wine", "electrum.nsi")
        self.assertIn('!define PRODUCT_NAME "argentarium"', nsi)
        self.assertNotIn("Electrum Technologies GmbH", nsi)

    @unittest.skipIf(sys.platform == "win32", "a bash script")
    def test_release_script(self):
        # Real: release.sh and git, in a small repository. Stand-ins: the four builds, which leave a file of the right name, keytool and gpg
        source = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        root, home, tools = (os.path.join(self.electrum_path, name) for name in ("repo", "home", "tools"))
        for name in ("contrib/release.sh", "contrib/build_tools_util.sh", "contrib/print_electrum_version.py", "contrib/sign_packages",
                     "electrum/version.py"):
            os.makedirs(os.path.dirname(os.path.join(root, name)), exist_ok=True)
            shutil.copy(os.path.join(source, name), os.path.join(root, name))
        version = ELECTRUM_VERSION

        def script(path, text):
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8") as f:
                f.write("#!/bin/bash\n" + text + "\n")
            os.chmod(path, 0o755)

        def build(folder, text):
            script(os.path.join(root, "contrib", folder, "build.sh"), text)

        build("build-linux/sdist", f'echo x > "dist/argentarium-${{OMIT_UNCLEAN_FILES:+sourceonly-}}{version}.tar.gz"')
        build("build-linux/appimage", "echo x > dist/argentarium-$(git describe --tags --abbrev=10)-x86_64.AppImage")
        build("build-wine", "mkdir -p contrib/build-wine/dist; touch contrib/build-wine/dist/argentarium-$(git describe --tags --abbrev=10){,-portable,-setup}.exe")
        build("android", f'echo "$# arguments: $@" > "$ARGUMENTS"; echo x > dist/argentarium-{version}-arm64-v8a-release.apk')
        script(os.path.join(tools, "keytool"), """[ -f "$3" ] || { echo "keytool: no such file"; exit 1; }
            [ "$4 $5" = "-storepass right words" ] || { echo "keytool: wrong password"; exit 1; }""")
        # the fingerprint of the public key in the repository (RFC 4880, 12.2) is the one in the script
        armor = self.read("pubkeys", "Plutus47.asc").split("\n\n", 1)[1].split("\n=")[0]
        packet = base64.b64decode(armor)
        self.assertEqual(0x99, packet[0])  # a public key with two bytes of length
        fingerprint = hashlib.sha1(packet[:3 + int.from_bytes(packet[1:3], "big")]).hexdigest().upper()
        self.assertIn(f'PUBKEY="--local-user {fingerprint}"', self.read("contrib", "release.sh"))
        script(os.path.join(tools, "gpg"), """while [ $# -gt 1 ]; do [ "$1" = --output ] && out="$2"; shift; done
            echo "signature of $1" > "$out\"""")
        for folder in (home, os.path.join(root, "dist")):
            os.mkdir(folder)
        with open(os.path.join(root, ".gitignore"), "w", encoding="utf-8") as f:
            f.write("dist/\n__pycache__/\n")
        env = dict(os.environ, HOME=home, PATH=tools + os.pathsep + os.environ["PATH"], GIT_CONFIG_NOSYSTEM="1", PYTHONDONTWRITEBYTECODE="1",
                   ARGUMENTS=os.path.join(home, "arguments"))

        def git(*args):
            subprocess.run(["git", "-c", "user.name=test", "-c", "user.email=", *args], cwd=root, env=env, check=True, capture_output=True)

        def release(password="right words"):
            r = subprocess.run([os.path.join(root, "contrib", "release.sh"), "Plutus47"], cwd=root, env=env, input=password + "\ny\n",
                               capture_output=True, text=True, timeout=60)
            return r.returncode, r.stdout + r.stderr

        def refused(reason, **kwargs):
            code, output = release(**kwargs)
            self.assertNotEqual(0, code)
            self.assertIn(reason, output)

        git("init", "-q")
        git("add", ".")
        git("commit", "-q", "-m", "test")
        refused("keytool: no such file")
        open(os.path.join(home, "argentarium-android.keystore"), "w").close()
        refused("keytool: wrong password", password="wrong")
        refused("No names found")  # no tag
        git("tag", "-a", version, "-m", version)
        open(os.path.join(root, "new"), "w").close()
        refused("not clean")
        os.remove(os.path.join(root, "new"))
        dist = os.path.join(root, "dist")
        self.assertEqual([], os.listdir(dist))  # nothing was built so far
        code, output = release()
        self.assertEqual(0, code, output)
        self.assertNotIn("right words", output)
        with open(env["ARGUMENTS"], encoding="utf-8") as f:
            self.assertEqual("4 arguments: qml arm64-v8a release right words\n", f.read())
        ends = (".tar.gz", "-x86_64.AppImage", ".exe", "-portable.exe", "-setup.exe", "-arm64-v8a-release.apk")
        names = {f"argentarium-sourceonly-{version}.tar.gz", *(f"argentarium-{version}{end}" for end in ends)}
        self.assertEqual(names | {name + ".Plutus47.asc" for name in names}, set(os.listdir(dist)))
        for name in names:
            with open(os.path.join(dist, name + ".Plutus47.asc"), encoding="utf-8") as f:
                self.assertEqual(f"signature of {name}\n", f.read())
        # what is there is not built again
        os.remove(env["ARGUMENTS"])
        self.assertEqual(0, release()[0])
        self.assertFalse(os.path.exists(env["ARGUMENTS"]))
        # an old tag, or a build that leaves no file, stops it
        git("commit", "-q", "--allow-empty", "-m", "test")
        refused("versions differ")
        shutil.rmtree(dist)
        os.mkdir(dist)
        build("build-linux/appimage", "true")
        git("commit", "-q", "-a", "-m", "test")
        git("tag", "-f", "-a", version, "-m", version)
        refused("sha256sum: 'dist/*.AppImage'")

    def test_names_of_the_files_to_download(self):
        # the build scripts and the scripts that publish a release must agree on them (macOS is not changed yet)
        wine = self.read("contrib", "build-wine", "build-electrum-git.sh")
        self.assertEqual(["argentarium"], re.findall(r"^NAME_ROOT=(.*)$", wine, re.M))
        nsi = self.read("contrib", "build-wine", "electrum.nsi")
        self.assertEqual({"argentarium"}, set(re.findall(r"\$INSTDIR\\(\w+)-\$\{PRODUCT_VERSION\}\.exe", nsi)))  # what the shortcuts start
        self.assertIn('APPIMAGE="$DISTDIR/argentarium-$VERSION-x86_64.AppImage"', self.read("contrib", "build-linux", "appimage", "make_appimage.sh"))
        spec = self.read("contrib", "android", "buildozer_qml.spec")  # its package.name also names the apk
        self.assertEqual(["argentarium"], re.findall(r"^package\.name = (.*)$", spec, re.M))
        self.assertEqual(["argentarium"], re.findall(r"^android\.add_jars = .*/libs_collections/(\w+)/jar/", spec, re.M))
        for script in ("make_download", "add_cosigner", "release.sh"):
            with self.subTest(script=script):
                names = re.findall(r"""["'](\w+)-[^"'\s]*\.(?:AppImage|exe|apk|tar\.gz)["']""", self.read("contrib", script))
                self.assertGreater(len(names), 6)
                self.assertEqual({"argentarium"}, {name.lower() for name in names})

    def test_linux_command_and_launcher(self):
        # nothing that Electrum installs too, except the Python package
        setup = self.read("setup.py")
        self.assertIn("scripts=['electrum/argentarium']", setup)
        self.assertIn("['argentarium.desktop']", setup)
        self.assertEqual(2, setup.count("['electrum/gui/icons/argentarium.png']"))
        self.assertTrue(os.path.samefile(os.path.join(self.ROOT, "run_argentarium"), os.path.join(self.ROOT, "electrum", "argentarium")))
        icons = os.path.join(self.ROOT, "electrum", "gui", "icons")
        self.assertTrue(filecmp.cmp(os.path.join(icons, "electrum.png"), os.path.join(icons, "argentarium.png"), shallow=False))
        desktop = self.read("argentarium.desktop")
        self.assertEqual(["argentarium"], re.findall(r"^Icon=(.*)$", desktop, re.M))
        self.assertEqual(["argentarium"], re.findall(r"^StartupWMClass=(.*)$", desktop, re.M))
        for gui in ("qt", "qml"):
            self.assertIn("setDesktopFileName('argentarium')", self.read("electrum", "gui", gui, "__init__.py"))
        metainfo = self.read("io.github.argentum925.argentarium.metainfo.xml")
        self.assertIn("<id>io.github.argentum925.argentarium</id>", metainfo)
        self.assertIn('<launchable type="desktop-id">argentarium.desktop</launchable>', metainfo)
        self.assertIn('"${APPDIR}/usr/bin/argentarium"', self.read("contrib", "build-linux", "appimage", "apprun.sh"))
        for file in (os.path.join("electrum", "__init__.py"), "run_argentarium"):  # how it knows that it runs from its source
            self.assertIn('"argentarium.desktop")', self.read(file))

    def test_hints_name_the_command(self):
        from electrum import commands
        self.assertIn("'argentarium help <command>'", commands.get_parser().format_help())
        for file in ("run_argentarium", os.path.join("electrum", "commands.py"), os.path.join("electrum", "gui", "stdio.py"),
                     os.path.join("electrum", "gui", "text.py")):
            with self.subTest(file=file):
                source = self.read(file)
                self.assertEqual([], re.findall(r"(?:['|] ?|\$ )electrum (?:-\w|[a-z]+)[^\n]*", source))
                self.assertRegex(source, r"'(?:\$ )?argentarium (?:-\w|[a-z]+)")  # control

    def test_command_help_speaks_of_argentum(self):
        from electrum import commands
        texts = [(name, text) for name, c in commands.known_commands.items() for text in (c.description, *c.arg_descriptions.values()) if text]
        self.assertGreater(len(texts), 150)  # control: the help texts are found
        self.assertIn("argentum address", [text for _name, text in texts])
        self.assertEqual([], [(name, text) for name, text in texts if re.search(r"bitcoin|\bbtc\b", text, re.I)])

    def test_network_name_on_the_phone(self):
        try:
            from electrum.gui.qml.qenetwork import QENetwork
        except ImportError as e:
            self.skipTest(f"needs the mobile gui: {e!r}")
        for net, want in ((constants.argentumMainnet, "Mainnet"), (constants.argentumTestnet, "Testnet"),
                          (constants.argentumRegtest, "Regtest"), (constants.BitcoinTestnet, "Testnet")):  # Bitcoin: control
            with self.subTest(net=net.NET_NAME):
                net.set_as_network()
                self.assertEqual(want, QENetwork.networkName.fget(mock.Mock()))

    def test_files_it_writes(self):
        from electrum import logging as electrum_logging
        source = self.read("electrum", "logging.py")
        self.assertEqual(2, source.count('"argentarium_log_'))  # one to write, one to delete the old ones
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder)
        for i in range(4):
            with open(os.path.join(folder, f"argentarium_log_2026010{i + 1}T000000Z_1.log"), "w") as f:
                f.write("x")
        electrum_logging._delete_old_logs(pathlib.Path(folder), num_files_keep=1, max_total_size=10 ** 6)
        self.assertLess(len(os.listdir(folder)), 4)
        for file, name in (("history_list.py", "argentarium-history-"), ("main_window.py", "argentarium-private-keys-"), ("util.py", "argentarium_{}.json")):
            self.assertIn(name, self.read("electrum", "gui", "qt", file))
        self.assertEqual(2, self.read("run_argentarium").count("'argentarium_data'"))

    def test_plugin_key_is_not_the_one_of_electrum(self):
        # a key that the user set for Electrum's plugins says nothing about argentarium's
        from electrum.plugin import Plugins
        self.assertEqual("argentarium", os.path.basename(os.path.dirname(Plugins.keyfile_posix)))
        self.assertEqual(["argentarium", "PluginsKey"], Plugins.keyfile_windows.split("\\")[-2:])
        self.assertNotRegex(self.read("electrum", "plugin.py"), r"SOFTWARE\\+Electrum")

    def test_texts_that_name_electrum(self):
        # only in the credit, and in texts about Lightning channels, which argentum does not have
        for file, text in self.translated_texts():
            if file.endswith("plugin.py") and text.startswith("Electrum cannot pair with your {}."):  # hardware wallets are refused
                continue
            with self.subTest(file=file, text=text):
                if re.search("[Cc]hannel|Lightning", text):
                    continue
                rest = re.sub(r"Based on Electrum\.|Electrum developers|Electrum Technologies GmbH", "", text)
                self.assertNotIn("Electrum", rest)

    def test_licence_is_in_the_apps(self):
        # the MIT licence asks for its notice in every copy. The Android app has the file without a line of its own
        self.assertIn("Copyright (c) 2011-2024 The Electrum developers", self.read("LICENCE"))
        appimage = self.read("contrib", "build-linux", "appimage", "make_appimage.sh")
        copy = 'cp "$PROJECT_ROOT/LICENCE" "$APPDIR/LICENCE"'
        self.assertRegex(appimage, "(?m)^" + re.escape(copy) + "$")
        self.assertLess(appimage.index(copy), appimage.index('info "creating the AppImage."'))
        for system in ("build-wine", "osx"):
            with self.subTest(system=system):
                datas = re.search(r"(?ms)^datas = \[\n(.*?)^\]", self.read("contrib", system, "pyinstaller.spec")).group(1)
                self.assertRegex(datas, r'(?m)^    \(f"\{PROJECT_ROOT\}/LICENCE", "\."\),$')

    def test_licences_of_the_hash_library(self):
        # its authors ask for their notices in every copy. They were read at one commit of argentum: a new one means reading them again
        path = ("electrum", "libargpow-licences.txt")  # beside the library: Linux, Android and the source package have it without a line
        text = self.read(*path)
        pin = re.search(r"commit ([0-9a-f]{40})\)", text).group(1)
        for recipe in (("contrib", "argpow", "build.sh"), ("contrib", "android", "p4a_recipes", "libargpow", "__init__.py")):
            self.assertEqual({pin}, set(re.findall(r"\b[0-9a-f]{40}\b", self.read(*recipe))), recipe)
        for system in ("build-wine", "osx"):
            with self.subTest(system=system):
                datas = re.search(r"(?ms)^datas = \[\n(.*?)^\]", self.read("contrib", system, "pyinstaller.spec")).group(1)
                self.assertRegex(datas, r'(?m)^    \(f"\{PROJECT_ROOT\}/\{PYPKG\}/libargpow-licences\.txt", PYPKG\),$')
        self.assertRegex(self.read("MANIFEST.in"), r"(?m)^graft electrum$")
        android = self.read("contrib", "android", "buildozer_qml.spec")
        self.assertIn("txt", re.search(r"(?m)^source\.include_exts = (.*)$", android).group(1).split(","))
        # every notice in the source code, where it is there (contrib/argpow/build.sh fetches it)
        source = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "contrib", "argentum")
        if not os.path.isdir(source):
            self.skipTest("the source code of argentum is not here")
        words = lambda s: re.sub(r"[\W_]+", " ", s)
        sources = re.search(r'(?s)SOURCES="(.*?)"', self.read("contrib", "argpow", "build.sh")).group(1)
        folders = {os.path.dirname(name.replace("$C", "src/crypto")) for name in sources.split() if name.startswith("$C")}
        self.assertEqual({"src/crypto", "src/crypto/lyra2", "src/crypto/argon2"}, folders)
        names = {os.path.basename(name) for name in sources.split()} | {"yescrypt.h", "yescrypt-simd.c", "yescrypt-platform.c", "sysendian.h"}
        holders = set()
        for folder in folders:
            for name in names & set(os.listdir(os.path.join(source, folder))):
                with open(os.path.join(source, folder, name), encoding="utf-8") as f:
                    holders |= {words(line).strip() for line in re.findall(r"(?m)^[ *]*(Copyright [^\n]*\d{4}[^\n]*)$", f.read())}
        self.assertGreater(len(holders), 7)
        self.assertEqual([], sorted(holder for holder in holders if holder not in words(text)))
        with open(os.path.join(source, "COPYING"), encoding="utf-8") as f:
            self.assertIn(words(f.read()).strip(), words(text))

    def test_licences_of_software_by_others(self):
        path = "electrum/third-party-licences.txt"
        text = self.read(*path.split("/"))
        parts = re.findall(r"(?m)^-{75}\n(\d+)\. (.+)$", text)
        self.assertEqual([str(n + 1) for n in range(len(parts))], [n for n, _ in parts])
        for named in set(re.findall(r'"(\d+)\. ([^"\n]+)"', text)):  # a part that points to the text of another one
            self.assertIn(named, parts)
        # the versions that we build with: a new one means reading its licence again
        names = [name for _, name in parts]
        build = {name: self.read("contrib", *file) for name, file in {
            "appimage": ("build-linux", "appimage", "make_appimage.sh"), "wine": ("build-wine", "prepare-wine.sh"),
            "pip": ("deterministic-build", "requirements-binaries.txt"), "zxing": ("make_zxing.sh",), "libusb": ("make_libusb.sh",),
            "libsecp256k1": ("make_libsecp256k1.sh",)}.items()}
        recipe = {name: self.read("contrib", "android", "p4a_recipes", name, "__init__.py") for name in ("python3", "openssl", "sqlite3", "libffi")}
        for name, source, pattern in (
                ("Python, {}", build["appimage"], r"(?m)^PYTHON_VERSION=(.+)$"), ("Python, {}", build["wine"], r"(?m)^PYTHON_VERSION=(.+)$"),
                ("Python, {}", recipe["python3"], r'version = "(.+)"'), ("OpenSSL, {}", recipe["openssl"], r'version = "(.+)"'),
                ("SQLite, {}", recipe["sqlite3"], r'version = "(.+)"'), ("libffi, {}", recipe["libffi"], r'version = "v(.+)"'),
                ("ICU, 73, beside Qt {}", build["pip"], r"(?m)^PyQt6-Qt6==(\S+)"),
                ("ZXing (zxing-cpp), 3.1.1 (commit {:.8})", build["zxing"], r'ZXING_VERSION="(.+)"'),
                ("libusb, 1.0.30 (commit {:.8})", build["libusb"], r'LIBUSB_VERSION="(.+)"'),
                ("libsecp256k1, 0.8.0 (commit {:.8})", build["libsecp256k1"], r'LIBSECP_VERSION="(.+)"')):
            with self.subTest(name=name):
                self.assertIn(name.format(re.search(pattern, source)[1]), names)
        # the file gets into every app. Linux and the source package take the folder electrum/ whole
        self.assertRegex(self.read("MANIFEST.in"), r"(?m)^graft electrum$")
        windows = self.read("contrib", "build-wine", "pyinstaller.spec")
        self.assertIn('    (f"{PROJECT_ROOT}/{PYPKG}/third-party-licences.txt", PYPKG),\n', re.search(r"(?ms)^datas = \[\n(.*?)^\]", windows)[1])
        android = self.read("contrib", "android", "buildozer_qml.spec")
        self.assertLessEqual({"txt", "md", "bsd", "apache", "license"}, set(re.search(r"(?m)^source\.include_exts = (.*)$", android)[1].split(",")))
        kept = re.search(r"(?m)^source\.include_patterns = (.*)$", android)[1].split(",")
        self.assertEqual({"packages/aiohttp-*.dist-info/licenses/*", "packages/frozenlist-*.dist-info/licenses/*"}, set(kept))
        linux = build["appimage"]
        block = linux.index('LICENCES="$APPDIR/licences"')
        self.assertLess(linux.index("rm -rf \"$APPDIR\"/usr/{share,include}"), block)
        self.assertLess(block, linux.index('rm -rf "$PYDIR"/site-packages/*.dist-info/'))  # after that they are gone

    def test_sources_of_gpl_software_in_the_apps(self):
        # the versions in the addresses are the ones that we build with. Derived from no build file: FFmpeg 7.1.1, which is inside PyQt6-Qt6
        head = self.read("electrum", "third-party-licences.txt").partition("-" * 75)[0]
        listed = re.findall(r"(?m)^ \* (.+?): (https://\S+)$", head)
        find = lambda pattern, *file: re.search(pattern, self.read("contrib", *file))[1]
        pip = lambda name, file: find(rf"(?m)^{name}==(\S+)", "deterministic-build", file)
        recipe = lambda name: find(r'_version == "(.+)"', "android", "p4a_recipes", name, "__init__.py")
        pypi = "https://pypi.org/project/{}/{}/#files".format
        qt = lambda version: f"https://download.qt.io/archive/qt/{version.rpartition('.')[0]}/{version}/single/"
        pyqt, pyqt_android = pip("PyQt6", "requirements-binaries.txt"), recipe("pyqt6")
        qt6, qt6_android, ffmpeg = pip("PyQt6-Qt6", "requirements-binaries.txt"), recipe("qt6"), recipe("ffmpeg_qt")
        trezor, libusb1 = pip("trezor", "requirements-hw.txt"), pip("libusb1", "requirements-hw.txt")
        libfuse = re.search(r"(?m)^\d+\. libfuse in the AppImage runtime, (.+)$", self.read("electrum", "third-party-licences.txt"))[1]
        self.assertEqual([
            (f"PyQt6 {pyqt} (Linux, Windows)", pypi("PyQt6", pyqt)),
            (f"PyQt6 {pyqt_android} (Android)", pypi("PyQt6", pyqt_android)),
            (f"Qt {qt6} (Linux, Windows)", qt(qt6)),
            (f"Qt {qt6_android} (Android)", qt(qt6_android)),
            ("FFmpeg 7.1.1 (Linux, Windows)", "https://ffmpeg.org/releases/ffmpeg-7.1.1.tar.xz"),
            (f"FFmpeg {ffmpeg} (Android)", f"https://ffmpeg.org/releases/ffmpeg-{ffmpeg}.tar.xz"),
            (f"libfuse {libfuse} (Linux)", f"https://github.com/libfuse/libfuse/tree/fuse-{libfuse}"),
            (f"trezor {trezor} (Linux, Windows)", pypi("trezor", trezor)),
            (f"libusb1 {libusb1} (Linux, Windows)", pypi("libusb1", libusb1)),
            ("libusb (Windows)", "https://github.com/libusb/libusb/tree/" + find(r'LIBUSB_VERSION="(.+)"', "make_libusb.sh")),
            ("packages of Debian 12 (Linux)", find(r"(?m)^deb-src (\S+) bookworm main$", "build-linux", "appimage", "apt.sources.list")),
        ], listed)

    def test_licences_of_python_packages_for_windows(self):
        # the real lines of the spec, with two packages made here
        spec = self.read("contrib", "build-wine", "pyinstaller.spec")
        lines = re.search(r"(?ms)^for package in importlib\.metadata\.distributions\(\):\n(?:    .*?\n)+", spec)[0]
        files = {"one-1.0.dist-info/licenses/sub/AUTHORS": 1, "one-1.0.dist-info/METADATA": 0, "one-1.0.dist-info/RECORD": 0, "one/LICENSE.py": 0,
                 "two-2.0.dist-info/LICENCE.txt": 1, "two-2.0.dist-info/COPYING": 1, "two-2.0.dist-info/METADATA": 0, "two-2.0.dist-info/RECORD": 0,
                 "two/_vendor/three-3.0.dist-info/NOTICE": 1}
        with tempfile.TemporaryDirectory() as site:
            for file in files:
                os.makedirs(os.path.dirname(os.path.join(site, file)), exist_ok=True)
                package = file.partition("/")[0].partition("-")[0]
                with open(os.path.join(site, file), "w") as f:
                    if file.endswith("RECORD"):
                        f.write("".join(f"{name},,\n" for name in files if name.startswith(package)))
                    elif file.endswith("METADATA"):
                        f.write(f"Metadata-Version: 2.1\nName: {package}\nVersion: 1\n")
            packages = list(importlib.metadata.distributions(path=[site]))
            self.assertEqual(2, len(packages))
            scope = {"re": re, "datas": [], "importlib": importlib}
            with mock.patch("importlib.metadata.distributions", lambda: packages):
                exec(lines, scope)
            self.assertEqual({(os.path.join(site, file), "licences/" + os.path.dirname(file)) for file, wanted in files.items() if wanted}, set(scope["datas"]))
            self.assertTrue(all(os.path.isfile(file) for file, _ in scope["datas"]))

    def test_nothing_a_user_meets_names_electrum(self):
        from electrum import commands
        for name in ("run_electrum", "electrum-env"):
            self.assertFalse(os.path.lexists(os.path.join(self.ROOT, name)))
        for path in (("README.md",), ("contrib", "build-wine", "README_windows.md"), ("tests", "regtest", "regtest.sh"),
                     ("contrib", "build-wine", "pyinstaller.spec"), ("contrib", "android", "Makefile"), ("MANIFEST.in",)):
            with self.subTest(path=path):
                self.assertNotRegex(self.read(*path), r"run_electrum\b")  # run_electrumx.sh is another program
                self.assertIn("run_argentarium", self.read(*path))
        # what opens in the browser, and the names of the seed types: these are not among the translated texts
        for path in (("qt", "main_window.py"), ("qt", "plugins_dialog.py"), ("qt", "seed_dialog.py"),
                     ("qml", "components", "wizard", "WCHaveSeed.qml")):
            with self.subTest(path=path):
                source = self.read("electrum", "gui", *path)
                self.assertNotRegex(source, r"https?://[\w.]*electrum\.org")
                self.assertNotRegex(source, r"""['"]Electrum['"]""")
        parser = commands.get_parser()
        pages = {name: sub for action in parser._actions if isinstance(action, argparse._SubParsersAction) for name, sub in action.choices.items()}
        self.assertGreater(len(pages), 100)  # control: the help pages of the commands are found
        for name, page in (("", parser), *pages.items()):
            texts = [page.description, page.epilog, *(action.help for action in page._actions)]  # hidden options too
            self.assertEqual([], [t for t in texts if t and "Electrum" in t], name)
        self.assertNotRegex(self.read("README.md"), r"(?i)crowdin")

    def test_testnet_shortcuts(self):
        flag = f"--{constants.argentumTestnet.cli_flag()}"
        desktop = self.read("argentarium.desktop")
        self.assertEqual(["%u", flag + " %u"], re.findall(r"^Exec=argentarium (.*)$", desktop, re.M))
        nsi = self.read("contrib", "build-wine", "electrum.nsi")
        self.assertEqual([flag], re.findall(r'Testnet\.lnk" "[^"]*" "([^"]*)"', nsi))
