import asyncio
import base64
import importlib.util
import json
import os
import re
import struct
from types import SimpleNamespace
from unittest import mock

import aiorpcx
from aiorpcx.session import ExcessiveSessionCostError
import dns.rrset
import electrum_ecc as ecc

from electrum import bip21, bip32, bitcoin, blockchain, constants, fee_policy, keystore, mnemonic, segwit_addr, util
from electrum.bip39_recovery import account_discovery
from electrum.bitcoin import COIN
from electrum.blockchain import Blockchain, BlockchainManager, InvalidHeader, deserialize_header, hash_header, \
    hash_raw_header, pad_header
from electrum.crypto import sha256d
from electrum.fee_policy import FeePolicy
from electrum.interface import _to_basic_header, Interface, PaddedRSTransport, RequestCorrupted, ServerAddr
from electrum.network import Network
from electrum.simple_config import SimpleConfig
from electrum.transaction import BCDataStream, PartialTransaction, PartialTxOutput, SerializationError, Transaction, parse_output, script_GetOp
from electrum.address_synchronizer import TX_HEIGHT_UNCONFIRMED
from electrum.contacts import Contacts
from electrum.plugin import Plugins
from electrum.wallet import CannotBumpFee, CannotDoubleSpendTx, restore_wallet_from_text

from . import ElectrumTestCase
from .toyserver.toynetwork import ToyNetwork
from .toyserver.toyserver import ToyServer, ToyServerSession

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
    'main': constants.ArgentumMainnet,
    'test': constants.ArgentumTestnet,
    'regtest': constants.ArgentumRegtest,
}


class ArgentumTestCase(ElectrumTestCase):
    NET = constants.ArgentumMainnet

    def setUp(self):
        super().setUp()
        self.NET.set_as_network()

    def tearDown(self):
        constants.BitcoinMainnet.set_as_network()
        super().tearDown()


class TestArgentumNetwork(ArgentumTestCase):

    def test_default_network(self):
        config = SimpleConfig({'electrum_path': self.electrum_path})
        self.assertIs(constants.ArgentumMainnet, config.get_selected_chain())
        self.assertIsNone(constants.ArgentumMainnet.datadir_subdir())

    def test_data_folder_is_not_the_one_of_bitcoin_electrum(self):
        env = {k: os.environ.pop(k) for k in ("ELECTRUMDIR",) if k in os.environ}
        try:
            self.assertNotIn(os.path.basename(util.user_dir()), (".electrum", "Electrum"))
        finally:
            os.environ.update(env)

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
        # the update checker verifies Bitcoin signatures while another network is active
        key = ecc.ECPrivkey(b'\x01' * 32)
        constants.BitcoinMainnet.set_as_network()
        sig = bitcoin.ecdsa_sign_usermessage(key, "x", is_compressed=True)
        addr = bitcoin.pubkey_to_address('p2pkh', key.get_public_key_hex())
        constants.ArgentumMainnet.set_as_network()
        self.assertTrue(bitcoin.verify_usermessage_with_address(addr, sig, b"x", net=constants.BitcoinMainnet))

    def test_uri(self):
        addr = "AGeuPifcou5qeZCTF7vYhpXKGPK83Yaunj"
        uri = bip21.create_bip21_uri(addr, 150_000_000, "hi")
        self.assertEqual(f"argentum:{addr}?amount=1.5&message=hi", uri)
        self.assertEqual(150_000_000, bip21.parse_bip21_URI(uri)['amount'])
        with self.assertRaises(bip21.InvalidBitcoinURI):
            bip21.parse_bip21_URI(f"bitcoin:{addr}")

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

    def test_base_units(self):
        self.assertEqual(['ARG', 'mARG', 'bits', 'sat'], util.base_units_list)
        for unit in util.base_units_list:
            util.base_unit_name_to_decimal_point(unit)


class TestArgentumNoSegwit(ArgentumTestCase):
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
                with self.assertRaises(bitcoin.BitcoinException):
                    bitcoin.address_to_script(addr, net=net)
                # the prefix is right: the same address works once the switch is on
                on = type('On', (net,), {'SEGWIT_ENABLED': True})
                self.assertEqual(spk, bitcoin.address_to_script(addr, net=on).hex())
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
        with self.assertRaises(Exception):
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
        type('On', (constants.ArgentumMainnet,), {'SEGWIT_ENABLED': True}).set_as_network()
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


class TestArgentumFees(ArgentumTestCase):

    ARG_NETS = (constants.ArgentumMainnet, constants.ArgentumTestnet, constants.ArgentumRegtest)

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
        for net, asked in ((constants.ArgentumMainnet, False), (constants.BitcoinMainnet, True)):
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
        for net, shown in ((constants.ArgentumMainnet, False), (constants.BitcoinMainnet, True)):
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
            self.assertFalse(wallet.can_have_lightning())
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
        for net, possible in ((constants.ArgentumMainnet, False), (constants.ArgentumTestnet, False),
                              (constants.ArgentumRegtest, False), (constants.BitcoinMainnet, True)):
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
        for net, shown in ((constants.ArgentumMainnet, False), (constants.BitcoinMainnet, True)):
            net.set_as_network()
            # only the part of the window that shows the details
            with self.subTest(net=net.NET_NAME), mock.patch.object(TxDialog, "__init__", lambda self: None):
                from PyQt6.QtWidgets import QDialog, QVBoxLayout
                window = TxDialog()
                QDialog.__init__(window)
                window.main_window = window.config = window.wallet = mock.MagicMock()
                window.add_tx_stats(QVBoxLayout(window))
                self.assertEqual(shown, not window.rbf_label.isHidden())

    async def test_speeding_up_a_payment_with_a_child(self):
        # the only way on argentum: the miner looks at the fee of a tx together with its unconfirmed parents
        wallet, tx, outputs = await self._sent_payment()
        self.assertTrue(wallet.get_tx_info(Transaction(tx.serialize())).can_cpfp)
        child = wallet.cpfp(tx, 1_000_000)
        wallet.sign_transaction(child, password=None)
        self.assertTrue(child.is_complete())
        self.assertEqual([tx.txid()], [txin.prevout.txid.hex() for txin in child.inputs()])
        self.assertEqual(1_000_000, child.get_fee())
        self.assertFalse(child.is_rbf_enabled())


class TestArgentumCheckpoints(ArgentumTestCase):

    def test_mainnet_list(self):
        checkpoints = constants.net.CHECKPOINTS
        self.assertEqual(7_449_119, constants.net.max_checkpoint())  # the last group end below block 7,450,000
        self.assertEqual(len(checkpoints), len({block_hash for block_hash, target in checkpoints}))
        for block_hash, target in checkpoints:
            self.assertRegex(block_hash, "^[0-9a-f]{64}$")
            self.assertEqual(0, target)  # argentum has a difficulty for each algorithm, so there is none to store

    def test_other_networks_do_not_take_the_lists_of_mainnet(self):
        # the networks are subclasses of each other, and the lists are cached on the class
        self.assertTrue(constants.ArgentumMainnet.CHECKPOINTS)
        with mock.patch.object(constants.ArgentumMainnet, "_cached_default_servers", {"mainnet.example": {}}), \
                mock.patch.object(constants.ArgentumMainnet, "_cached_fallback_lnnodes", ["mainnet"]):
            for net in (constants.ArgentumTestnet, constants.ArgentumRegtest):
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
        fresh.ArgentumTestnet._cached_checkpoints = [("11" * 32, 0)]
        fresh.ArgentumTestnet._cached_default_servers = {"testnet.example": {}}
        fresh.ArgentumTestnet._cached_fallback_lnnodes = ["testnet"]
        net = fresh.ArgentumRegtest
        self.assertEqual(([], {}, []), (net.CHECKPOINTS, net.DEFAULT_SERVERS, list(net.FALLBACK_LN_NODES)))

    def test_headers_must_fit_the_list(self):
        # two groups below the checkpoints; a fork of argentum that a server made up cannot replace them
        raws = [GENESIS_HEADER] + make_chain(constants.net.GENESIS, 1, [V_SHA256D] * (2 * 2016 - 1))
        fake = raws[:2016] + make_chain(block_id(raws[2015]), 2016, [V_SHA256D] * 2016, salt=9)
        net = type('Short', (constants.ArgentumMainnet,), {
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


class TestArgentumHeaders(ArgentumTestCase):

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


class TestArgentumAccountDetection(ArgentumTestCase):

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


class EquihashNet(constants.ArgentumMainnet):
    """Mainnet after the planned algorithm swap. The swap has no height yet, so this one is made up."""
    EQUIHASH_START_HEIGHT = 3
    KNOWN_BLOCK_HASHES = {}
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


class TestArgentumEquihashHeaders(ArgentumTestCase):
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
        for net in (constants.ArgentumMainnet, constants.ArgentumTestnet, constants.ArgentumRegtest):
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


class TestArgentumHeaderDownload(ArgentumTestCase):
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


class TestArgentumGuiHelpers(ArgentumTestCase):

    def test_update_check_does_not_offer_bitcoin_electrum(self):
        self.assertIsNone(constants.net.UPDATE_CHECK_URL)
        self.assertNotIn("spesmilo", constants.GIT_REPO_ISSUES_URL)

    def test_qml_amount_field(self):
        from electrum.gui.qml.qeconfig import QEConfig
        qeconfig = QEConfig(SimpleConfig({'electrum_path': self.electrum_path}))
        self.assertIn("{0,8}", qeconfig._btcAmountRegex().pattern())

    def test_qml_units(self):
        path = os.path.join(os.path.dirname(util.__file__), "gui", "qml", "components", "Preferences.qml")
        with open(path, encoding="utf-8") as f:
            units = re.search(r"_baseunits: (\[.*\])", f.read()).group(1)
        self.assertEqual(util.base_units_list, json.loads(units.replace("'", '"')))


class TestArgentumOutsideServices(ArgentumTestCase):
    """Nothing may reach a service for Bitcoin: it would get argentum data, or give a Bitcoin address."""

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
        for net, offered in ((constants.ArgentumMainnet, False), (constants.ArgentumTestnet, False),
                             (constants.ArgentumRegtest, False), (constants.BitcoinMainnet, True)):
            net.set_as_network()
            for page in (pages.WCKeystoreType, pages.WCExtendKeystore, pages.WCCosignerKeystore):
                with self.subTest(net=net.NET_NAME, page=page.__name__), \
                        mock.patch.object(pages, "ChoiceWidget", side_effect=pages.ChoiceWidget) as widget:
                    page(None, None)
                    keys = [choice.key for choice in widget.call_args.kwargs['choices']]
                    self.assertIn('haveseed', keys)
                    self.assertEqual(offered, 'hardware' in keys)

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
