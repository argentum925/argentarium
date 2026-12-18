"""argentum: problems that stop the wallet from following argentum's chain, kept for every user interface to show.

Upstream Electrum has no such channel; the only chain problem it shows is a lagging server, in the status bar. One
problem leaves this wallet behind without refusing anything, so without a message only the log would say why:
- LIBRARY: libargpow (lyra2re2, groestl, argon2d, yescrypt) or hashlib.scrypt is missing, or a hash is wrong. Blocks of
  those algorithms are then "cannot tell" (argpow.ArgpowLibraryMissing) and the wallet stops at the first one.
The user interfaces read get() and listen for the 'argentum_warning' event, sent when the warnings change.
"""
from typing import Dict, Optional

from . import argpow, constants, util
from .i18n import _
from .logging import get_logger

_logger = get_logger(__name__)

LIBRARY = 'library'


class ArgentumWarnings:

    def __init__(self):
        self._texts = {}  # type: Dict[str, str]

    def get(self) -> Dict[str, str]:
        """The current warnings, by kind: user text."""
        return dict(self._texts)

    def _set(self, kind: str, text: Optional[str]) -> None:
        if self._texts.get(kind) == text:
            return
        if text is None:
            del self._texts[kind]
            _logger.info(f'warning cleared: {kind}')
        else:
            self._texts[kind] = text
            _logger.warning(f'{kind}: {text}')
        util.trigger_callback('argentum_warning')

    def check_library(self) -> None:
        """Run argentum's six known answers, where this network checks the work of blocks (not testnet, not Bitcoin)."""
        problem = None
        if constants.net.CHECK_POW and constants.net.DIFFICULTY_RULE != "bitcoin":
            problem = argpow.library_problem()
        self._set(LIBRARY, None if problem is None else ' '.join((
            _("This wallet cannot check the mining work of argentum blocks, so it cannot follow the chain."),
            _("Cause:"), problem)))
