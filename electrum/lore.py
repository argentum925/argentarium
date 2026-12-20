"""Short lines about silver, shown in harmless places. One setting, GUI_SHOW_LORE, turns all of them off.

Never on a screen where people decide about money or safety: sending, seed words, passwords, keys, warnings, errors.
The real message always comes first and is complete without the line."""

from typing import TYPE_CHECKING, Sequence

from .bitcoin import COIN
from .i18n import _

if TYPE_CHECKING:
    from .simple_config import SimpleConfig

LINES = {
    'history': lambda: _("Silver remembers every hand it passes through."),
    'receive': lambda: _("Leave the door open. The owl knows the way."),
    'addresses': lambda: _("Many doors, one treasure."),
    'logo': lambda: _("Pure silver. 999."),
    'empty_history': lambda: _("The argentarium is empty. Your first silver is still on its way."),
    'first_coins': lambda: _("An owl has landed."),  # Athens put an owl on its silver coins, people called them owls
    '47': lambda: _("47. The number of silver."),  # the element
    '925': lambda: _("925. Sterling."),  # parts of silver in a thousand
    '999': lambda: _("999. As pure as it gets."),
}


def line(config: 'SimpleConfig', key: str) -> str:
    return LINES[key]() if config.GUI_SHOW_LORE else ""


def lines_for_received(config: 'SimpleConfig', amount_sat: int, *, is_first: bool) -> Sequence[str]:
    keys = ['first_coins'] if is_first else []
    keys += [key for key in ('47', '925', '999') if amount_sat == int(key) * COIN]
    return [text for key in keys if (text := line(config, key))]
