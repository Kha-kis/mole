"""
MOLE VPN Providers
"""

from .pia import PIAProvider

__all__ = ["PIAProvider", "ProtonProvider"]


def __getattr__(name):
    if name == 'ProtonProvider':
        from .proton import ProtonProvider
        return ProtonProvider
    raise AttributeError(name)
