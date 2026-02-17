"""Bitbux hardware wallet support."""

from .device import Device


class BitbuxClient(Device):
    """Minimal client for the Bitbux USB transport."""

    def close_device(self, *args):
        """Proxy for close_device."""
        return self._call("close_device", *args)

