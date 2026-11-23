"""Bitbux hardware wallet support."""

from .device import Device


class BitbuxClient(Device):
    """Minimal client for the Bitbux USB transport."""

    def close_device(self, *args):
        """Proxy for close_device."""
        return self._call("close_device", *args)

    def get_network(self, *args):
        """Proxy for get_network."""
        return self._call("get_network", *args)

    def get_master_fingerprint(self, *args):
        """Proxy for get_master_fingerprint."""
        return self._call("get_master_fingerprint", *args)

    def get_extended_pubkey(self, *args):
        """Proxy for get_extended_pubkey."""
        return self._call("get_extended_pubkey", *args)

    def sign_message(self, *args):
        """Proxy for sign_message."""
        return self._call("sign_message", *args)

    def sign_psbt(self, *args):
        """Proxy for sign_psbt."""
        return self._call("sign_psbt", *args)

    def display_address(self, *args):
        """Proxy for display_address."""
        return self._call("display_address", *args)

    def prompt_pin(self, *args):
        """Proxy for prompt_pin."""
        return self._call("prompt_pin", *args)

    def wipe_device(self, *args):
        """Proxy for wipe_device."""
        return self._call("wipe_device", *args)

    def toggle_passphrase(self, *args):
        """Proxy for toggle_passphrase."""
        return self._call("toggle_passphrase", *args)

    def get_firmware_version(self, *args):
        """Proxy for get_firmware_version."""
        return self._call("get_firmware_version", *args)

    def set_passphrase(self, *args):
        """Proxy for set_passphrase."""
        return self._call("set_passphrase", *args)

    def get_xpub(self, *args):
        """Proxy for get_xpub."""
        return self._call("get_xpub", *args)

    def sign_tx(self, *args):
        """Proxy for sign_tx."""
        return self._call("sign_tx", *args)

    def open_device(self, *args):
        """Proxy for open_device."""
        return self._call("open_device", *args)

    def close_device(self, *args):
        """Proxy for close_device."""
        return self._call("close_device", *args)

    def get_network(self, *args):
        """Proxy for get_network."""
        return self._call("get_network", *args)

    def get_master_fingerprint(self, *args):
        """Proxy for get_master_fingerprint."""
        return self._call("get_master_fingerprint", *args)

    def get_extended_pubkey(self, *args):
        """Proxy for get_extended_pubkey."""
        return self._call("get_extended_pubkey", *args)

    def sign_message(self, *args):
        """Proxy for sign_message."""
        return self._call("sign_message", *args)

    def sign_psbt(self, *args):
        """Proxy for sign_psbt."""
        return self._call("sign_psbt", *args)

    def display_address(self, *args):
        """Proxy for display_address."""
        return self._call("display_address", *args)

    def prompt_pin(self, *args):
        """Proxy for prompt_pin."""
        return self._call("prompt_pin", *args)

    def wipe_device(self, *args):
        """Proxy for wipe_device."""
        return self._call("wipe_device", *args)

    def toggle_passphrase(self, *args):
        """Proxy for toggle_passphrase."""
        return self._call("toggle_passphrase", *args)

    def get_firmware_version(self, *args):
        """Proxy for get_firmware_version."""
        return self._call("get_firmware_version", *args)

    def set_passphrase(self, *args):
        """Proxy for set_passphrase."""
        return self._call("set_passphrase", *args)

    def get_xpub(self, *args):
        """Proxy for get_xpub."""
        return self._call("get_xpub", *args)

    def sign_tx(self, *args):
        """Proxy for sign_tx."""
        return self._call("sign_tx", *args)

    def open_device(self, *args):
        """Proxy for open_device."""
        return self._call("open_device", *args)

    def close_device(self, *args):
        """Proxy for close_device."""
        return self._call("close_device", *args)

    def get_network(self, *args):
        """Proxy for get_network."""
        return self._call("get_network", *args)

    def get_master_fingerprint(self, *args):
        """Proxy for get_master_fingerprint."""
        return self._call("get_master_fingerprint", *args)

    def get_extended_pubkey(self, *args):
        """Proxy for get_extended_pubkey."""
        return self._call("get_extended_pubkey", *args)

    def sign_message(self, *args):
        """Proxy for sign_message."""
        return self._call("sign_message", *args)

    def sign_psbt(self, *args):
        """Proxy for sign_psbt."""
        return self._call("sign_psbt", *args)

    def display_address(self, *args):
        """Proxy for display_address."""
        return self._call("display_address", *args)

    def prompt_pin(self, *args):
        """Proxy for prompt_pin."""
        return self._call("prompt_pin", *args)

    def wipe_device(self, *args):
        """Proxy for wipe_device."""
        return self._call("wipe_device", *args)

