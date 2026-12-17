"""Decides which addresses the scanner may talk to.

The control plane names a host. The scanner trusts neither the name nor its
DNS: only addresses inside the backends' network are used, and the connection
goes to exactly the address that was checked.
"""

import ipaddress
import socket

Address = ipaddress.IPv4Address


class Refused(Exception):
    pass


class Targets:
    def __init__(self, networks: list[str], reserved: list[str], lookup=socket.getaddrinfo):
        self.networks = [ipaddress.IPv4Network(n) for n in networks]
        self.reserved = reserved  # our own hosts on that network, such as Envoy
        self.lookup = lookup
        if not self.networks:
            raise ValueError("no network is permitted")

    def _resolve(self, host: str) -> set[Address]:
        try:
            found = self.lookup(host, None, socket.AF_INET, socket.SOCK_STREAM)
        except (OSError, UnicodeError) as e:
            raise Refused(f"{host} does not resolve") from e
        return {ipaddress.IPv4Address(entry[4][0]) for entry in found}

    def address(self, host: str) -> str:
        own = {a for name in self.reserved for a in self._resolve(name)}
        found = self._resolve(host)
        for a in found:
            if a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified or a in own:
                raise Refused(f"{host} leads to a forbidden address")
            if not any(a in n for n in self.networks):
                raise Refused(f"{host} is outside the permitted networks")
        return str(min(found))
