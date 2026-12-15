"""A sanity check between an address and where its network is said to be.

Each large IPv4 block is administered by one regional registry (RIR). When an address sits in
space administered by LACNIC (Latin America) or AfriNIC (Africa) but the geo/ASN database puts
it in, say, a US data centre, something is off: transferred address space, or a stale database.
It is only a hint — transfers are legitimate and happen — so the caller shows it as a note to
check, never as a verdict.

Only the blocks that belong wholly to one of these two registries are listed; the older,
mixed /8s are left out, so a missing answer means "nothing to say", not "consistent".
"""

from __future__ import annotations

import ipaddress

# First octet (/8) -> registry, for the blocks allocated as a whole to LACNIC or AfriNIC.
_LACNIC_8 = {177, 178, 179, 181, 186, 187, 189, 190, 191, 200, 201}
_AFRINIC_8 = {41, 102, 105, 154, 196, 197}

# Country codes each of those registries serves. Used only to decide whether the geo country
# is consistent with the address space; a code outside both sets never raises a note here.
_LACNIC_CC = frozenset({
    "AR", "BO", "BR", "CL", "CO", "CR", "CU", "DO", "EC", "GT", "GY", "HN", "HT", "MX", "NI",
    "PA", "PE", "PY", "SR", "SV", "UY", "VE", "BZ", "BQ", "AW", "CW", "SX", "GF", "FK", "GP",
    "MQ", "PR", "VI", "TT", "BB", "BS", "JM", "KY", "AG", "DM", "GD", "KN", "LC", "VC", "AI",
    "VG", "MS", "TC", "GL",
})
_AFRINIC_CC = frozenset({
    "DZ", "AO", "BJ", "BW", "BF", "BI", "CM", "CV", "CF", "TD", "KM", "CG", "CD", "CI", "DJ",
    "EG", "GQ", "ER", "ET", "GA", "GM", "GH", "GN", "GW", "KE", "LS", "LR", "LY", "MG", "MW",
    "ML", "MR", "MU", "MA", "MZ", "NA", "NE", "NG", "RW", "ST", "SN", "SC", "SL", "SO", "ZA",
    "SS", "SD", "SZ", "TZ", "TG", "TN", "UG", "EH", "ZM", "ZW", "RE", "YT", "SH",
})


def registry_of(ip: str) -> str | None:
    """LACNIC or AfriNIC when the address is wholly in that registry's space, else None."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if addr.version != 4:
        return None
    first = int(addr) >> 24
    if first in _LACNIC_8:
        return "LACNIC"
    if first in _AFRINIC_8:
        return "AfriNIC"
    return None


def rir_mismatch(ip: str, cc: str | None) -> str | None:
    """A note when the address space and the geo country point to different regions, else None.
    No country, or a country the registry serves, means no note."""
    if not cc:
        return None
    cc = cc.upper()
    rir = registry_of(ip)
    if rir == "LACNIC" and cc not in _LACNIC_CC:
        return f"{ip} is in LACNIC (Latin America) space but geolocated to {cc}"
    if rir == "AfriNIC" and cc not in _AFRINIC_CC:
        return f"{ip} is in AfriNIC (Africa) space but geolocated to {cc}"
    return None
