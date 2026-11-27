"""TLS wire constants and cipher-suite semantics.

Cipher-suite *properties* are derived from the IANA registry naming grammar
``TLS_<KeyExchange>_<Authentication>_WITH_<Cipher>_<MAC>`` rather than being
hand-transcribed per suite. That keeps the table auditable: adding an ID only
requires its registry name.
"""

from __future__ import annotations

from dataclasses import dataclass

VERSION_NAMES: dict[int, str] = {
    0x0002: "SSL2.0",
    0x0300: "SSL3.0",
    0x0301: "TLS1.0",
    0x0302: "TLS1.1",
    0x0303: "TLS1.2",
    0x0304: "TLS1.3",
}
VERSION_IDS: dict[str, int] = {name: value for value, name in VERSION_NAMES.items()}
VERSION_ORDER = ["SSL2.0", "SSL3.0", "TLS1.0", "TLS1.1", "TLS1.2", "TLS1.3"]
GREASE_VALUES = {(v << 8) | v for v in range(0x0A, 0xFB, 0x11)}


def version_name(value: int) -> str:
    if value in GREASE_VALUES:
        return "GREASE"
    return VERSION_NAMES.get(value, f"UNKNOWN-0x{value:04X}")


def version_rank(name: str) -> int:
    try:
        return VERSION_ORDER.index(name)
    except ValueError:
        return -1


RECORD_CHANGE_CIPHER_SPEC = 20
RECORD_ALERT = 21
RECORD_HANDSHAKE = 22
RECORD_APPLICATION_DATA = 23
RECORD_TYPES = {
    20: "change_cipher_spec",
    21: "alert",
    22: "handshake",
    23: "application_data",
    24: "heartbeat",
}

HANDSHAKE_TYPES = {
    0: "hello_request",
    1: "client_hello",
    2: "server_hello",
    4: "new_session_ticket",
    5: "end_of_early_data",
    8: "encrypted_extensions",
    11: "certificate",
    12: "server_key_exchange",
    13: "certificate_request",
    14: "server_hello_done",
    15: "certificate_verify",
    16: "client_key_exchange",
    20: "finished",
    24: "key_update",
}

ALERT_LEVELS = {1: "warning", 2: "fatal"}
ALERT_DESCRIPTIONS = {
    0: "close_notify",
    10: "unexpected_message",
    20: "bad_record_mac",
    21: "decryption_failed",
    22: "record_overflow",
    30: "decompression_failure",
    40: "handshake_failure",
    41: "no_certificate",
    42: "bad_certificate",
    43: "unsupported_certificate",
    44: "certificate_revoked",
    45: "certificate_expired",
    46: "certificate_unknown",
    47: "illegal_parameter",
    48: "unknown_ca",
    49: "access_denied",
    50: "decode_error",
    51: "decrypt_error",
    60: "export_restriction",
    70: "protocol_version",
    71: "insufficient_security",
    80: "internal_error",
    86: "inappropriate_fallback",
    90: "user_canceled",
    100: "no_renegotiation",
    109: "missing_extension",
    110: "unsupported_extension",
    112: "unrecognized_name",
    116: "certificate_required",
    120: "no_application_protocol",
}

EXTENSION_NAMES = {
    0: "server_name",
    1: "max_fragment_length",
    5: "status_request",
    10: "supported_groups",
    11: "ec_point_formats",
    13: "signature_algorithms",
    14: "use_srtp",
    15: "heartbeat",
    16: "application_layer_protocol_negotiation",
    18: "signed_certificate_timestamp",
    21: "padding",
    22: "encrypt_then_mac",
    23: "extended_master_secret",
    35: "session_ticket",
    41: "pre_shared_key",
    42: "early_data",
    43: "supported_versions",
    44: "cookie",
    45: "psk_key_exchange_modes",
    47: "certificate_authorities",
    49: "post_handshake_auth",
    50: "signature_algorithms_cert",
    51: "key_share",
    65281: "renegotiation_info",
}

NAMED_GROUPS = {
    1: "sect163k1",
    19: "secp192r1",
    21: "secp224r1",
    23: "secp256r1",
    24: "secp384r1",
    25: "secp521r1",
    29: "x25519",
    30: "x448",
    256: "ffdhe2048",
    257: "ffdhe3072",
    258: "ffdhe4096",
    259: "ffdhe6144",
    260: "ffdhe8192",
    0x11EC: "X25519MLKEM768",
    0x6399: "X25519Kyber768Draft00",
}

SIGNATURE_SCHEMES = {
    0x0201: "rsa_pkcs1_sha1",
    0x0203: "ecdsa_sha1",
    0x0301: "rsa_pkcs1_sha224",
    0x0303: "ecdsa_sha224",
    0x0401: "rsa_pkcs1_sha256",
    0x0403: "ecdsa_secp256r1_sha256",
    0x0501: "rsa_pkcs1_sha384",
    0x0503: "ecdsa_secp384r1_sha384",
    0x0601: "rsa_pkcs1_sha512",
    0x0603: "ecdsa_secp521r1_sha512",
    0x0804: "rsa_pss_rsae_sha256",
    0x0805: "rsa_pss_rsae_sha384",
    0x0806: "rsa_pss_rsae_sha512",
    0x0807: "ed25519",
    0x0808: "ed448",
    0x0809: "rsa_pss_pss_sha256",
    0x080A: "rsa_pss_pss_sha384",
    0x080B: "rsa_pss_pss_sha512",
}

CIPHER_SUITES: dict[int, str] = {
    0x0000: "TLS_NULL_WITH_NULL_NULL",
    0x0001: "TLS_RSA_WITH_NULL_MD5",
    0x0002: "TLS_RSA_WITH_NULL_SHA",
    0x0003: "TLS_RSA_EXPORT_WITH_RC4_40_MD5",
    0x0004: "TLS_RSA_WITH_RC4_128_MD5",
    0x0005: "TLS_RSA_WITH_RC4_128_SHA",
    0x0006: "TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5",
    0x0007: "TLS_RSA_WITH_IDEA_CBC_SHA",
    0x0008: "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA",
    0x0009: "TLS_RSA_WITH_DES_CBC_SHA",
    0x000A: "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
    0x0011: "TLS_DHE_DSS_EXPORT_WITH_DES40_CBC_SHA",
    0x0012: "TLS_DHE_DSS_WITH_DES_CBC_SHA",
    0x0013: "TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA",
    0x0014: "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA",
    0x0015: "TLS_DHE_RSA_WITH_DES_CBC_SHA",
    0x0016: "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA",
    0x0017: "TLS_DH_anon_EXPORT_WITH_RC4_40_MD5",
    0x0018: "TLS_DH_anon_WITH_RC4_128_MD5",
    0x0019: "TLS_DH_anon_EXPORT_WITH_DES40_CBC_SHA",
    0x001A: "TLS_DH_anon_WITH_DES_CBC_SHA",
    0x001B: "TLS_DH_anon_WITH_3DES_EDE_CBC_SHA",
    0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA",
    0x0033: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
    0x0034: "TLS_DH_anon_WITH_AES_128_CBC_SHA",
    0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
    0x0039: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
    0x003A: "TLS_DH_anon_WITH_AES_256_CBC_SHA",
    0x003B: "TLS_RSA_WITH_NULL_SHA256",
    0x003C: "TLS_RSA_WITH_AES_128_CBC_SHA256",
    0x003D: "TLS_RSA_WITH_AES_256_CBC_SHA256",
    0x0067: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256",
    0x006B: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256",
    0x006C: "TLS_DH_anon_WITH_AES_128_CBC_SHA256",
    0x006D: "TLS_DH_anon_WITH_AES_256_CBC_SHA256",
    0x009C: "TLS_RSA_WITH_AES_128_GCM_SHA256",
    0x009D: "TLS_RSA_WITH_AES_256_GCM_SHA384",
    0x009E: "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
    0x009F: "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
    0x00A6: "TLS_DH_anon_WITH_AES_128_GCM_SHA256",
    0x00A7: "TLS_DH_anon_WITH_AES_256_GCM_SHA384",
    0x00FF: "TLS_EMPTY_RENEGOTIATION_INFO_SCSV",
    0x1301: "TLS_AES_128_GCM_SHA256",
    0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    0x1304: "TLS_AES_128_CCM_SHA256",
    0x1305: "TLS_AES_128_CCM_8_SHA256",
    0x5600: "TLS_FALLBACK_SCSV",
    0xC002: "TLS_ECDH_ECDSA_WITH_RC4_128_SHA",
    0xC003: "TLS_ECDH_ECDSA_WITH_3DES_EDE_CBC_SHA",
    0xC004: "TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA",
    0xC007: "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA",
    0xC008: "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA",
    0xC009: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
    0xC00A: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
    0xC011: "TLS_ECDHE_RSA_WITH_RC4_128_SHA",
    0xC012: "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
    0xC013: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
    0xC014: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
    0xC016: "TLS_ECDH_anon_WITH_RC4_128_SHA",
    0xC017: "TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA",
    0xC018: "TLS_ECDH_anon_WITH_AES_128_CBC_SHA",
    0xC019: "TLS_ECDH_anon_WITH_AES_256_CBC_SHA",
    0xC023: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
    0xC024: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
    0xC027: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
    0xC028: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
    0xC02B: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    0xC02C: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    0xCCA8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    0xCCA9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    0xCCAA: "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
}

_FORWARD_SECRET_KX = {"ECDHE", "DHE", "EECDH", "EDH"}
_AEAD_MODES = ("GCM", "CCM", "POLY1305")
_WEAK_CIPHERS = {"RC4", "DES", "3DES", "IDEA", "RC2", "SEED", "NULL"}
_WEAK_MACS = {"MD5", "SHA"}


@dataclass(frozen=True, slots=True)
class CipherSuiteInfo:
    id: int
    name: str
    known: bool
    tls13: bool
    key_exchange: str
    authentication: str
    encryption: str
    mac: str
    forward_secrecy: str
    aead: bool
    anonymous: bool
    export_grade: bool
    null_encryption: bool
    weak_cipher: bool
    weak_mac: bool
    is_scsv: bool

    def as_dict(self) -> dict:
        return {
            "id": f"0x{self.id:04X}",
            "name": self.name,
            "known": self.known,
            "key_exchange": self.key_exchange,
            "authentication": self.authentication,
            "encryption": self.encryption,
            "mac": self.mac,
            "forward_secrecy": self.forward_secrecy,
            "aead": self.aead,
            "anonymous": self.anonymous,
            "export_grade": self.export_grade,
            "null_encryption": self.null_encryption,
            "weak_cipher": self.weak_cipher,
            "weak_mac": self.weak_mac,
        }


def _classify(cipher_id: int, name: str, known: bool) -> CipherSuiteInfo:
    upper = name.upper()
    is_scsv = upper.endswith("_SCSV")
    tls13 = cipher_id in (0x1301, 0x1302, 0x1303, 0x1304, 0x1305)

    if not known:
        return CipherSuiteInfo(
            cipher_id, name, False, False, "unknown", "unknown", "unknown", "unknown",
            "unknown", False, False, False, False, False, False, False,
        )

    if tls13:
        body = upper[len("TLS_"):]
        parts = body.split("_")
        mac = parts[-1]
        encryption = "_".join(parts[:-1])
        return CipherSuiteInfo(
            cipher_id, name, True, True, "negotiated", "negotiated", encryption, mac,
            "yes", True, False, False, False, False, False, False,
        )

    if is_scsv:
        return CipherSuiteInfo(
            cipher_id, name, True, False, "n/a", "n/a", "n/a", "n/a",
            "n/a", False, False, False, False, False, False, True,
        )

    body = upper.removeprefix("TLS_").removeprefix("SSL_")
    export_grade = "_EXPORT" in body or "EXPORT_" in body
    body = body.replace("_EXPORT", "")

    if "_WITH_" in body:
        kx_auth, rest = body.split("_WITH_", 1)
    else:
        kx_auth, rest = body, ""

    kx_parts = kx_auth.split("_")
    if kx_parts and kx_parts[-1] in {"RSA", "DSS", "ECDSA", "ANON", "PSK"}:
        key_exchange = "_".join(kx_parts[:-1]) or kx_parts[-1]
        authentication = kx_parts[-1]
    else:
        key_exchange = kx_auth
        authentication = kx_auth
    if authentication == "ANON":
        authentication = "anon"

    rest_parts = rest.split("_") if rest else []
    mac = rest_parts[-1] if rest_parts else "unknown"
    encryption = "_".join(rest_parts[:-1]) if len(rest_parts) > 1 else (rest or "unknown")

    anonymous = authentication == "anon" or "ANON" in kx_auth
    aead = any(mode in encryption for mode in _AEAD_MODES)
    null_encryption = encryption.startswith("NULL") or encryption == "NULL"
    cipher_family = encryption.split("_")[0] if encryption else ""
    weak_cipher = cipher_family in _WEAK_CIPHERS or export_grade or null_encryption
    weak_mac = (not aead) and mac in _WEAK_MACS

    if key_exchange in _FORWARD_SECRET_KX:
        forward_secrecy = "yes"
    elif key_exchange in {"RSA", "DH", "ECDH", "PSK", "SRP", "KRB5"}:
        forward_secrecy = "no"
    else:
        forward_secrecy = "unknown"

    return CipherSuiteInfo(
        cipher_id, name, True, False, key_exchange, authentication, encryption, mac,
        forward_secrecy, aead, anonymous, export_grade, null_encryption,
        weak_cipher, weak_mac, False,
    )


_CACHE: dict[int, CipherSuiteInfo] = {}


def cipher_suite_info(cipher_id: int) -> CipherSuiteInfo:
    cached = _CACHE.get(cipher_id)
    if cached is not None:
        return cached
    if cipher_id in GREASE_VALUES:
        info = _classify(cipher_id, "GREASE", False)
    else:
        name = CIPHER_SUITES.get(cipher_id)
        info = _classify(cipher_id, name or f"UNKNOWN_CIPHER_0x{cipher_id:04X}", name is not None)
    _CACHE[cipher_id] = info
    return info


def cipher_suite_name(cipher_id: int) -> str:
    return cipher_suite_info(cipher_id).name
