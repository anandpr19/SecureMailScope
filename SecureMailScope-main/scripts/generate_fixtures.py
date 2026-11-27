#!/usr/bin/env python3
"""Generate the synthetic PCAP fixture corpus.

All traffic is fabricated. There is no real email content, no real credential,
no real hostname and no third-party capture anywhere in this corpus. Message
bodies are never included; the only payloads are protocol control lines and
synthetic TLS handshake bytes.

Reproducibility: timestamps, sequence numbers, TLS randoms and certificate
validity windows are all fixed constants. EC keys are derived from fixed
scalars. RSA keys cannot be derived deterministically, so they are generated
once and cached in ``fixtures/.keycache/`` (gitignored, never committed);
re-running with that cache present reproduces every capture byte for byte.

Usage:
    python scripts/generate_fixtures.py [--out fixtures] [--clean]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import tls_builder as tls  # noqa: E402
from cert_factory import (  # noqa: E402
    EXPIRED_FROM,
    EXPIRED_TO,
    FUTURE_FROM,
    FUTURE_TO,
    VALID_FROM,
    VALID_TO,
    build_certificate,
)
from pcap_builder import PcapBuilder, TCPFlow  # noqa: E402

T0 = 1767225600.0

ECDHE_RSA_AES256_GCM = 0xC030
ECDHE_ECDSA_AES128_GCM = 0xC02B
RSA_AES128_CBC_SHA = 0x002F
RSA_RC4_128_MD5 = 0x0004
RSA_3DES_CBC_SHA = 0x000A
DH_ANON_AES128_CBC_SHA = 0x0034
RSA_EXPORT_RC4_40_MD5 = 0x0003
TLS13_AES128_GCM = 0x1301

GROUPS = [29, 23, 24]
SIGALGS = [0x0403, 0x0804, 0x0401, 0x0503]

_CERT_CACHE: dict[str, list[bytes]] = {}


def chain(kind: str) -> list[bytes]:
    if kind in _CERT_CACHE:
        return _CERT_CACHE[kind]

    if kind == "strong":
        ca = build_certificate(
            common_name="SecureMailScope Synthetic Root CA",
            key_kind="ec256-ca",
            not_before=VALID_FROM,
            not_after=VALID_TO,
            serial=0x1000,
            is_ca=True,
        )
        leaf = build_certificate(
            common_name="mail.example.test",
            san_dns=[
                "mail.example.test",
                "smtp.example.test",
                "imap.example.test",
                "pop.example.test",
            ],
            key_kind="ec256",
            issuer_common_name="SecureMailScope Synthetic Root CA",
            issuer_key_kind="ec256-ca",
            not_before=VALID_FROM,
            not_after=VALID_TO,
            serial=0x1001,
        )
        result = [leaf, ca]
    elif kind == "weak_rsa1024_sha1":
        result = [
            build_certificate(
                common_name="legacy.example.test",
                san_dns=["legacy.example.test"],
                key_kind="rsa1024",
                not_before=VALID_FROM,
                not_after=VALID_TO,
                serial=0x2001,
                weak_hash="sha1",
            )
        ]
    elif kind == "expired_self_signed":
        result = [
            build_certificate(
                common_name="old.example.test",
                san_dns=["old.example.test"],
                key_kind="rsa2048",
                not_before=EXPIRED_FROM,
                not_after=EXPIRED_TO,
                serial=0x3001,
            )
        ]
    elif kind == "not_yet_valid":
        result = [
            build_certificate(
                common_name="future.example.test",
                san_dns=["future.example.test"],
                key_kind="ec256",
                not_before=FUTURE_FROM,
                not_after=FUTURE_TO,
                serial=0x3002,
            )
        ]
    elif kind == "hostname_mismatch":
        result = [
            build_certificate(
                common_name="other.example.test",
                san_dns=["other.example.test", "www.other.example.test"],
                key_kind="ec256",
                issuer_common_name="SecureMailScope Synthetic Root CA",
                issuer_key_kind="ec256-ca",
                not_before=VALID_FROM,
                not_after=VALID_TO,
                serial=0x4001,
            )
        ]
    elif kind == "orphan_leaf":
        result = [
            build_certificate(
                common_name="orphan.example.test",
                san_dns=["orphan.example.test"],
                key_kind="ec256",
                issuer_common_name="Absent Intermediate CA",
                issuer_key_kind="ec256-ca",
                not_before=VALID_FROM,
                not_after=VALID_TO,
                serial=0x5001,
            )
        ]
    else:  # pragma: no cover - guarded by callers
        raise ValueError(kind)

    _CERT_CACHE[kind] = result
    return result


def client_hello_bytes(
    *,
    record_version: str = "TLS1.0",
    legacy_version: str = "TLS1.2",
    ciphers: list[int],
    sni: str | None = "mail.example.test",
    supported_versions: list[str] | None = None,
    alpn: list[str] | None = None,
) -> bytes:
    extensions = []
    if sni:
        extensions.append(tls.ext_sni(sni))
    extensions.append(tls.ext_supported_groups(GROUPS))
    extensions.append(tls.ext_signature_algorithms(SIGALGS))
    if alpn:
        extensions.append(tls.ext_alpn(alpn))
    if supported_versions:
        extensions.append(tls.ext_client_supported_versions(supported_versions))
        extensions.append(tls.ext_key_share_client(29))
    extensions.append(tls.ext_renegotiation_info())
    return tls.record(
        22,
        record_version,
        tls.client_hello(
            legacy_version=legacy_version, cipher_ids=ciphers, extensions=extensions
        ),
    )


# Suites whose key exchange is ephemeral, and therefore send a
# ServerKeyExchange. Static-RSA suites send none at all, so emitting one would
# produce traffic no real server generates.
EPHEMERAL_SUITES = {
    ECDHE_RSA_AES256_GCM,
    ECDHE_ECDSA_AES128_GCM,
    DH_ANON_AES128_CBC_SHA,
}


def tls12_server_flight(
    *, version: str, cipher_id: int, der_chain: list[bytes], include_certificate: bool = True
) -> bytes:
    parts = [tls.record(22, version, tls.server_hello(
        legacy_version=version, cipher_id=cipher_id, extensions=[tls.ext_renegotiation_info()]
    ))]
    if include_certificate:
        parts.append(tls.record(22, version, tls.certificate_message(der_chain)))
    if cipher_id in EPHEMERAL_SUITES:
        parts.append(tls.record(22, version, tls.server_key_exchange()))
    parts.append(tls.record(22, version, tls.server_hello_done()))
    return b"".join(parts)


def do_tls12(
    flow: TCPFlow,
    *,
    version: str = "TLS1.2",
    cipher_id: int = ECDHE_RSA_AES256_GCM,
    cert: str | None = "strong",
    sni: str | None = "mail.example.test",
    offered: list[int] | None = None,
    record_version: str = "TLS1.0",
) -> None:
    """A complete, observable TLS 1.0-1.2 handshake plus application data."""
    ciphers = offered or [ECDHE_RSA_AES256_GCM, ECDHE_ECDSA_AES128_GCM, RSA_AES128_CBC_SHA]
    flow.send("c2s", client_hello_bytes(
        record_version=record_version, legacy_version=version, ciphers=ciphers, sni=sni
    ))
    flow.send("s2c", tls12_server_flight(
        version=version,
        cipher_id=cipher_id,
        der_chain=chain(cert) if cert else [],
        include_certificate=cert is not None,
    ))
    flow.send("c2s", tls.record(22, version, tls.client_key_exchange())
              + tls.change_cipher_spec(version)
              + tls.record(22, version, tls.finished()))
    flow.send("s2c", tls.change_cipher_spec(version) + tls.record(22, version, tls.finished(0x55)))
    flow.send("c2s", tls.application_data(version, 96))
    flow.send("s2c", tls.application_data(version, 128, seed=0x11))


def do_tls13(flow: TCPFlow, *, sni: str = "imap.example.test") -> None:
    """TLS 1.3: everything after ServerHello is encrypted and unobservable."""
    flow.send("c2s", client_hello_bytes(
        record_version="TLS1.0",
        legacy_version="TLS1.2",
        ciphers=[TLS13_AES128_GCM, 0x1302, 0x1303, ECDHE_RSA_AES256_GCM],
        sni=sni,
        supported_versions=["TLS1.3", "TLS1.2"],
        alpn=None,
    ))
    server_hello = tls.record(22, "TLS1.2", tls.server_hello(
        legacy_version="TLS1.2",
        cipher_id=TLS13_AES128_GCM,
        extensions=[tls.ext_server_supported_version("TLS1.3"), tls.ext_key_share_server(29)],
    ))
    flow.send("s2c", server_hello
              + tls.change_cipher_spec("TLS1.2")
              + tls.application_data("TLS1.2", 512, seed=0x40))
    flow.send("c2s", tls.change_cipher_spec("TLS1.2") + tls.application_data("TLS1.2", 64, 0x60))
    flow.send("s2c", tls.application_data("TLS1.2", 160, seed=0x90))


def _flow(builder: PcapBuilder, *, t0: float, idx: int, client_port: int,
          server_port: int, ipv6: bool = False) -> TCPFlow:
    if ipv6:
        client, server = ("2001:db8:acad::64", client_port), ("2001:db8:acad::19", server_port)
    else:
        client, server = ("192.0.2.64", client_port), ("198.51.100.19", server_port)
    return TCPFlow(
        builder,
        client=client,
        server=server,
        start_time=t0,
        client_isn=100000 + idx * 7919,
        server_isn=900000 + idx * 6271,
        ipv6=ipv6,
        flow_index=idx,
    )


SMTP_EHLO_FULL = (
    b"250-mail.example.test Hello\r\n"
    b"250-SIZE 52428800\r\n"
    b"250-8BITMIME\r\n"
    b"250-STARTTLS\r\n"
    b"250-ENHANCEDSTATUSCODES\r\n"
    b"250 PIPELINING\r\n"
)
SMTP_EHLO_NO_TLS = (
    b"250-mail.example.test Hello\r\n"
    b"250-SIZE 52428800\r\n"
    b"250-AUTH PLAIN LOGIN\r\n"
    b"250 PIPELINING\r\n"
)
SMTP_EHLO_STRIPPED = (
    b"250-mail.example.test Hello\r\n"
    b"250-SIZE 52428800\r\n"
    b"250-XXXXXXXX\r\n"
    b"250-AUTH PLAIN LOGIN\r\n"
    b"250 PIPELINING\r\n"
)
SMTP_EHLO_TLS_SECURED = (
    b"250-mail.example.test Hello\r\n"
    b"250-AUTH PLAIN LOGIN\r\n"
    b"250 PIPELINING\r\n"
)


def smtp_starttls_success(builder, *, t0, idx, port=587, cipher=ECDHE_RSA_AES256_GCM,
                          version="TLS1.2", cert="strong"):
    flow = _flow(builder, t0=t0, idx=idx, client_port=44000 + idx, server_port=port)
    flow.handshake()
    flow.send("s2c", b"220 mail.example.test ESMTP SecureMailScope-Fixture\r\n")
    flow.send("c2s", b"EHLO client.example.test\r\n")
    flow.send("s2c", SMTP_EHLO_FULL)
    flow.send("c2s", b"STARTTLS\r\n")
    flow.send("s2c", b"220 2.0.0 Ready to start TLS\r\n")
    do_tls12(flow, version=version, cipher_id=cipher, cert=cert)
    flow.teardown()
    return flow


def imap_starttls_success(builder, *, t0, idx, port=143, cipher=ECDHE_RSA_AES256_GCM,
                          version="TLS1.2", cert="strong", ipv6=False):
    flow = _flow(builder, t0=t0, idx=idx, client_port=44000 + idx, server_port=port, ipv6=ipv6)
    flow.handshake()
    flow.send(
        "s2c",
        b"* OK [CAPABILITY IMAP4rev1 STARTTLS LOGINDISABLED] mail.example.test ready\r\n",
    )
    flow.send("c2s", b"a001 CAPABILITY\r\n")
    flow.send(
        "s2c",
        b"* CAPABILITY IMAP4rev1 STARTTLS LOGINDISABLED\r\n"
        b"a001 OK CAPABILITY completed\r\n",
    )
    flow.send("c2s", b"a002 STARTTLS\r\n")
    flow.send("s2c", b"a002 OK Begin TLS negotiation now\r\n")
    do_tls12(flow, version=version, cipher_id=cipher, cert=cert, sni="imap.example.test")
    flow.teardown()
    return flow


def pop3_stls_success(builder, *, t0, idx, port=110, cipher=ECDHE_RSA_AES256_GCM,
                      version="TLS1.2", cert="strong"):
    flow = _flow(builder, t0=t0, idx=idx, client_port=44000 + idx, server_port=port)
    flow.handshake()
    flow.send("s2c", b"+OK mail.example.test POP3 server ready\r\n")
    flow.send("c2s", b"CAPA\r\n")
    flow.send(
        "s2c",
        b"+OK Capability list follows\r\nTOP\r\nUIDL\r\nSTLS\r\nSASL PLAIN LOGIN\r\n.\r\n",
    )
    flow.send("c2s", b"STLS\r\n")
    flow.send("s2c", b"+OK Begin TLS negotiation\r\n")
    do_tls12(flow, version=version, cipher_id=cipher, cert=cert, sni="pop.example.test")
    flow.teardown()
    return flow


def smtps_implicit_tls(builder, *, t0, idx, cert="strong", cipher=ECDHE_RSA_AES256_GCM,
                       version="TLS1.2", sni="mail.example.test"):
    flow = _flow(builder, t0=t0, idx=idx, client_port=44000 + idx, server_port=465)
    flow.handshake()
    do_tls12(flow, version=version, cipher_id=cipher, cert=cert, sni=sni)
    flow.teardown()
    return flow


def imaps_tls13(builder, *, t0, idx):
    flow = _flow(builder, t0=t0, idx=idx, client_port=44000 + idx, server_port=993)
    flow.handshake()
    do_tls13(flow)
    flow.teardown()
    return flow


def smtp_starttls_offered_unused(builder, *, t0, idx):
    flow = _flow(builder, t0=t0, idx=idx, client_port=44000 + idx, server_port=25)
    flow.handshake()
    flow.send("s2c", b"220 mail.example.test ESMTP SecureMailScope-Fixture\r\n")
    flow.send("c2s", b"EHLO relay.example.test\r\n")
    flow.send("s2c", SMTP_EHLO_FULL)
    flow.send("c2s", b"MAIL FROM:<sender@example.test>\r\n")
    flow.send("s2c", b"250 2.1.0 Ok\r\n")
    flow.send("c2s", b"RCPT TO:<recipient@example.test>\r\n")
    flow.send("s2c", b"250 2.1.5 Ok\r\n")
    flow.send("c2s", b"DATA\r\n")
    flow.send("s2c", b"354 End data with <CR><LF>.<CR><LF>\r\n")
    flow.send("c2s", b"Subject: fixture\r\n\r\n.\r\n")
    flow.send("s2c", b"250 2.0.0 Ok: queued\r\n")
    flow.send("c2s", b"QUIT\r\n")
    flow.send("s2c", b"221 2.0.0 Bye\r\n")
    flow.teardown()
    return flow


def smtp_starttls_rejected(builder, *, t0, idx):
    flow = _flow(builder, t0=t0, idx=idx, client_port=44000 + idx, server_port=587)
    flow.handshake()
    flow.send("s2c", b"220 mail.example.test ESMTP SecureMailScope-Fixture\r\n")
    flow.send("c2s", b"EHLO client.example.test\r\n")
    flow.send("s2c", SMTP_EHLO_FULL)
    flow.send("c2s", b"STARTTLS\r\n")
    flow.send("s2c", b"454 4.7.0 TLS not available due to temporary reason\r\n")
    flow.send("c2s", b"AUTH PLAIN AGZpeHR1cmUAcGxhY2Vob2xkZXI=\r\n")
    flow.send("s2c", b"235 2.7.0 Authentication successful\r\n")
    flow.send("c2s", b"QUIT\r\n")
    flow.send("s2c", b"221 2.0.0 Bye\r\n")
    flow.teardown()
    return flow


def smtp_starttls_stripped(builder, *, t0, idx):
    flow = _flow(builder, t0=t0, idx=idx, client_port=44000 + idx, server_port=25)
    flow.handshake()
    flow.send("s2c", b"220 mail.example.test ESMTP SecureMailScope-Fixture\r\n")
    flow.send("c2s", b"EHLO client.example.test\r\n")
    flow.send("s2c", SMTP_EHLO_STRIPPED)
    flow.send("c2s", b"AUTH LOGIN\r\n")
    flow.send("s2c", b"334 VXNlcm5hbWU6\r\n")
    flow.send("c2s", b"Zml4dHVyZS11c2VyLXBsYWNlaG9sZGVy\r\n")
    flow.send("s2c", b"334 UGFzc3dvcmQ6\r\n")
    flow.send("c2s", b"Zml4dHVyZS1wYXNzd29yZC1wbGFjZWhvbGRlcg==\r\n")
    flow.send("s2c", b"235 2.7.0 Authentication successful\r\n")
    flow.send("c2s", b"QUIT\r\n")
    flow.send("s2c", b"221 2.0.0 Bye\r\n")
    flow.teardown()
    return flow


def pop3_cleartext_auth(builder, *, t0, idx):
    flow = _flow(builder, t0=t0, idx=idx, client_port=44000 + idx, server_port=110)
    flow.handshake()
    flow.send("s2c", b"+OK mail.example.test POP3 server ready\r\n")
    flow.send("c2s", b"CAPA\r\n")
    flow.send("s2c", b"+OK Capability list follows\r\nTOP\r\nUIDL\r\nUSER\r\n.\r\n")
    flow.send("c2s", b"USER fixture-user\r\n")
    flow.send("s2c", b"+OK\r\n")
    flow.send("c2s", b"PASS fixture-password-placeholder\r\n")
    flow.send("s2c", b"+OK Logged in\r\n")
    flow.send("c2s", b"STAT\r\n")
    flow.send("s2c", b"+OK 0 0\r\n")
    flow.send("c2s", b"QUIT\r\n")
    flow.send("s2c", b"+OK Bye\r\n")
    flow.teardown()
    return flow


def imap_cleartext_login(builder, *, t0, idx, port=143):
    flow = _flow(builder, t0=t0, idx=idx, client_port=44000 + idx, server_port=port)
    flow.handshake()
    flow.send("s2c", b"* OK [CAPABILITY IMAP4rev1 AUTH=PLAIN] mail.example.test ready\r\n")
    flow.send("c2s", b"b001 LOGIN fixture-user fixture-password-placeholder\r\n")
    flow.send("s2c", b"b001 OK LOGIN completed\r\n")
    flow.send("c2s", b"b002 SELECT INBOX\r\n")
    flow.send("s2c", b"* 0 EXISTS\r\nb002 OK [READ-WRITE] SELECT completed\r\n")
    flow.send("c2s", b"b003 LOGOUT\r\n")
    flow.send("s2c", b"* BYE Logging out\r\nb003 OK LOGOUT completed\r\n")
    flow.teardown()
    return flow


def pop3_sslv3_3des(builder, *, t0, idx):
    flow = _flow(builder, t0=t0, idx=idx, client_port=44000 + idx, server_port=110)
    flow.handshake()
    flow.send("s2c", b"+OK legacy.example.test POP3 server ready\r\n")
    flow.send("c2s", b"CAPA\r\n")
    flow.send("s2c", b"+OK Capability list follows\r\nSTLS\r\nUSER\r\n.\r\n")
    flow.send("c2s", b"STLS\r\n")
    flow.send("s2c", b"+OK Begin TLS negotiation\r\n")
    do_tls12(
        flow,
        version="SSL3.0",
        cipher_id=RSA_3DES_CBC_SHA,
        cert="weak_rsa1024_sha1",
        sni=None,
        offered=[RSA_3DES_CBC_SHA, RSA_RC4_128_MD5, RSA_AES128_CBC_SHA],
        record_version="SSL3.0",
    )
    flow.teardown()
    return flow


def smtp_weak_rc4(builder, *, t0, idx):
    flow = _flow(builder, t0=t0, idx=idx, client_port=44000 + idx, server_port=25)
    flow.handshake()
    flow.send("s2c", b"220 legacy.example.test ESMTP SecureMailScope-Fixture\r\n")
    flow.send("c2s", b"EHLO client.example.test\r\n")
    flow.send("s2c", SMTP_EHLO_FULL)
    flow.send("c2s", b"STARTTLS\r\n")
    flow.send("s2c", b"220 2.0.0 Ready to start TLS\r\n")
    do_tls12(
        flow,
        version="TLS1.2",
        cipher_id=RSA_RC4_128_MD5,
        cert="weak_rsa1024_sha1",
        sni="legacy.example.test",
        offered=[RSA_RC4_128_MD5, RSA_EXPORT_RC4_40_MD5, RSA_3DES_CBC_SHA, RSA_AES128_CBC_SHA],
    )
    flow.teardown()
    return flow


def imap_deprecated_tls10(builder, *, t0, idx):
    flow = _flow(builder, t0=t0, idx=idx, client_port=44000 + idx, server_port=143)
    flow.handshake()
    flow.send("s2c", b"* OK [CAPABILITY IMAP4rev1 STARTTLS] legacy.example.test ready\r\n")
    flow.send("c2s", b"c001 STARTTLS\r\n")
    flow.send("s2c", b"c001 OK Begin TLS negotiation now\r\n")
    do_tls12(
        flow,
        version="TLS1.0",
        cipher_id=RSA_AES128_CBC_SHA,
        cert="strong",
        sni="imap.example.test",
        offered=[RSA_AES128_CBC_SHA, RSA_3DES_CBC_SHA],
        record_version="TLS1.0",
    )
    flow.teardown()
    return flow


def smtps_expired_certificate(builder, *, t0, idx):
    return smtps_implicit_tls(
        builder, t0=t0, idx=idx, cert="expired_self_signed", sni="old.example.test"
    )


def smtps_not_yet_valid(builder, *, t0, idx):
    return smtps_implicit_tls(
        builder, t0=t0, idx=idx, cert="not_yet_valid", sni="future.example.test"
    )


def imaps_hostname_mismatch(builder, *, t0, idx):
    flow = _flow(builder, t0=t0, idx=idx, client_port=44000 + idx, server_port=993)
    flow.handshake()
    do_tls12(flow, cert="hostname_mismatch", sni="imap.example.test")
    flow.teardown()
    return flow


def smtps_broken_chain(builder, *, t0, idx):
    return smtps_implicit_tls(
        builder, t0=t0, idx=idx, cert="orphan_leaf", sni="orphan.example.test"
    )


def imap_anon_cipher_ipv6(builder, *, t0, idx):
    flow = _flow(builder, t0=t0, idx=idx, client_port=44000 + idx, server_port=143, ipv6=True)
    flow.handshake()
    flow.send("s2c", b"* OK [CAPABILITY IMAP4rev1 STARTTLS] v6.example.test ready\r\n")
    flow.send("c2s", b"d001 STARTTLS\r\n")
    flow.send("s2c", b"d001 OK Begin TLS negotiation now\r\n")
    do_tls12(
        flow,
        version="TLS1.2",
        cipher_id=DH_ANON_AES128_CBC_SHA,
        cert=None,
        sni="v6.example.test",
        offered=[DH_ANON_AES128_CBC_SHA, RSA_AES128_CBC_SHA],
    )
    flow.teardown()
    return flow


def smtp_sslv2_hello(builder, *, t0, idx):
    flow = _flow(builder, t0=t0, idx=idx, client_port=44000 + idx, server_port=25)
    flow.handshake()
    flow.send("s2c", b"220 ancient.example.test ESMTP SecureMailScope-Fixture\r\n")
    flow.send("c2s", b"EHLO client.example.test\r\n")
    flow.send("s2c", SMTP_EHLO_FULL)
    flow.send("c2s", b"STARTTLS\r\n")
    flow.send("s2c", b"220 2.0.0 Ready to start TLS\r\n")
    flow.send("c2s", tls.sslv2_client_hello([0x010080, 0x020080, 0x030080]))
    flow.send("s2c", tls.alert("SSL3.0", 2, 70))
    flow.teardown(reset=True)
    return flow


def smtp_handshake_failure(builder, *, t0, idx):
    flow = _flow(builder, t0=t0, idx=idx, client_port=44000 + idx, server_port=587)
    flow.handshake()
    flow.send("s2c", b"220 mail.example.test ESMTP SecureMailScope-Fixture\r\n")
    flow.send("c2s", b"EHLO client.example.test\r\n")
    flow.send("s2c", SMTP_EHLO_FULL)
    flow.send("c2s", b"STARTTLS\r\n")
    flow.send("s2c", b"220 2.0.0 Ready to start TLS\r\n")
    flow.send("c2s", client_hello_bytes(ciphers=[TLS13_AES128_GCM, ECDHE_RSA_AES256_GCM]))
    flow.send("s2c", tls.alert("TLS1.2", 2, 40))
    flow.teardown(reset=True)
    return flow


def smtp_nonstandard_port(builder, *, t0, idx):
    """SMTP behaviour on a port with no registered meaning at all."""
    flow = _flow(builder, t0=t0, idx=idx, client_port=44000 + idx, server_port=10025)
    flow.handshake()
    flow.send("s2c", b"220 internal.example.test ESMTP SecureMailScope-Fixture\r\n")
    flow.send("c2s", b"EHLO internal-relay.example.test\r\n")
    flow.send("s2c", SMTP_EHLO_NO_TLS)
    flow.send("c2s", b"AUTH PLAIN AGZpeHR1cmUAcGxhY2Vob2xkZXI=\r\n")
    flow.send("s2c", b"235 2.7.0 Authentication successful\r\n")
    flow.send("c2s", b"MAIL FROM:<sender@example.test>\r\n")
    flow.send("s2c", b"250 2.1.0 Ok\r\n")
    flow.send("c2s", b"QUIT\r\n")
    flow.send("s2c", b"221 2.0.0 Bye\r\n")
    flow.teardown()
    return flow


def tcp_edge_cases(builder, *, t0, idx):
    """A successful SMTP STARTTLS upgrade delivered pathologically.

    Exercises: out-of-order segments, an exact duplicate, a retransmission,
    and a permanent stream gap in the post-TLS application data.
    """
    flow = _flow(builder, t0=t0, idx=idx, client_port=44000 + idx, server_port=587)
    flow.handshake()

    greeting = b"220 mail.example.test ESMTP SecureMailScope-Fixture\r\n"
    flow.send_segments_out_of_order(
        "s2c", [greeting[:14], greeting[14:32], greeting[32:]], [2, 0, 1]
    )

    ehlo = b"EHLO client.example.test\r\n"
    flow.send("c2s", ehlo)
    flow.retransmit_last("c2s", ehlo)

    caps = [
        b"250-mail.example.test Hello\r\n",
        b"250-SIZE 52428800\r\n",
        b"250-STARTTLS\r\n",
        b"250 PIPELINING\r\n",
    ]
    flow.send_segments_out_of_order("s2c", caps, [1, 3, 0, 2, 3])

    flow.send("c2s", b"STARTTLS\r\n")
    ready = b"220 2.0.0 Ready to start TLS\r\n"
    flow.send("s2c", ready)
    flow.retransmit_last("s2c", ready)

    hello = client_hello_bytes(ciphers=[ECDHE_RSA_AES256_GCM, RSA_AES128_CBC_SHA])
    flow.send_segments_out_of_order("c2s", [hello[:40], hello[40:90], hello[90:]], [1, 0, 2])
    flow.send("s2c", tls12_server_flight(
        version="TLS1.2", cipher_id=ECDHE_RSA_AES256_GCM, der_chain=chain("strong")
    ))
    flow.send("c2s", tls.record(22, "TLS1.2", tls.client_key_exchange())
              + tls.change_cipher_spec("TLS1.2")
              + tls.record(22, "TLS1.2", tls.finished()))
    flow.send(
        "s2c",
        tls.change_cipher_spec("TLS1.2") + tls.record(22, "TLS1.2", tls.finished(0x55)),
    )
    flow.send_with_gap("s2c", tls.application_data("TLS1.2", 96, seed=0x21), missing=64)
    flow.teardown()
    return flow


def mid_stream_capture(builder, *, t0, idx):
    """Capture that starts after the TCP handshake (no SYN observed)."""
    flow = _flow(builder, t0=t0, idx=idx, client_port=44000 + idx, server_port=143)
    flow.client_seq += 1
    flow.server_seq += 1
    flow.send("s2c", b"* OK [CAPABILITY IMAP4rev1 STARTTLS] mail.example.test ready\r\n")
    flow.send("c2s", b"e001 STARTTLS\r\n")
    flow.send("s2c", b"e001 OK Begin TLS negotiation now\r\n")
    do_tls12(flow, sni="imap.example.test")
    flow.teardown(reset=True)
    return flow


def http_decoy(builder, *, t0, idx):
    """Non-email TCP traffic, to prove the classifier does not over-claim."""
    flow = _flow(builder, t0=t0, idx=idx, client_port=44000 + idx, server_port=80)
    flow.handshake()
    flow.send("c2s", b"GET /health HTTP/1.1\r\nHost: intranet.example.test\r\n\r\n")
    flow.send("s2c", b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
    flow.teardown()
    return flow


SINGLE_FIXTURES: dict[str, tuple] = {
    "smtp_starttls_success": (
        smtp_starttls_success,
        "SMTP STARTTLS upgrade to TLS 1.2 ECDHE-RSA-AES256-GCM with a consistent certificate chain",
    ),
    "imap_starttls_success": (
        imap_starttls_success,
        "IMAP tagged STARTTLS upgrade with a matching tagged OK response",
    ),
    "pop3_stls_success": (
        pop3_stls_success,
        "POP3 STLS upgrade acknowledged with +OK",
    ),
    "smtps_implicit_tls_strong": (
        smtps_implicit_tls,
        "Implicit TLS on port 465 with a strong suite and observable certificate",
    ),
    "imaps_tls13": (
        imaps_tls13,
        "IMAPS TLS 1.3 - certificate is encrypted and not passively observable",
    ),
    "smtp_starttls_offered_unused": (
        smtp_starttls_offered_unused,
        "STARTTLS advertised but never used; full mail transaction in cleartext",
    ),
    "smtp_starttls_rejected": (
        smtp_starttls_rejected,
        "STARTTLS requested and refused with 454, followed by cleartext AUTH",
    ),
    "smtp_starttls_stripped": (
        smtp_starttls_stripped,
        "EHLO capability blanked with X padding (stripping signature) then cleartext AUTH LOGIN",
    ),
    "pop3_cleartext_auth": (
        pop3_cleartext_auth,
        "POP3 USER/PASS credentials sent with no encryption available",
    ),
    "imap_cleartext_login": (
        imap_cleartext_login,
        "IMAP LOGIN sent in cleartext with no STARTTLS advertised",
    ),
    "pop3_sslv3_3des": (
        pop3_sslv3_3des,
        "STLS upgrade negotiating SSL 3.0 with 3DES and a weak certificate",
    ),
    "smtp_weak_rc4_1024": (
        smtp_weak_rc4,
        "STARTTLS upgrade negotiating RC4-MD5 with an RSA-1024 SHA-1 certificate",
    ),
    "imap_deprecated_tls10": (
        imap_deprecated_tls10,
        "STARTTLS upgrade negotiating deprecated TLS 1.0 without forward secrecy",
    ),
    "smtps_expired_certificate": (
        smtps_expired_certificate,
        "Implicit TLS presenting an expired self-signed certificate",
    ),
    "smtps_not_yet_valid_certificate": (
        smtps_not_yet_valid,
        "Implicit TLS presenting a not-yet-valid certificate",
    ),
    "imaps_hostname_mismatch": (
        imaps_hostname_mismatch,
        "Certificate SAN does not cover the SNI hostname requested by the client",
    ),
    "smtps_broken_chain": (
        smtps_broken_chain,
        "Leaf certificate whose issuer is absent from the presented chain",
    ),
    "imap_anon_cipher_ipv6": (
        imap_anon_cipher_ipv6,
        "IPv6 IMAP STARTTLS negotiating an anonymous DH suite with no certificate",
    ),
    "smtp_sslv2_hello": (
        smtp_sslv2_hello,
        "SSLv2-format ClientHello after STARTTLS, refused with a protocol_version alert",
    ),
    "smtp_handshake_failure": (
        smtp_handshake_failure,
        "STARTTLS accepted then the handshake fails with a fatal alert",
    ),
    "smtp_nonstandard_port": (
        smtp_nonstandard_port,
        "SMTP identified purely by behaviour on port 10025 with cleartext AUTH",
    ),
    "tcp_edge_cases": (
        tcp_edge_cases,
        "Out-of-order segments, duplicates, retransmissions and a permanent stream gap",
    ),
    "mid_stream_capture": (
        mid_stream_capture,
        "Capture beginning after the TCP handshake, terminated by RST",
    ),
}

MIXED_SCENARIOS = [
    smtp_starttls_success,
    imap_starttls_success,
    pop3_stls_success,
    smtps_implicit_tls_strong_alias := smtps_implicit_tls,
    imaps_tls13,
    smtp_starttls_offered_unused,
    smtp_starttls_rejected,
    smtp_starttls_stripped,
    pop3_cleartext_auth,
    imap_cleartext_login,
    pop3_sslv3_3des,
    smtp_weak_rc4,
    imap_deprecated_tls10,
    smtps_expired_certificate,
    imaps_hostname_mismatch,
    imap_anon_cipher_ipv6,
    smtp_nonstandard_port,
    tcp_edge_cases,
    http_decoy,
]


def build_single(name: str) -> PcapBuilder:
    builder_fn, _ = SINGLE_FIXTURES[name]
    builder = PcapBuilder()
    builder_fn(builder, t0=T0, idx=1)
    return builder


def build_mixed() -> PcapBuilder:
    builder = PcapBuilder()
    for index, scenario in enumerate(MIXED_SCENARIOS):
        scenario(builder, t0=T0 + index * 12.0, idx=index + 1)
    builder.packets.sort(key=lambda item: item[0])
    return builder


def write_truncated(path: Path) -> dict:
    """A structurally valid capture chopped in the middle of a packet record."""
    builder = PcapBuilder()
    smtp_starttls_success(builder, t0=T0, idx=1)
    raw = builder.raw_bytes()
    cut = raw[: int(len(raw) * 0.62)]
    path.write_bytes(cut)
    return {"bytes": len(cut)}


def write_corrupt_header(path: Path) -> dict:
    path.write_bytes(b"NOTAPCAP" + bytes(range(64)))
    return {"bytes": 72}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default="fixtures", help="output directory")
    parser.add_argument("--clean", action="store_true", help="remove generated captures first")
    args = parser.parse_args()

    out_dir = Path(args.out).resolve()
    generated = out_dir / "generated"
    generated.mkdir(parents=True, exist_ok=True)
    if args.clean:
        for existing in generated.glob("*.pcap"):
            existing.unlink()

    manifest: dict[str, dict] = {}

    for name, (_, description) in SINGLE_FIXTURES.items():
        path = generated / f"{name}.pcap"
        build_single(name).write(path)
        data = path.read_bytes()
        manifest[name] = {
            "file": f"generated/{name}.pcap",
            "description": description,
            "size_bytes": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        }
        print(f"  {name:34s} {len(data):7d} bytes")

    mixed_path = generated / "mixed_soc_capture.pcap"
    build_mixed().write(mixed_path)
    data = mixed_path.read_bytes()
    manifest["mixed_soc_capture"] = {
        "file": "generated/mixed_soc_capture.pcap",
        "description": (
            f"Multi-session demo capture combining {len(MIXED_SCENARIOS)} scenarios, "
            "sized so unsupervised anomaly detection has enough sessions to run"
        ),
        "size_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
    }
    print(f"  {'mixed_soc_capture':34s} {len(data):7d} bytes")

    truncated = generated / "malformed_truncated.pcap"
    info = write_truncated(truncated)
    manifest["malformed_truncated"] = {
        "file": "generated/malformed_truncated.pcap",
        "description": "Valid pcap header, capture cut off inside a packet record",
        "size_bytes": info["bytes"],
        "sha256": hashlib.sha256(truncated.read_bytes()).hexdigest(),
    }
    print(f"  {'malformed_truncated':34s} {info['bytes']:7d} bytes")

    corrupt = generated / "corrupt_header.pcap"
    info = write_corrupt_header(corrupt)
    manifest["corrupt_header"] = {
        "file": "generated/corrupt_header.pcap",
        "description": "File with an unrecognised magic number; must be rejected cleanly",
        "size_bytes": info["bytes"],
        "sha256": hashlib.sha256(corrupt.read_bytes()).hexdigest(),
    }
    print(f"  {'corrupt_header':34s} {info['bytes']:7d} bytes")

    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    print(f"\n{len(manifest)} fixtures written to {generated}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
