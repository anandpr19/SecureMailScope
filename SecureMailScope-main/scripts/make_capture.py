#!/usr/bin/env python3
"""Build your own test capture, then see what SecureMailScope finds in it.

Pick a protocol, an encryption setup and any weaknesses you want, and this
writes a synthetic .pcap you can upload to the dashboard. Everything is
fabricated locally — no real traffic, no real credentials, no network access.

Examples
--------
    # POP3 with the password sent in the clear
    python scripts/make_capture.py --protocol pop3 --encryption none --auth cleartext

    # SMTP that upgrades to TLS but negotiates RC4 with a weak certificate
    python scripts/make_capture.py --protocol smtp --encryption starttls \\
        --cipher rc4 --cert weak

    # IMAP over old TLS 1.0, and show the findings straight away
    python scripts/make_capture.py --protocol imap --tls-version TLS1.0 --analyze

    # See every option
    python scripts/make_capture.py --help
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))
sys.path.insert(0, str(REPO_ROOT / "backend"))

import generate_fixtures as fx  # noqa: E402
from pcap_builder import PcapBuilder, TCPFlow  # noqa: E402

# --- Choices, in the words the command line uses -------------------------
CIPHERS = {
    "strong": (fx.ECDHE_RSA_AES256_GCM, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"),
    "rc4": (fx.RSA_RC4_128_MD5, "TLS_RSA_WITH_RC4_128_MD5"),
    "3des": (fx.RSA_3DES_CBC_SHA, "TLS_RSA_WITH_3DES_EDE_CBC_SHA"),
    "aes-cbc": (fx.RSA_AES128_CBC_SHA, "TLS_RSA_WITH_AES_128_CBC_SHA"),
    "anon": (fx.DH_ANON_AES128_CBC_SHA, "TLS_DH_anon_WITH_AES_128_CBC_SHA"),
    "export": (fx.RSA_EXPORT_RC4_40_MD5, "TLS_RSA_EXPORT_WITH_RC4_40_MD5"),
}
CERTS = {
    "good": ("strong", "mail.example.test"),
    "expired": ("expired_self_signed", "old.example.test"),
    "weak": ("weak_rsa1024_sha1", "legacy.example.test"),
    "self-signed": ("expired_self_signed", "old.example.test"),
    "mismatch": ("hostname_mismatch", "mail.example.test"),
    "incomplete-chain": ("orphan_leaf", "orphan.example.test"),
    "none": (None, None),
}
DEFAULT_PORTS = {
    ("smtp", "none"): 25, ("smtp", "starttls"): 587, ("smtp", "implicit"): 465,
    ("imap", "none"): 143, ("imap", "starttls"): 143, ("imap", "implicit"): 993,
    ("pop3", "none"): 110, ("pop3", "starttls"): 110, ("pop3", "implicit"): 995,
}

# What each choice should make the analyser say, so you can check its work.
EXPECTED = {
    "cleartext_auth": ("AUTH-CLEARTEXT-CREDENTIALS", "authentication before encryption"),
    "no_upgrade": ("STARTTLS-NOT-OFFERED", "server offered no encryption upgrade"),
    "offered_unused": ("STARTTLS-OFFERED-NOT-USED", "upgrade advertised but ignored"),
    "rejected": ("STARTTLS-REJECTED", "upgrade requested and refused"),
    "rc4": ("CIPHER-RC4", "RC4 negotiated"),
    "3des": ("CIPHER-3DES-OR-DES", "Triple-DES negotiated"),
    "anon": ("CIPHER-ANONYMOUS-KEY-EXCHANGE", "no server authentication"),
    "export": ("CIPHER-EXPORT-GRADE", "export-grade cryptography"),
    "aes-cbc": ("CIPHER-NO-FORWARD-SECRECY", "static RSA key exchange"),
    "SSL3.0": ("TLS-VER-SSL3-NEGOTIATED", "SSL 3.0 negotiated"),
    "TLS1.0": ("TLS-VER-DEPRECATED-NEGOTIATED", "TLS 1.0 negotiated"),
    "TLS1.1": ("TLS-VER-DEPRECATED-NEGOTIATED", "TLS 1.1 negotiated"),
    "expired": ("CERT-EXPIRED", "certificate past its notAfter date"),
    "weak": ("CERT-WEAK-RSA-KEY", "RSA key below 2048 bits"),
    "self-signed": ("CERT-SELF-SIGNED", "self-signed certificate"),
    "mismatch": ("CERT-HOSTNAME-MISMATCH", "certificate does not cover the hostname"),
    "incomplete-chain": ("CERT-CHAIN-INCOMPLETE", "issuer absent from the chain"),
}


def _greeting(protocol: str, *, offer_upgrade: bool) -> bytes:
    if protocol == "imap":
        # The IMAP greeting carries capabilities, so it must agree with the
        # CAPABILITY response — advertising STARTTLS in one and not the other
        # would be contradictory traffic no real server produces.
        caps = b"IMAP4rev1 STARTTLS" if offer_upgrade else b"IMAP4rev1 AUTH=PLAIN"
        return b"* OK [CAPABILITY " + caps + b"] mail.example.test ready\r\n"
    return {
        "smtp": b"220 mail.example.test ESMTP SecureMailScope\r\n",
        "pop3": b"+OK mail.example.test POP3 server ready\r\n",
    }[protocol]


def _capabilities(protocol: str, *, offer_upgrade: bool) -> bytes:
    if protocol == "smtp":
        lines = [b"250-mail.example.test Hello\r\n", b"250-SIZE 52428800\r\n"]
        if offer_upgrade:
            lines.append(b"250-STARTTLS\r\n")
        lines.append(b"250-AUTH PLAIN LOGIN\r\n250 PIPELINING\r\n")
        return b"".join(lines)
    if protocol == "imap":
        caps = b"IMAP4rev1 STARTTLS" if offer_upgrade else b"IMAP4rev1 AUTH=PLAIN"
        return b"* CAPABILITY " + caps + b"\r\nc001 OK CAPABILITY completed\r\n"
    body = b"+OK Capability list follows\r\nTOP\r\nUIDL\r\n"
    if offer_upgrade:
        body += b"STLS\r\n"
    return body + b"USER\r\n.\r\n"


def _ask_capabilities(protocol: str) -> bytes:
    return {"smtp": b"EHLO client.example.test\r\n",
            "imap": b"c001 CAPABILITY\r\n",
            "pop3": b"CAPA\r\n"}[protocol]


def _cleartext_login(protocol: str) -> list[tuple[str, bytes]]:
    """Credentials are placeholders; the analyser redacts them regardless."""
    if protocol == "smtp":
        return [("c2s", b"AUTH PLAIN AGRlbW8AcGxhY2Vob2xkZXI=\r\n"),
                ("s2c", b"235 2.7.0 Authentication successful\r\n")]
    if protocol == "imap":
        return [("c2s", b"c002 LOGIN demo-user demo-placeholder\r\n"),
                ("s2c", b"c002 OK LOGIN completed\r\n")]
    return [("c2s", b"USER demo-user\r\n"), ("s2c", b"+OK\r\n"),
            ("c2s", b"PASS demo-placeholder\r\n"), ("s2c", b"+OK Logged in\r\n")]


def _request_upgrade(protocol: str) -> bytes:
    return {"smtp": b"STARTTLS\r\n", "imap": b"c002 STARTTLS\r\n", "pop3": b"STLS\r\n"}[protocol]


def _accept_upgrade(protocol: str) -> bytes:
    return {"smtp": b"220 2.0.0 Ready to start TLS\r\n",
            "imap": b"c002 OK Begin TLS negotiation now\r\n",
            "pop3": b"+OK Begin TLS negotiation\r\n"}[protocol]


def _refuse_upgrade(protocol: str) -> bytes:
    return {"smtp": b"454 4.7.0 TLS not available due to temporary reason\r\n",
            "imap": b"c002 NO STARTTLS is not available\r\n",
            "pop3": b"-ERR STLS not supported\r\n"}[protocol]


def _quit(protocol: str) -> list[tuple[str, bytes]]:
    return {"smtp": [("c2s", b"QUIT\r\n"), ("s2c", b"221 2.0.0 Bye\r\n")],
            "imap": [("c2s", b"c009 LOGOUT\r\n"), ("s2c", b"c009 OK LOGOUT completed\r\n")],
            "pop3": [("c2s", b"QUIT\r\n"), ("s2c", b"+OK Bye\r\n")]}[protocol]


def build(args) -> tuple[PcapBuilder, list[tuple[str, str]]]:
    builder = PcapBuilder()
    flow = TCPFlow(
        builder,
        client=("192.0.2.50", 45000),
        server=("198.51.100.25", args.port),
        start_time=fx.T0,
    )
    expected: list[tuple[str, str]] = []

    def expect(key: str) -> None:
        if key in EXPECTED and EXPECTED[key] not in expected:
            expected.append(EXPECTED[key])

    cipher_id, _ = CIPHERS[args.cipher]
    cert_kind, cert_host = CERTS[args.cert]

    flow.handshake()

    if args.encryption == "implicit":
        fx.do_tls12(
            flow,
            version=args.tls_version,
            cipher_id=cipher_id,
            cert=cert_kind,
            sni=cert_host or "mail.example.test",
            record_version="SSL3.0" if args.tls_version == "SSL3.0" else "TLS1.0",
        ) if args.tls_version != "TLS1.3" else fx.do_tls13(
            flow, sni=cert_host or "mail.example.test"
        )
    else:
        offer = args.encryption == "starttls" or args.starttls_offered
        flow.send("s2c", _greeting(args.protocol, offer_upgrade=offer))
        flow.send("c2s", _ask_capabilities(args.protocol))
        flow.send("s2c", _capabilities(args.protocol, offer_upgrade=offer))

        upgraded = False
        if args.encryption == "starttls":
            flow.send("c2s", _request_upgrade(args.protocol))
            if args.reject_upgrade:
                flow.send("s2c", _refuse_upgrade(args.protocol))
                expect("rejected")
            else:
                flow.send("s2c", _accept_upgrade(args.protocol))
                upgraded = True
        elif offer:
            expect("offered_unused")
        else:
            expect("no_upgrade")

        if args.auth == "cleartext" and not upgraded:
            for direction, payload in _cleartext_login(args.protocol):
                flow.send(direction, payload)
            expect("cleartext_auth")

        if upgraded:
            if args.tls_version == "TLS1.3":
                fx.do_tls13(flow, sni=cert_host or "mail.example.test")
            else:
                fx.do_tls12(
                    flow,
                    version=args.tls_version,
                    cipher_id=cipher_id,
                    cert=cert_kind,
                    sni=cert_host or "mail.example.test",
                    record_version="SSL3.0" if args.tls_version == "SSL3.0" else "TLS1.0",
                )
        else:
            for direction, payload in _quit(args.protocol):
                flow.send(direction, payload)

    flow.teardown()

    # What the analyser should report, given these choices.
    encrypted = args.encryption == "implicit" or (
        args.encryption == "starttls" and not args.reject_upgrade
    )
    if encrypted and args.tls_version != "TLS1.3":
        expect(args.tls_version)
        expect(args.cipher)
        if args.cert != "none":
            expect(args.cert)
    if encrypted and args.tls_version == "TLS1.3":
        expected.append(("CERT-NOT-OBSERVABLE-TLS13", "TLS 1.3 hides the certificate"))
    return builder, expected


def analyze(path: Path) -> None:
    """Run the real analysis pipeline over the file just written."""
    from app.analysis.pipeline import analyze_capture
    from app.analysis.rules.loader import load_ruleset
    from app.analysis.scoring import load_scoring_model

    ruleset = load_ruleset(REPO_ROOT / "rules")
    result = analyze_capture(path, ruleset, load_scoring_model(REPO_ROOT / "rules"))

    print(f"\n{'─' * 70}\nAnalysis result")
    print(f"{'─' * 70}")
    print(f"  Posture score   {result.score.score}/100 ({result.score.classification})")
    for session in result.sessions:
        facts = session.facts["session"]
        print(f"  Protocol        {facts['protocol']} on port {facts['server_port']}"
              f" (identified from {facts['protocol_evidence']})")
        print(f"  Encryption      {facts['encryption_state']}")
        if session.handshake and session.handshake.negotiated_version:
            print(f"  TLS             {session.handshake.negotiated_version}"
                  f" · {session.handshake.negotiated_cipher_suite}")
    print(f"\n  Findings ({len(result.findings)}):")
    for finding in sorted(result.findings, key=lambda f: f["severity"]):
        print(f"    [{finding['severity']:8s}] {finding['rule_id']:38s} {finding['title']}")


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--protocol", choices=["smtp", "imap", "pop3"], default="smtp",
                        help="which email protocol to simulate (default: smtp)")
    parser.add_argument("--encryption", choices=["none", "starttls", "implicit"],
                        default="starttls",
                        help="none = always cleartext, starttls = upgrade mid-session, "
                             "implicit = TLS from the first byte (default: starttls)")
    parser.add_argument("--tls-version",
                        choices=["SSL3.0", "TLS1.0", "TLS1.1", "TLS1.2", "TLS1.3"],
                        default="TLS1.2", help="version the server negotiates")
    parser.add_argument("--cipher", choices=sorted(CIPHERS), default="strong",
                        help="cipher suite the server picks")
    parser.add_argument("--cert", choices=sorted(CERTS), default="good",
                        help="certificate the server presents")
    parser.add_argument("--auth", choices=["none", "cleartext"], default="none",
                        help="cleartext = send credentials before any encryption")
    parser.add_argument("--starttls-offered", action="store_true",
                        help="advertise an upgrade but never use it (with --encryption none)")
    parser.add_argument("--reject-upgrade", action="store_true",
                        help="server refuses the upgrade request")
    parser.add_argument("--port", type=int, default=None, help="server port")
    parser.add_argument("-o", "--output", default=None, help="output .pcap path")
    parser.add_argument("--analyze", action="store_true",
                        help="analyse the file immediately and print the findings")
    args = parser.parse_args()

    if args.port is None:
        args.port = DEFAULT_PORTS[(args.protocol, args.encryption)]
    if args.cipher == "anon":
        args.cert = "none"  # an anonymous suite presents no certificate by definition
    if args.output is None:
        parts = [args.protocol, args.encryption]
        if args.tls_version != "TLS1.2":
            parts.append(args.tls_version.replace(".", ""))
        if args.cipher != "strong":
            parts.append(args.cipher)
        if args.cert not in ("good", "none"):
            parts.append(args.cert.replace("-", ""))
        if args.auth == "cleartext":
            parts.append("cleartextauth")
        args.output = str(REPO_ROOT / "fixtures" / "custom" / f"{'_'.join(parts)}.pcap")

    builder, expected = build(args)
    path = Path(args.output).expanduser().resolve()
    builder.write(path)
    size = path.stat().st_size

    print(f"\nWrote {path}  ({size:,} bytes, {len(builder.packets)} packets)")
    print(f"\n  Protocol    {args.protocol} on port {args.port}")
    print(f"  Encryption  {args.encryption}"
          + (f" -> {args.tls_version}, {CIPHERS[args.cipher][1]}"
             if args.encryption != "none" and not args.reject_upgrade else ""))
    print(f"  Certificate {args.cert}")
    print(f"  Credentials {'sent in cleartext' if args.auth == 'cleartext' else 'not sent'}")

    if expected:
        print("\n  SecureMailScope should report:")
        for rule_id, why in expected:
            print(f"    · {rule_id:38s} {why}")
    else:
        print("\n  Nothing insecure configured — expect a high score.")

    if args.analyze:
        analyze(path)
    else:
        print("\nUpload it on the dashboard, or re-run with --analyze to see the findings here.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
