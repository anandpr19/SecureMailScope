"""X.509 certificate extraction and assessment.

No trust store is bundled and no revocation lookup is performed (that would
require network access, which this tool never makes). Chain results are
therefore reported as *structural* only - ``incomplete``/``self_signed``/
``chain_consistent_untrusted`` - and never as "trusted".
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from datetime import UTC, datetime

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, padding, rsa
from cryptography.x509.oid import ExtensionOID, NameOID

WEAK_SIGNATURE_HASHES = {"md5", "md2", "md4", "sha1"}
_KEY_USAGE_FIELDS = (
    "digital_signature",
    "content_commitment",
    "key_encipherment",
    "data_encipherment",
    "key_agreement",
    "key_cert_sign",
    "crl_sign",
)


@dataclass(slots=True)
class CertificateAnalysis:
    chain_position: int
    parse_status: str = "parsed"
    parse_error: str | None = None

    subject: str | None = None
    subject_common_name: str | None = None
    issuer: str | None = None
    issuer_common_name: str | None = None
    serial_number: str | None = None
    sha256_fingerprint: str | None = None
    version: str | None = None

    not_before: datetime | None = None
    not_after: datetime | None = None
    is_expired: bool | None = None
    is_not_yet_valid: bool | None = None
    days_until_expiry: int | None = None
    validity_days: int | None = None

    public_key_algorithm: str | None = None
    public_key_size: int | None = None
    public_key_curve: str | None = None
    signature_algorithm: str | None = None
    signature_hash: str | None = None

    san_dns: list[str] = field(default_factory=list)
    san_ip: list[str] = field(default_factory=list)
    basic_constraints_ca: bool | None = None
    path_length: int | None = None
    key_usage: list[str] = field(default_factory=list)
    extended_key_usage: list[str] = field(default_factory=list)

    self_signed: bool | None = None
    chain_status: str = "incomplete"
    chain_notes: list[str] = field(default_factory=list)
    hostname_match: str = "unavailable"
    expected_hostname: str | None = None


def _name_to_string(name: x509.Name) -> str:
    try:
        return name.rfc4514_string()
    except ValueError:  # pragma: no cover - exotic encodings
        return "".join(f"{attr.oid.dotted_string}={attr.value}," for attr in name).rstrip(",")


def _common_name(name: x509.Name) -> str | None:
    values = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    if not values:
        return None
    value = values[0].value
    return value.decode("utf-8", "replace") if isinstance(value, bytes) else str(value)


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def _public_key_details(cert: x509.Certificate) -> tuple[str, int | None, str | None]:
    try:
        key = cert.public_key()
    except (ValueError, UnsupportedAlgorithm) as exc:
        return f"unsupported ({exc})", None, None
    if isinstance(key, rsa.RSAPublicKey):
        return "RSA", key.key_size, None
    if isinstance(key, dsa.DSAPublicKey):
        return "DSA", key.key_size, None
    if isinstance(key, ec.EllipticCurvePublicKey):
        return "ECDSA", key.curve.key_size, key.curve.name
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "Ed25519", 256, "ed25519"
    if isinstance(key, ed448.Ed448PublicKey):
        return "Ed448", 448, "ed448"
    return type(key).__name__, None, None


def _hostname_matches(pattern: str, hostname: str) -> bool:
    pattern = pattern.lower().rstrip(".")
    hostname = hostname.lower().rstrip(".")
    if not pattern or not hostname:
        return False
    if pattern == hostname:
        return True
    if pattern.startswith("*."):
        suffix = pattern[2:]
        if not suffix or "." not in suffix:
            return False
        head, _, tail = hostname.partition(".")
        return bool(head) and tail == suffix
    return False


def parse_certificate(
    der: bytes, position: int, *, now: datetime | None = None
) -> CertificateAnalysis:
    analysis = CertificateAnalysis(chain_position=position)
    now = now or datetime.now(UTC)
    try:
        cert = x509.load_der_x509_certificate(der)
    except Exception as exc:  # noqa: BLE001
        analysis.parse_status = "unparsable"
        analysis.parse_error = f"{type(exc).__name__}: {exc}"
        return analysis

    analysis.subject = _name_to_string(cert.subject)
    analysis.subject_common_name = _common_name(cert.subject)
    analysis.issuer = _name_to_string(cert.issuer)
    analysis.issuer_common_name = _common_name(cert.issuer)
    analysis.serial_number = f"{cert.serial_number:x}"
    analysis.sha256_fingerprint = cert.fingerprint(hashes.SHA256()).hex()
    analysis.version = cert.version.name

    not_before = _aware(cert.not_valid_before_utc)
    not_after = _aware(cert.not_valid_after_utc)
    analysis.not_before = not_before
    analysis.not_after = not_after
    analysis.is_expired = not_after < now
    analysis.is_not_yet_valid = not_before > now
    analysis.days_until_expiry = (not_after - now).days
    analysis.validity_days = (not_after - not_before).days

    algo, size, curve = _public_key_details(cert)
    analysis.public_key_algorithm = algo
    analysis.public_key_size = size
    analysis.public_key_curve = curve

    try:
        analysis.signature_algorithm = cert.signature_algorithm_oid._name  # noqa: SLF001
    except AttributeError:  # pragma: no cover
        analysis.signature_algorithm = cert.signature_algorithm_oid.dotted_string
    try:
        hash_algo = cert.signature_hash_algorithm
        analysis.signature_hash = hash_algo.name if hash_algo else None
    except (UnsupportedAlgorithm, ValueError):
        analysis.signature_hash = None

    try:
        san = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
        analysis.san_dns = [str(v) for v in san.get_values_for_type(x509.DNSName)]
        analysis.san_ip = [str(v) for v in san.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        pass

    try:
        bc = cert.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value
        analysis.basic_constraints_ca = bool(bc.ca)
        analysis.path_length = bc.path_length
    except x509.ExtensionNotFound:
        analysis.basic_constraints_ca = None

    try:
        ku = cert.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE).value
        usages = [name for name in _KEY_USAGE_FIELDS if getattr(ku, name, False)]
        if getattr(ku, "key_agreement", False):
            for name in ("encipher_only", "decipher_only"):
                try:
                    if getattr(ku, name):
                        usages.append(name)
                except ValueError:
                    pass
        analysis.key_usage = usages
    except x509.ExtensionNotFound:
        pass

    try:
        eku = cert.extensions.get_extension_for_oid(ExtensionOID.EXTENDED_KEY_USAGE).value
        analysis.extended_key_usage = [oid._name for oid in eku]  # noqa: SLF001
    except (x509.ExtensionNotFound, AttributeError):
        pass

    analysis.self_signed = cert.subject == cert.issuer
    return analysis


def _verify_signed_by(child: x509.Certificate, issuer: x509.Certificate) -> bool:
    """Structural signature check of ``child`` against ``issuer``'s public key."""
    try:
        key = issuer.public_key()
        hash_algo = child.signature_hash_algorithm
        if isinstance(key, rsa.RSAPublicKey):
            key.verify(
                child.signature,
                child.tbs_certificate_bytes,
                padding.PKCS1v15(),
                hash_algo,
            )
        elif isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(child.signature, child.tbs_certificate_bytes, ec.ECDSA(hash_algo))
        elif isinstance(key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
            key.verify(child.signature, child.tbs_certificate_bytes)
        else:
            return False
        return True
    except (InvalidSignature, UnsupportedAlgorithm, ValueError, TypeError):
        return False


def analyze_chain(
    der_chain: list[bytes],
    *,
    expected_hostname: str | None = None,
    now: datetime | None = None,
) -> list[CertificateAnalysis]:
    """Assess an observed certificate chain, leaf first."""
    results = [parse_certificate(der, index, now=now) for index, der in enumerate(der_chain)]
    if not results:
        return results

    parsed: list[x509.Certificate | None] = []
    for der in der_chain:
        try:
            parsed.append(x509.load_der_x509_certificate(der))
        except Exception:  # noqa: BLE001
            parsed.append(None)

    for index, analysis in enumerate(results):
        if analysis.parse_status != "parsed":
            analysis.chain_status = "unparsable"
            continue
        cert = parsed[index]
        issuer = parsed[index + 1] if index + 1 < len(parsed) else None

        if analysis.self_signed:
            analysis.chain_status = "self_signed"
            analysis.chain_notes.append(
                "subject equals issuer: self-signed certificate, no external anchor"
            )
        elif issuer is None:
            analysis.chain_status = "incomplete"
            analysis.chain_notes.append(
                "no issuer certificate present in the captured chain; "
                "trust cannot be established from this capture"
            )
        elif cert is not None and cert.issuer != issuer.subject:
            analysis.chain_status = "broken"
            analysis.chain_notes.append(
                "issuer DN of this certificate does not match the subject DN of the next "
                "certificate in the presented chain"
            )
        elif cert is not None and _verify_signed_by(cert, issuer):
            analysis.chain_status = "chain_consistent_untrusted"
            analysis.chain_notes.append(
                "signature verified against the next certificate in the presented chain; "
                "no trust anchor is bundled, so trust remains unverified"
            )
        else:
            analysis.chain_status = "signature_mismatch"
            analysis.chain_notes.append(
                "signature did not verify against the next certificate in the presented chain"
            )

        if index == len(results) - 1 and analysis.chain_status != "self_signed":
            analysis.chain_notes.append(
                "chain terminates without a self-signed root; root anchor not observable"
            )

    leaf = results[0]
    leaf.expected_hostname = expected_hostname
    if not expected_hostname or leaf.parse_status != "parsed":
        leaf.hostname_match = "unavailable"
    else:
        try:
            ipaddress.ip_address(expected_hostname)
            is_ip = True
        except ValueError:
            is_ip = False
        if is_ip:
            leaf.hostname_match = "match" if expected_hostname in leaf.san_ip else "mismatch"
            if not leaf.san_ip:
                leaf.hostname_match = "inconclusive"
        else:
            candidates = list(leaf.san_dns)
            used_cn_fallback = False
            if not candidates and leaf.subject_common_name:
                candidates = [leaf.subject_common_name]
                used_cn_fallback = True
            if not candidates:
                leaf.hostname_match = "inconclusive"
            elif any(_hostname_matches(c, expected_hostname) for c in candidates):
                leaf.hostname_match = "match"
                if used_cn_fallback:
                    leaf.chain_notes.append(
                        "matched via subject CN because no SAN extension is present "
                        "(deprecated by RFC 6125 §6.4.4)"
                    )
            else:
                leaf.hostname_match = "mismatch"
    return results
