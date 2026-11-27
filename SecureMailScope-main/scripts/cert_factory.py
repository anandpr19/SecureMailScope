"""Synthetic X.509 certificates for fixtures.

Every certificate here is fabricated for testing. Key material is generated
locally on first run and cached under ``fixtures/.keycache/`` (gitignored) so
repeat runs produce byte-identical captures. No real key, CA or hostname is
used, and nothing here is committed to the repository.

``cryptography`` refuses to *sign* with SHA-1/MD5, so weak-signature fixtures
are produced by rewriting the two AlgorithmIdentifier OIDs in an otherwise
valid DER encoding. The resulting certificate parses and reports the weak
hash, which is exactly what the weak-signature rule must detect.
"""

from __future__ import annotations

import datetime
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

KEYCACHE = Path(__file__).resolve().parents[1] / "fixtures" / ".keycache"

OID_SHA256_RSA = bytes.fromhex("06092a864886f70d01010b")
OID_SHA1_RSA = bytes.fromhex("06092a864886f70d010105")
OID_MD5_RSA = bytes.fromhex("06092a864886f70d010104")
_WEAK_HASH_OIDS = {"sha1": OID_SHA1_RSA, "md5": OID_MD5_RSA}

UTC = datetime.UTC


def _load_or_create_rsa(name: str, bits: int) -> rsa.RSAPrivateKey:
    KEYCACHE.mkdir(parents=True, exist_ok=True)
    path = KEYCACHE / f"{name}-rsa{bits}.pem"
    if path.exists():
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
        assert isinstance(key, rsa.RSAPrivateKey)
        return key
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    path.chmod(0o600)
    return key


def _deterministic_ec(scalar: int) -> ec.EllipticCurvePrivateKey:
    """Fully reproducible P-256 key derived from a fixed scalar."""
    return ec.derive_private_key(scalar, ec.SECP256R1())


def get_key(kind: str):
    if kind == "ec256":
        return _deterministic_ec(0x2026_0101_5EC0_1DE0_1234_5678_9ABC_DEF0_1122_3344_5566_7788)
    if kind == "ec256-ca":
        return _deterministic_ec(0x2026_0202_CA00_1DE0_9876_5432_10FE_DCBA_9988_7766_5544_3322)
    if kind.startswith("rsa"):
        return _load_or_create_rsa(kind, int(kind[3:]))
    raise ValueError(f"unknown key kind {kind!r}")


def _name(common_name: str, org: str = "SecureMailScope Synthetic Fixtures") -> x509.Name:
    return x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "ZZ"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, org),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )


def build_certificate(
    *,
    common_name: str,
    san_dns: list[str] | None = None,
    key_kind: str = "ec256",
    issuer_common_name: str | None = None,
    issuer_key_kind: str | None = None,
    not_before: datetime.datetime,
    not_after: datetime.datetime,
    serial: int,
    is_ca: bool = False,
    weak_hash: str | None = None,
    include_san: bool = True,
    key_usage: bool = True,
) -> bytes:
    """Return the DER encoding of a synthetic certificate."""
    subject_key = get_key(key_kind)
    self_signed = issuer_common_name is None
    issuer_key = subject_key if self_signed else get_key(issuer_key_kind or "ec256-ca")
    issuer = _name(issuer_common_name or common_name)

    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(common_name))
        .issuer_name(issuer)
        .public_key(subject_key.public_key())
        .serial_number(serial)
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(
            x509.BasicConstraints(ca=is_ca, path_length=0 if is_ca else None), critical=True
        )
    )
    if include_san and san_dns:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(name) for name in san_dns]),
            critical=False,
        )
    if key_usage:
        builder = builder.add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=not is_ca,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=is_ca,
                crl_sign=is_ca,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
    if not is_ca:
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )

    certificate = builder.sign(issuer_key, hashes.SHA256())
    der = certificate.public_bytes(serialization.Encoding.DER)

    if weak_hash:
        replacement = _WEAK_HASH_OIDS[weak_hash]
        if der.count(OID_SHA256_RSA) != 2:
            raise RuntimeError(
                "expected exactly two sha256WithRSAEncryption OIDs to rewrite; "
                "use an RSA issuer key for weak-hash fixtures"
            )
        der = der.replace(OID_SHA256_RSA, replacement)
    return der


def days(count: int) -> datetime.timedelta:
    return datetime.timedelta(days=count)


REF_NOW = datetime.datetime(2026, 1, 1, tzinfo=UTC)
VALID_FROM = REF_NOW - days(30)
VALID_TO = REF_NOW + days(700)
EXPIRED_FROM = datetime.datetime(2018, 1, 1, tzinfo=UTC)
EXPIRED_TO = datetime.datetime(2019, 1, 1, tzinfo=UTC)
FUTURE_FROM = datetime.datetime(2099, 1, 1, tzinfo=UTC)
FUTURE_TO = datetime.datetime(2100, 1, 1, tzinfo=UTC)
