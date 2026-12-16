"""Creates a throw-away certificate authority and server certificates for the stand-ins.

CI only. Needs the ``cryptography`` package. Writes into the given folder:

    ca.pem       the certificate authority (what ``proxy.ca_bundle`` points at)
    server.pem   certificate for 127.0.0.1 / localhost, signed by that authority
    server.key   its private key (unencrypted; it protects nothing but this test)

With ``--idp-name <host>`` also:

    idp.pem      certificate for <host>, 127.0.0.1 and ::1 (the stand-in sign-in service)
    idp.key      its private key

The authority's private key is never written anywhere.

Usage: python make_certs.py <output folder> [--idp-name <host>]
"""

from __future__ import annotations

import argparse
import datetime
import ipaddress
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def _name(common_name: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def _key_usage(*, ca: bool) -> x509.KeyUsage:
    return x509.KeyUsage(
        digital_signature=not ca,
        content_commitment=False,
        key_encipherment=not ca,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=ca,
        crl_sign=ca,
        encipher_only=False,
        decipher_only=False,
    )


def _server_certificate(
    out: Path,
    stem: str,
    common_name: str,
    names: list[x509.GeneralName],
    ca_name: x509.Name,
    ca_key: rsa.RSAPrivateKey,
    not_before: datetime.datetime,
    not_after: datetime.datetime,
) -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(common_name))
        .issuer_name(ca_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(_key_usage(ca=False), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectAlternativeName(names), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False
        )
        .sign(ca_key, hashes.SHA256())
    )
    pem = serialization.Encoding.PEM
    (out / f"{stem}.pem").write_bytes(cert.public_bytes(pem))
    (out / f"{stem}.key").write_bytes(
        key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out")
    parser.add_argument("--idp-name", default="")
    args = parser.parse_args()

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    now = datetime.datetime.now(datetime.UTC)
    not_before = now - datetime.timedelta(minutes=10)
    not_after = now + datetime.timedelta(days=2)

    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = _name("azure-ai-gatekeeper e2e stand-in CA")
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(_key_usage(ca=True), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    (out / "ca.pem").write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))

    loopback_v4 = x509.IPAddress(ipaddress.ip_address("127.0.0.1"))
    _server_certificate(
        out, "server", "127.0.0.1", [loopback_v4, x509.DNSName("localhost")],
        ca_name, ca_key, not_before, not_after,
    )
    written = "ca.pem, server.pem and server.key"
    if args.idp_name:
        names = [
            x509.DNSName(args.idp_name),
            loopback_v4,
            x509.IPAddress(ipaddress.ip_address("::1")),
        ]
        _server_certificate(
            out, "idp", args.idp_name, names, ca_name, ca_key, not_before, not_after
        )
        written = "ca.pem, server.pem, server.key, idp.pem and idp.key"
    print(f"wrote {written} to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
