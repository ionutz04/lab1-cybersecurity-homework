import datetime
import os

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from ownca import CertificateAuthority

root_ca = CertificateAuthority(ca_storage="root", common_name="root_ca")

intermediate_ca = CertificateAuthority(
    ca_storage="intermediate/",
    common_name="intermediate_ca",
    intermediate=True,
)

intermediate_cert_path = os.path.join("intermediate", "ca.crt")


def sign_intermediate(root, csr, days=35):
    # ownca's sign_csr() hardcodes key_cert_sign=False, which makes OpenSSL and
    # browsers refuse the intermediate as an issuer, so we sign it ourselves.
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(csr.subject)
        .issuer_name(root.cert.subject)
        .public_key(csr.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(csr.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(root.public_key),
            critical=False,
        )
    )
    return builder.sign(private_key=root.key, algorithm=hashes.SHA256())


def needs_signing(path):
    if not os.path.exists(path):
        return True
    with open(path, "rb") as f:
        cert = x509.load_pem_x509_certificate(f.read())
    try:
        if not cert.extensions.get_extension_for_class(x509.KeyUsage).value.key_cert_sign:
            return True
    except x509.ExtensionNotFound:
        return True
    # root/ may have been regenerated with a new key since the last signing
    try:
        root_ca.public_key.verify(
            cert.signature,
            cert.tbs_certificate_bytes,
            padding.PKCS1v15(),
            cert.signature_hash_algorithm,
        )
    except InvalidSignature:
        return True
    return False


if needs_signing(intermediate_cert_path):
    if intermediate_ca.csr is None:
        raise RuntimeError(
            "intermediate/ has no ca.csr: delete the folder and run again"
        )
    signed = sign_intermediate(root_ca, intermediate_ca.csr)
    with open(intermediate_cert_path, "wb") as f:
        f.write(signed.public_bytes(serialization.Encoding.PEM))

# Reload so the object picks up the new ca.crt
intermediate_ca = CertificateAuthority(ca_storage="intermediate/")
print(intermediate_ca.type)               # Intermediate Certificate Authority
print(intermediate_ca.cert.issuer.rfc4514_string())
