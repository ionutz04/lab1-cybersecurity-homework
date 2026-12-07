import datetime
import os
import shutil

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from ownca import CertificateAuthority

intermediate_ca = CertificateAuthority(ca_storage='intermediate', common_name='intermediate_ca')


def issue_leaf(ca, hostname, days=35):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)]))
        .issuer_name(ca.cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(hostname), x509.DNSName('localhost')]),
            critical=False,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca.public_key),
            critical=False,
        )
        .sign(private_key=ca.key, algorithm=hashes.SHA256())
    )
    return cert, key


for i in range(3):
    hostname = f'org.iground.dev{i+1}'
    cert, key = issue_leaf(intermediate_ca, hostname)

    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )

    # keep a copy in the CA's storage, like ownca would
    store = os.path.join('intermediate', 'certs', hostname)
    shutil.rmtree(store, ignore_errors=True)
    os.makedirs(store)
    with open(os.path.join(store, f'{hostname}.crt'), 'wb') as f:
        f.write(cert_pem)
    with open(os.path.join(store, f'{hostname}.pem'), 'wb') as f:
        f.write(key_pem)
    os.chmod(os.path.join(store, f'{hostname}.pem'), 0o600)

    # Apache wants leaf + intermediate in one file (root stays in the client trust store)
    out = os.path.join('deploy', 'certs', hostname)
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, 'fullchain.crt'), 'wb') as f:
        f.write(cert_pem + intermediate_ca.cert_bytes)
    with open(os.path.join(out, 'server.key'), 'wb') as f:
        f.write(key_pem)
    print(f'issued {hostname}')
