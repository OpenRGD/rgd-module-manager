"""Ephemeral service identities for isolated tests only. Never persist a CA key."""
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from rgd_module_manager.console_transport import CONSOLE, MANAGER


def identities(root, *, install=False):
    now = datetime.now(timezone.utc)
    ca = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Ephemeral test root")])

    def issue(subject, key):
        return (x509.CertificateBuilder().subject_name(subject).issuer_name(name)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(hours=1)))

    authority = (issue(name, ca).add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
                 .sign(ca, hashes.SHA256()).public_bytes(serialization.Encoding.PEM))

    def leaf(role, usage):
        key = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, role)])
        cert = (issue(subject, key)
                .add_extension(x509.SubjectAlternativeName([x509.DNSName(role)]), False)
                .add_extension(x509.ExtendedKeyUsage([usage]), True)
                .sign(ca, hashes.SHA256()).public_bytes(serialization.Encoding.PEM))
        return cert, key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption())

    def write(label, pair, peer):
        directory = root / label
        directory.mkdir(mode=0o700)
        for file, data in (("ca.pem", authority), ("cert.pem", pair[0]),
                           ("key.pem", pair[1]), ("peer.pem", peer[0])):
            path = directory / file
            path.write_bytes(data)
            path.chmod(0o600)

    if install:
        from rgd_module_manager.operation_transport import NAMES, SERVER
        server = leaf(SERVER, ExtendedKeyUsageOID.SERVER_AUTH)
        clients = {role: leaf(name, ExtendedKeyUsageOID.CLIENT_AUTH) for role, name in NAMES.items()}
        write("manager", server, clients["console"])
        (root / "manager/peer.pem").rename(root / "manager/console.pem")
        for role, pair in [*clients.items(), ("other", leaf(NAMES["console"], ExtendedKeyUsageOID.CLIENT_AUTH))]:
            write(role, pair, server)
            (root / role / "peer.pem").rename(root / role / "manager.pem")
        public = root / "manager/operator.pem"
        public.write_bytes(clients["operator"][0])
        public.chmod(0o600)
        return

    manager = leaf(MANAGER, ExtendedKeyUsageOID.SERVER_AUTH)
    console = leaf(CONSOLE, ExtendedKeyUsageOID.CLIENT_AUTH)
    write("manager", manager, console)
    write("console", console, manager)
    write("other-console", leaf(CONSOLE, ExtendedKeyUsageOID.CLIENT_AUTH), manager)
    write("other-manager", leaf(MANAGER, ExtendedKeyUsageOID.SERVER_AUTH), console)
    write("wrong-role", leaf("different.openrgd.invalid", ExtendedKeyUsageOID.CLIENT_AUTH), manager)


if __name__ == "__main__":
    identities(Path(sys.argv[1]))
