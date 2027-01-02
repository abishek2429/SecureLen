"""Linux Chromium HTTPS fixture. Keep the trust database and keys disposable."""

import os
import selectors
import subprocess
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

from browser_helpers import FRONTEND
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

HOST = "securelen.test"
DENIED = "unapproved.test"
MISMATCH = "mismatch.test"


def certificates(home):
    now = datetime.now(UTC)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    issuer = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "SecureLen test")])

    def builder(subject, key):
        return (
            x509.CertificateBuilder()
            .issuer_name(issuer)
            .subject_name(subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(hours=1))
        )

    ca = (
        builder(issuer, ca_key)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, HOST)])
    leaf = (
        builder(subject, leaf_key)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(HOST), x509.DNSName(DENIED)]),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    pem = serialization.Encoding.PEM
    (home / "server.pem").write_bytes(leaf.public_bytes(pem))
    (home / "server.key").write_bytes(
        leaf_key.private_bytes(
            pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
    )
    db = home / ".pki/nssdb"
    db.mkdir(parents=True)
    tool = ["certutil", "-d", "sql:" + str(db)]
    subprocess.run([*tool, "-N", "--empty-password"], check=True, timeout=10)
    subprocess.run(
        [*tool, "-A", "-n", "SecureLen test", "-t", "C,,", "-a"],
        input=ca.public_bytes(pem),
        check=True,
        timeout=10,
    )


@contextmanager
def https_preview(site, backend_port):
    with TemporaryDirectory() as directory:
        home = Path(directory)
        certificates(home)
        env = {"PATH": os.environ["PATH"], "HOME": directory}
        with subprocess.Popen(
            [
                "node",
                "tests/https-preview.mjs",
                site,
                str(backend_port),
                home / "server.pem",
                home / "server.key",
            ],
            cwd=FRONTEND,
            env=env,
            stdout=subprocess.PIPE,
            text=True,
        ) as proxy:
            try:
                with selectors.DefaultSelector() as ready:
                    ready.register(proxy.stdout, selectors.EVENT_READ)
                    if not ready.select(30):
                        raise RuntimeError("HTTPS proxy failed to start")
                    port = int(proxy.stdout.readline())
                yield f"https://{HOST}:{port}", env
            finally:
                proxy.terminate()
                try:
                    proxy.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proxy.kill()


@contextmanager
def https_page(origin, env):
    from playwright.sync_api import sync_playwright

    allowed = {origin.replace(HOST, host) for host in (HOST, DENIED, MISMATCH)}
    errors = []

    def restrict(route):
        url = urlsplit(route.request.url)
        if f"{url.scheme}://{url.netloc}" in allowed:
            return route.continue_()
        errors.append("Unexpected external request")
        route.abort()

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(
            executable_path=os.getenv("SECURELEN_CHROMIUM"),
            env=env,
            args=[
                "--no-proxy-server",
                f"--host-resolver-rules=MAP {HOST} 127.0.0.1, MAP {DENIED} 127.0.0.1, MAP {MISMATCH} 127.0.0.1",
            ],
        )
        try:
            context = browser.new_context(service_workers="block")
            page = context.new_page()
            page.context.route("**/*", restrict)
            context.set_default_timeout(20000)
            context.on("weberror", lambda _: errors.append("Uncaught browser error"))
            yield page
            assert not errors
        finally:
            browser.close()
