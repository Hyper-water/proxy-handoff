from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import shutil
import socket
import socketserver
import ssl
import tempfile
import threading
import unittest
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from proxy_handoff import Config, Probe, Relay, Upstream, load_config, probe


def free_ports(count):
    sockets = [socket.socket() for _ in range(count)]
    try:
        for listener in sockets:
            listener.bind(("127.0.0.1", 0))
        return [listener.getsockname()[1] for listener in sockets]
    finally:
        for listener in sockets:
            listener.close()


def tls_fixture(folder):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path = folder / "test-ca.pem"
    key_path = folder / "test-key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    server_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_tls.load_cert_chain(cert_path, key_path)
    return server_tls, cert_path


def serve_tls(conn, tls, identity):
    try:
        with tls.wrap_socket(conn, server_side=True) as tunnel:
            with tunnel.makefile("rb") as requests:
                while requests.readline():
                    while requests.readline() not in (b"", b"\r\n"):
                        pass
                    data = identity.encode()
                    tunnel.sendall(
                        b"HTTP/1.1 200 OK\r\nContent-Length: "
                        + str(len(data)).encode() + b"\r\n\r\n" + data
                    )
    except OSError:
        return


@contextmanager
def proxy_server(identity, tls, behavior="serve"):
    class Proxy(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *_):
            pass

        def do_CONNECT(self):
            if behavior == "refuse":
                self.send_error(407)
                return
            if behavior == "flaky":
                if used.is_set():
                    self.send_error(407)
                    return
                used.set()
            self.send_response(200, "Connection established")
            self.end_headers()
            self.wfile.flush()
            self.close_connection = True
            if behavior == "stall":
                stopped.wait(4)
                return
            serve_tls(self.connection, tls, identity)

    stopped = threading.Event()
    used = threading.Event()
    with ThreadingHTTPServer(("127.0.0.1", 0), Proxy) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield Upstream("http", "127.0.0.1", server.server_port)
        finally:
            stopped.set()
            server.shutdown()
            thread.join(timeout=5)


@contextmanager
def socks5_server(identity, tls):
    class Socks(socketserver.StreamRequestHandler):
        def handle(self):
            greeting = self.rfile.read(2)
            if len(greeting) != 2 or greeting[0] != 5:
                return
            if 0 not in self.rfile.read(greeting[1]):
                return
            self.wfile.write(b"\x05\x00")
            command = self.rfile.read(4)
            if len(command) != 4 or command[:3] != b"\x05\x01\x00":
                return
            if command[3] == 3:
                length = self.rfile.read(1)[0]
            elif command[3] in {1, 4}:
                length = {1: 4, 4: 16}[command[3]]
            else:
                return
            self.rfile.read(length + 2)
            self.wfile.write(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
            serve_tls(self.connection, tls, identity)

    with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Socks) as server:
        server.daemon_threads = True
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield Upstream("socks5", "127.0.0.1", server.server_address[1])
        finally:
            server.shutdown()
            thread.join(timeout=5)


@contextmanager
def tunnel(port, cert):
    conn = http.client.HTTPSConnection(
        "127.0.0.1", port, timeout=8, context=ssl.create_default_context(cafile=str(cert))
    )
    conn.set_tunnel("localhost", 443, headers={"Host": "localhost:443"})
    try:
        yield conn
    finally:
        conn.close()


def reply(conn):
    conn.request("GET", "/")
    response = conn.getresponse()
    return response.status, response.read()


class ConfigurationTests(unittest.TestCase):
    def test_accepts_http_and_socks_with_distinct_port_and_rejects_self_route(self):
        with tempfile.TemporaryDirectory() as path:
            source = Path(path) / "config.toml"
            base = """
[listener]
port = 17000
control_port = 17001
[probe]
url = "https://example.com/"
expected_status = [200]
[upstreams.first]
url = "http://127.0.0.1:7890"
[upstreams.second]
url = "socks5://localhost:10808"
"""
            source.write_text(base, encoding="utf-8")
            config = load_config(source)
            self.assertEqual(config.upstreams["second"], Upstream("socks5", "localhost", 10808))
            source.write_text(base.replace(":10808", ":17000"), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "relay"):
                load_config(source)


class IntegrationTests(unittest.TestCase):
    def setUp(self):
        self.curl = os.environ.get("CURL") or shutil.which("curl")
        self.sing_box = os.environ.get("SING_BOX") or shutil.which("sing-box")
        self.assertIsNotNone(self.curl, "curl must be available")
        self.addCleanup(self.cleanup_directory)
        self.folder = tempfile.TemporaryDirectory()
        self.tls, self.cert = tls_fixture(Path(self.folder.name))
        self.check = Probe("https://localhost/", (200,), 2, self.cert)

    def cleanup_directory(self):
        self.folder.cleanup()

    def test_distinguishes_local_port_proxy_refusal_and_https_timeout(self):
        with socket.socket() as closed:
            closed.bind(("127.0.0.1", 0))
            upstream = Upstream("http", "127.0.0.1", closed.getsockname()[1])
            self.assertEqual(probe(self.curl, upstream, self.check).stage, "tcp")
        with proxy_server("x", self.tls, "refuse") as upstream:
            self.assertEqual(probe(self.curl, upstream, self.check).stage, "proxy")
        with proxy_server("x", self.tls, "stall") as upstream:
            self.assertEqual(probe(self.curl, upstream, self.check).stage, "https-timeout")

    def test_switches_both_directions_and_preserves_established_tls_connections(self):
        self.assertIsNotNone(self.sing_box, "set SING_BOX or add sing-box to PATH")
        port, control = free_ports(2)
        with proxy_server("A", self.tls) as alpha, socks5_server("B", self.tls) as beta, socket.socket() as closed:
            closed.bind(("127.0.0.1", 0))
            offline = Upstream("http", "127.0.0.1", closed.getsockname()[1])
            config = Config(port, control, self.check, {"alpha": alpha, "beta": beta, "offline": offline})
            with Relay(config, self.sing_box, self.curl).run("alpha") as relay:
                with tunnel(port, self.cert) as first:
                    self.assertEqual(reply(first), (200, b"A"))
                    self.assertTrue(relay.switch("beta").applied)
                    with tunnel(port, self.cert) as second:
                        self.assertEqual(reply(second), (200, b"B"))
                        self.assertEqual(reply(first), (200, b"A"))
                        counts = relay.connections()
                        self.assertGreaterEqual(counts["alpha"], 1)
                        self.assertGreaterEqual(counts["beta"], 1)
                        self.assertFalse(relay.switch("offline").applied)
                        self.assertEqual(relay.selected(), "beta")
                        self.assertTrue(relay.switch("alpha").applied)
                        self.assertEqual(reply(second), (200, b"B"))
                        with tunnel(port, self.cert) as third:
                            self.assertEqual(reply(third), (200, b"A"))

    def test_restores_previous_selection_when_the_post_switch_probe_fails(self):
        self.assertIsNotNone(self.sing_box, "set SING_BOX or add sing-box to PATH")
        port, control = free_ports(2)
        with proxy_server("A", self.tls) as alpha, proxy_server("B", self.tls, "flaky") as beta:
            config = Config(port, control, self.check, {"alpha": alpha, "beta": beta})
            with Relay(config, self.sing_box, self.curl).run("alpha") as relay:
                result = relay.switch("beta")
                self.assertFalse(result.applied)
                self.assertIn("Rolled back to alpha", result.detail)
                with tunnel(port, self.cert) as conn:
                    self.assertEqual(reply(conn), (200, b"A"))

    def test_unconfirmed_controller_rollback_leaves_existing_tunnel_alive(self):
        self.assertIsNotNone(self.sing_box, "set SING_BOX or add sing-box to PATH")
        port, control = free_ports(2)
        with proxy_server("A", self.tls) as alpha, proxy_server("B", self.tls, "flaky") as beta:
            config = Config(port, control, self.check, {"alpha": alpha, "beta": beta})
            with Relay(config, self.sing_box, self.curl).run("alpha") as relay, tunnel(port, self.cert) as conn:
                self.assertEqual(reply(conn), (200, b"A"))
                real_api = relay.api

                def unavailable_for_rollback(path, body=None):
                    if body == {"name": "upstream-alpha"}:
                        raise TimeoutError("controller unavailable")
                    return real_api(path, body)

                with patch.object(relay, "api", side_effect=unavailable_for_rollback):
                    result = relay.switch("beta")
                self.assertFalse(result.applied)
                self.assertIn("Could not confirm rollback", result.detail)
                self.assertEqual(reply(conn), (200, b"A"))


if __name__ == "__main__":
    unittest.main()
