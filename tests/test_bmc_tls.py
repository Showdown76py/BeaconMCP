"""Loopback HTTPS with real HTTPX and python-hpilo clients."""

import datetime
import http.server
import ipaddress
import json
import ssl
import threading
from unittest.mock import AsyncMock, MagicMock

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from beaconmcp.bmc.hp_ilo import HPILOBackend
from beaconmcp.bmc.redfish import RedfishBackend
from beaconmcp.config import BMCDevice


def certificate(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ilo.example.invalid")])
    now = datetime.datetime.now(datetime.timezone.utc)
    sans = [
        x509.DNSName("ilo.example.invalid"),
        x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
    ]
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(hours=1))
        .add_extension(x509.SubjectAlternativeName(sans), critical=False)
        .sign(key, hashes.SHA256())
    )
    public = tmp_path / "bmc.pem"
    public.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    private = tmp_path / "bmc-key.pem"
    private.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return public, private


@pytest.fixture
def controller(tmp_path, monkeypatch):
    public, private = certificate(tmp_path)
    requests = []

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def reply(self, body):
            requests.append(self.path)
            self.send_response(200)
            self.send_header("Transfer-Encoding", "chunked")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(f"{len(body):X}\r\n".encode() + body + b"\r\n0\r\n\r\n")

        def do_POST(self):
            if self.path != "/ribcl":
                return self.send_error(404)
            xml = self.rfile.read(int(self.headers["Content-Length"]))
            if b'<RIBCL VERSION="2.0"></RIBCL>' in xml:
                return self.reply(b'<?xml version="1.0"?><RIBCL/>')
            if b"GET_HOST_POWER_STATUS" in xml:
                return self.reply(
                    b'<?xml version="1.0"?><RIBCL><GET_HOST_POWER HOST_POWER="ON"/></RIBCL>'
                )
            answers = {
                b"GET_PRODUCT_NAME": b'<GET_PRODUCT_NAME PRODUCT_NAME="synthetic"/>',
                b"GET_SERVER_NAME": b'<SERVER_NAME VALUE="rack-a"/>',
                b"GET_FW_VERSION": b'<GET_FW_VERSION FIRMWARE_VERSION="1.2"/>',
            }
            fields = [
                b'<?xml version="1.0"?><RIBCL>' + value + b"</RIBCL>"
                for tag, value in answers.items()
                if tag in xml
            ]
            if fields:
                return self.reply(b"".join(fields))
            return self.send_error(400)

        def do_GET(self):
            if self.path == "/redfish/v1/Systems":
                return self.reply(
                    json.dumps(
                        {"Members": [{"@odata.id": "/redfish/v1/Systems/A"}]}
                    ).encode()
                )
            if self.path == "/redfish/v1/Systems/A":
                return self.reply(json.dumps({"Id": "A", "PowerState": "Off"}).encode())
            return self.send_error(404)

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(public, private)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
    thread.start()
    monkeypatch.setenv("SSL_CERT_FILE", str(public))
    try:
        yield server.server_address, requests
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=1)


@pytest.mark.parametrize(
    ("host", "jump"), [("127.0.0.1", None), ("ilo.example.invalid", "jump")]
)
async def test_real_hpilo_tls_and_batched_identity(controller, host, jump):
    address, requests = controller
    device = BMCDevice(
        "rack", "hp_ilo", host, "reader", "dummy", jump_host=jump, verify_tls=True
    )
    backend = HPILOBackend(device, MagicMock())
    backend._resolve_endpoint = AsyncMock(return_value=address)
    assert (await backend.power_status()) == {"power_status": "ON"}
    assert (await backend.server_info()) == {
        "product_name": "synthetic",
        "server_name": "rack-a",
        "firmware": {"firmware_version": "1.2"},
    }
    assert requests == ["/ribcl", "/ribcl"]


async def test_real_ilo_uses_the_port_in_the_configured_endpoint(controller):
    address, requests = controller
    device = BMCDevice(
        "rack", "hp_ilo", f"{address[0]}:{address[1]}", "reader", "dummy", verify_tls=True,
    )
    backend = HPILOBackend(device, MagicMock())
    assert await backend._resolve_endpoint() == address
    assert await backend.power_status() == {"power_status": "ON"}
    assert requests == ["/ribcl"]


async def test_real_hpilo_tunnel_rejects_wrong_certificate_name(controller):
    address, requests = controller
    device = BMCDevice(
        "rack",
        "hp_ilo",
        "other.example.invalid",
        "reader",
        "dummy",
        jump_host="jump",
        verify_tls=True,
    )
    backend = HPILOBackend(device, MagicMock())
    backend._resolve_endpoint = AsyncMock(return_value=address)
    result = await backend.power_status()
    assert result.get("code") == "tls"
    assert "other.example.invalid" not in str(result)
    assert requests == []


async def test_real_hpilo_unverified_legacy_mode(controller):
    address, requests = controller
    device = BMCDevice(
        "rack", "hp_ilo", "legacy.example.invalid", "reader", "dummy", verify_tls=False
    )
    backend = HPILOBackend(device, MagicMock())
    backend._resolve_endpoint = AsyncMock(return_value=address)
    assert (await backend.power_status()) == {"power_status": "ON"}
    assert requests == ["/ribcl"]


async def test_real_ssh_hop_verifies_controller_and_closes_each_session(
    controller, tmp_path
):
    import asyncio
    import asyncssh

    from beaconmcp.config import Config

    address, requests = controller
    destinations = []
    active = set()
    disconnected = asyncio.Event()

    class Jump(asyncssh.SSHServer):
        def connection_made(self, conn):
            self.conn = conn
            active.add(conn)

        def begin_auth(self, username):
            return True

        def password_auth_supported(self):
            return True

        def validate_password(self, username, password):
            return username == "observer" and password == "dummy"

        def connection_requested(self, dest_host, dest_port, orig_host, orig_port):
            destinations.append((dest_host, dest_port))
            if (dest_host, dest_port) != ("ilo.example.invalid", 443):
                return False
            return self.conn.forward_connection(*address)

        def connection_lost(self, exc):
            active.discard(self.conn)
            disconnected.set()

    key = asyncssh.generate_private_key("ssh-ed25519")
    listener = await asyncssh.listen(
        "127.0.0.1", 0, server_host_keys=[key], server_factory=Jump
    )
    try:
        port = listener.get_port()
        known = tmp_path / "known_hosts"
        known.write_bytes(
            f"[127.0.0.1]:{port} ".encode() + key.export_public_key("openssh")
        )
        config = Config._build(
            {
                "ssh": {
                    "known_hosts": str(known),
                    "hosts": [
                        {
                            "name": "jump",
                            "host": "127.0.0.1",
                            "port": port,
                            "user": "observer",
                            "password": "dummy",
                        }
                    ],
                },
                "bmc": {
                    "devices": [
                        {
                            "type": "hp_ilo",
                            "id": "ilo",
                            "host": "ilo.example.invalid",
                            "jump_host": "jump",
                            "user": "reader",
                            "password": "dummy",
                            "verify_tls": True,
                        }
                    ]
                },
            }
        )
        client = HPILOBackend(config.bmc_devices[0], config)
        for _ in range(2):
            disconnected.clear()
            assert (await asyncio.wait_for(client.power_status(), 5)) == {
                "power_status": "ON"
            }
            await asyncio.wait_for(disconnected.wait(), 2)
        assert requests == ["/ribcl", "/ribcl"]
        assert destinations == [("ilo.example.invalid", 443)] * 2
    finally:
        for connection in tuple(active):
            connection.abort()
        listener.close()
        await listener.wait_closed()


@pytest.mark.parametrize(
    ("trusted", "verify"), [(True, True), (False, True), (False, False)]
)
async def test_redfish_tls(controller, monkeypatch, trusted, verify):
    address, requests = controller
    if not trusted:
        monkeypatch.delenv("SSL_CERT_FILE")
    device = BMCDevice(
        "rack",
        "redfish",
        f"{address[0]}:{address[1]}",
        "reader",
        "dummy",
        verify_tls=verify,
    )
    result = await RedfishBackend(device, MagicMock()).power_status()
    if trusted or not verify:
        assert result["power_status"] == "off"
        assert requests == ["/redfish/v1/Systems", "/redfish/v1/Systems/A"]
    else:
        assert result.get("code") == "tls"
        assert "127.0.0.1" not in str(result)
        assert requests == []
