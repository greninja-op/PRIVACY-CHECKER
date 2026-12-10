#!/usr/bin/env python3
"""
Owned dual-stack IPv4/IPv6 TCP(HTTP + optional HTTPS) + UDP verification endpoint for PrivacyChecker Phases 2-4.
Logs exact incoming requests so testers can verify:
1. Allowed traffic reaches the endpoint and matches auditor counters.
2. Blocked app/host/IP traffic produces zero requests at the endpoint.
3. Encrypted/TLS payloads remain opaque to traffic metadata.
"""
import argparse
import json
import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class RequestLogger:
    def __init__(self):
        self.lock = threading.Lock()
        self.events = []

    def add(self, proto: str, peer: str, detail: str):
        entry = {
            "ts": round(time.time(), 3),
            "proto": proto,
            "peer": peer,
            "detail": detail,
        }
        with self.lock:
            self.events.append(entry)
        print(json.dumps(entry), flush=True)

    def snapshot(self):
        with self.lock:
            return list(self.events)


def make_handler(logger: RequestLogger, proto_label: str):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/__stats":
                events = logger.snapshot()
                body = json.dumps({"count": len(events), "events": events[-50:]}).encode("utf-8")
            else:
                logger.add(proto_label, f"{self.client_address[0]}:{self.client_address[1]}", self.path)
                body = json.dumps({"ok": True, "proto": proto_label, "path": self.path}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            return

    return Handler


def run_udp(host: str, port: int, family: int, logger: RequestLogger):
    sock = socket.socket(family, socket.SOCK_DGRAM)
    sock.bind((host, port))
    while True:
        data, addr = sock.recvfrom(4096)
        logger.add("UDP", f"{addr[0]}:{addr[1]}", data.decode("utf-8", errors="replace"))
        sock.sendto(b"ACK:" + data[:64], addr)


def maybe_create_ephemeral_cert(tmpdir: str):
    openssl = shutil.which("openssl")
    if not openssl:
        return None, None
    cert_path = os.path.join(tmpdir, "cert.pem")
    key_path = os.path.join(tmpdir, "key.pem")
    cmd = [
        openssl, "req", "-x509", "-newkey", "rsa:2048",
        "-keyout", key_path, "-out", cert_path,
        "-days", "1", "-nodes", "-subj", "/CN=privacychecker-test-endpoint.local"
    ]
    res = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if res.returncode == 0 and os.path.exists(cert_path) and os.path.exists(key_path):
        return cert_path, key_path
    return None, None


def main():
    parser = argparse.ArgumentParser(description="PrivacyChecker owned verification endpoint")
    parser.add_argument("--http-port", type=int, default=8080)
    parser.add_argument("--https-port", type=int, default=8443)
    parser.add_argument("--udp-port", type=int, default=9090)
    args = parser.parse_args()

    logger = RequestLogger()
    http_handler = make_handler(logger, "HTTP_GET")
    https_handler = make_handler(logger, "HTTPS_GET")

    http_v4 = ThreadingHTTPServer(("0.0.0.0", args.http_port), http_handler)
    threading.Thread(target=http_v4.serve_forever, daemon=True).start()
    threading.Thread(target=run_udp, args=("0.0.0.0", args.udp_port, socket.AF_INET, logger), daemon=True).start()

    try:
        class HTTPServerV6(ThreadingHTTPServer):
            address_family = socket.AF_INET6

        http_v6 = HTTPServerV6(("::", args.http_port), http_handler)
        threading.Thread(target=http_v6.serve_forever, daemon=True).start()
        threading.Thread(target=run_udp, args=("::", args.udp_port, socket.AF_INET6, logger), daemon=True).start()
        print(f"Listening on IPv4+IPv6 HTTP:{args.http_port} UDP:{args.udp_port}", flush=True)
    except OSError as exc:
        print(f"IPv6 bind skipped ({exc}); listening on IPv4 HTTP:{args.http_port} UDP:{args.udp_port}", flush=True)

    tmpdir = tempfile.mkdtemp(prefix="pc_tls_")
    cert_path, key_path = maybe_create_ephemeral_cert(tmpdir)
    if cert_path and key_path:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
        https_v4 = ThreadingHTTPServer(("0.0.0.0", args.https_port), https_handler)
        https_v4.socket = ctx.wrap_socket(https_v4.socket, server_side=True)
        threading.Thread(target=https_v4.serve_forever, daemon=True).start()
        print(f"Listening on HTTPS:{args.https_port} (ephemeral self-signed cert)", flush=True)
    else:
        print("HTTPS listener skipped (openssl not on PATH).", flush=True)

    while True:
        time.sleep(60)


if __name__ == "__main__":
    main()
