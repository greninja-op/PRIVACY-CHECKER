#!/usr/bin/env python3
"""
Owned dual-stack IPv4/IPv6 TCP(HTTP + optional HTTPS) + UDP verification endpoint for PrivacyChecker.
Sets IPV6_V6ONLY=1 before binding IPv6 sockets so IPv4 and IPv6 listeners coexist reliably
across Linux, Windows, and macOS. Reports exact listener capabilities and run IDs at /__stats.
"""
import argparse
import atexit
import hashlib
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
from urllib.parse import parse_qs, urlparse


class RequestLogger:
    def __init__(self, capabilities: dict, cert_sha256: str | None = None):
        self.lock = threading.Lock()
        self.events = []
        self.capabilities = capabilities
        self.cert_sha256 = cert_sha256

    def add(self, proto: str, family: str, peer: str, detail: str, run_id: str | None = None):
        entry = {
            "ts": round(time.time(), 3),
            "proto": proto,
            "family": family,
            "peer": peer,
            "detail": detail,
            "run_id": run_id,
        }
        with self.lock:
            self.events.append(entry)
        print(json.dumps(entry), flush=True)

    def snapshot(self):
        with self.lock:
            return list(self.events)


def extract_run_id(path: str, headers) -> str | None:
    hdr = headers.get("X-Run-Id")
    if hdr:
        return hdr.strip()[:64]
    qs = parse_qs(urlparse(path).query)
    if "run_id" in qs and qs["run_id"]:
        return qs["run_id"][0][:64]
    return None


def make_handler(logger: RequestLogger, proto_label: str, family_label: str):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/__stats":
                events = logger.snapshot()
                body = json.dumps({
                    "count": len(events),
                    "capabilities": logger.capabilities,
                    "cert_sha256": logger.cert_sha256,
                    "events": events[-100:],
                }).encode("utf-8")
            else:
                run_id = extract_run_id(self.path, self.headers)
                logger.add(proto_label, family_label, f"{self.client_address[0]}:{self.client_address[1]}", self.path, run_id)
                body = json.dumps({"ok": True, "proto": proto_label, "family": family_label, "path": self.path, "run_id": run_id}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            return

    return Handler


class DualStackSafeHTTPServerV6(ThreadingHTTPServer):
    address_family = socket.AF_INET6
    allow_reuse_address = True

    def server_bind(self):
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        super().server_bind()


def run_udp(host: str, port: int, family: int, family_label: str, logger: RequestLogger, ready_ev: threading.Event, err_out: list):
    try:
        sock = socket.socket(family, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if family == socket.AF_INET6:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        sock.bind((host, port))
        ready_ev.set()
        while True:
            data, addr = sock.recvfrom(4096)
            text = data.decode("utf-8", errors="replace")
            run_id = text.split(":", 1)[1][:64] if ":" in text else None
            logger.add("UDP", family_label, f"{addr[0]}:{addr[1]}", text, run_id)
            sock.sendto(b"ACK:" + data[:64], addr)
    except OSError as exc:
        err_out.append(exc)
        ready_ev.set()


def maybe_create_ephemeral_cert(tmpdir: str):
    openssl = shutil.which("openssl")
    if not openssl:
        return None, None, None
    cert_path = os.path.join(tmpdir, "cert.pem")
    key_path = os.path.join(tmpdir, "key.pem")
    cmd = [
        openssl, "req", "-x509", "-newkey", "rsa:2048",
        "-keyout", key_path, "-out", cert_path,
        "-days", "1", "-nodes",
        "-subj", "/CN=privacychecker-test-endpoint.local",
        "-addext", "subjectAltName=DNS:privacychecker-test-endpoint.local,IP:127.0.0.1,IP:10.0.2.2"
    ]
    res = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if res.returncode == 0 and os.path.exists(cert_path) and os.path.exists(key_path):
        der = subprocess.check_output([openssl, "x509", "-in", cert_path, "-outform", "DER"], stderr=subprocess.DEVNULL)
        sha = hashlib.sha256(der).hexdigest()
        return cert_path, key_path, sha
    return None, None, None


def main():
    parser = argparse.ArgumentParser(description="PrivacyChecker owned verification endpoint")
    parser.add_argument("--http-port", type=int, default=8080)
    parser.add_argument("--https-port", type=int, default=8443)
    parser.add_argument("--udp-port", type=int, default=9090)
    parser.add_argument("--http-bind-v4", default="0.0.0.0")
    parser.add_argument("--http-bind-v6", default="::")
    args = parser.parse_args()

    tmpdir = tempfile.mkdtemp(prefix="pc_tls_")
    atexit.register(lambda: shutil.rmtree(tmpdir, ignore_errors=True))
    cert_path, key_path, cert_sha = maybe_create_ephemeral_cert(tmpdir)

    capabilities = {
        "http_v4": False,
        "http_v6": False,
        "https_v4": False,
        "https_v6": False,
        "udp_v4": False,
        "udp_v6": False,
    }
    logger = RequestLogger(capabilities, cert_sha256=cert_sha)

    # HTTP IPv4
    http_v4 = ThreadingHTTPServer((args.http_bind_v4, args.http_port), make_handler(logger, "HTTP_GET", "IPV4"))
    capabilities["http_v4"] = True
    threading.Thread(target=http_v4.serve_forever, daemon=True).start()

    # HTTP IPv6 (with IPV6_V6ONLY=1)
    try:
        http_v6 = DualStackSafeHTTPServerV6((args.http_bind_v6, args.http_port), make_handler(logger, "HTTP_GET", "IPV6"))
        capabilities["http_v6"] = True
        threading.Thread(target=http_v6.serve_forever, daemon=True).start()
    except OSError as exc:
        print(f"IPv6 HTTP bind skipped ({exc})", flush=True)

    # UDP IPv4 & IPv6
    ev4, err4 = threading.Event(), []
    threading.Thread(target=run_udp, args=(args.http_bind_v4, args.udp_port, socket.AF_INET, "IPV4", logger, ev4, err4), daemon=True).start()
    ev4.wait(timeout=2)
    capabilities["udp_v4"] = len(err4) == 0

    ev6, err6 = threading.Event(), []
    threading.Thread(target=run_udp, args=(args.http_bind_v6, args.udp_port, socket.AF_INET6, "IPV6", logger, ev6, err6), daemon=True).start()
    ev6.wait(timeout=2)
    capabilities["udp_v6"] = len(err6) == 0

    # HTTPS IPv4 & IPv6
    if cert_path and key_path:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
        https_v4 = ThreadingHTTPServer((args.http_bind_v4, args.https_port), make_handler(logger, "HTTPS_GET", "IPV4"))
        https_v4.socket = ctx.wrap_socket(https_v4.socket, server_side=True)
        capabilities["https_v4"] = True
        threading.Thread(target=https_v4.serve_forever, daemon=True).start()

        try:
            https_v6 = DualStackSafeHTTPServerV6((args.http_bind_v6, args.https_port), make_handler(logger, "HTTPS_GET", "IPV6"))
            https_v6.socket = ctx.wrap_socket(https_v6.socket, server_side=True)
            capabilities["https_v6"] = True
            threading.Thread(target=https_v6.serve_forever, daemon=True).start()
        except OSError as exc:
            print(f"IPv6 HTTPS bind skipped ({exc})", flush=True)
    else:
        print("HTTPS listeners skipped (openssl not on PATH).", flush=True)

    print(f"READY: {json.dumps({'capabilities': capabilities, 'cert_sha256': cert_sha})}", flush=True)
    while True:
        time.sleep(60)


if __name__ == "__main__":
    main()
