#!/usr/bin/env python3
"""Threaded, loopback-only RPC fault gate. No request bodies or headers are logged."""
import http.server
import json
import re
import socket
import socketserver
import sys
import threading
import time


class Gate:
    def __init__(self, upstream, hold=15):
        self.upstream = upstream
        self.hold = hold  # wallet.RPC_TIMEOUT (10 seconds) plus five seconds
        self.lock = threading.Lock()
        self.next_broadcast = None
        self.fail_state = False

    def command(self, command):
        with self.lock:
            if command in ("delay-next-broadcast", "lose-next-broadcast"):
                self.next_broadcast = command
            elif command == "fail-state":
                self.fail_state = True
            elif command == "unfail-state":
                self.fail_state = False
            elif command != "status":
                raise ValueError("unknown command")
            return {"next_broadcast": self.next_broadcast, "fail_state": self.fail_state}

    def take(self, method):
        with self.lock:
            action = self.next_broadcast if method == "sendrawtransaction" else None
            if action:
                self.next_broadcast = None
            return action, self.fail_state and method == "getblockchaininfo"


class Forward(socketserver.StreamRequestHandler):
    def handle(self):
        started = time.monotonic()
        self.connection.settimeout(30)
        first = self.rfile.readline(65537)
        if not first:
            return
        headers = []
        length = 0
        while True:
            line = self.rfile.readline(65537)
            if not line:
                return
            headers.append(line)
            if line in (b"\r\n", b"\n"):
                break
            key, _, value = line.partition(b":")
            if key.lower() == b"content-length":
                length = int(value.strip())
        body = self.rfile.read(length)
        try:
            call = json.loads(body)
            method = call.get("method", "") if isinstance(call, dict) else ""
        except (ValueError, UnicodeError):
            call, method = {}, ""
        safe_method = method if isinstance(method, str) and re.fullmatch(r"[A-Za-z0-9_]{1,64}", method) else "unknown"
        print(f"{time.time():.6f} {safe_method}", flush=True)
        action, fail = self.server.gate.take(method)
        try:
            if fail:
                data = json.dumps({"result": None, "error": {"code": -1, "message": "State unavailable"},
                                   "id": call.get("id")}).encode()
                self.wfile.write(b"HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\n"
                                 + f"Content-Length: {len(data)}\r\nConnection: close\r\n\r\n".encode() + data)
                return
            if action == "lose-next-broadcast":
                time.sleep(max(0, started + self.server.gate.hold - time.monotonic()))
                return
            with socket.create_connection(self.server.gate.upstream, timeout=30) as upstream:
                upstream.sendall(first + b"".join(headers) + body)
                with upstream.makefile("rb") as stream:
                    status = stream.readline()
                    response_headers = []
                    response_length = None
                    while True:
                        line = stream.readline()
                        if not line:
                            raise ConnectionError("upstream closed")
                        response_headers.append(line)
                        if line in (b"\r\n", b"\n"):
                            break
                        key, _, value = line.partition(b":")
                        if key.lower() == b"content-length":
                            response_length = int(value.strip())
                    response = stream.read(response_length) if response_length is not None else stream.read()
            if action == "delay-next-broadcast":
                time.sleep(max(0, started + self.server.gate.hold - time.monotonic()))
            self.wfile.write(status + b"".join(response_headers) + response)
        except (OSError, ValueError):
            # The caller may have timed out while a held response was waiting.
            self.close_connection = True


class ForwardServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def handle_error(self, request, client_address):
        print(f"{time.time():.6f} transport_error", flush=True)


class Control(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        return

    def do_POST(self):
        command = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode("ascii")
        try:
            body = json.dumps(self.server.gate.command(command)).encode()
            status = 200
        except ValueError:
            body, status = b'{"error":"command"}', 400
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def servers(rpc_port, control_port, upstream_port, hold=15):
    gate = Gate(("127.0.0.1", upstream_port), hold)
    forward = ForwardServer(("127.0.0.1", rpc_port), Forward)
    control = http.server.ThreadingHTTPServer(("127.0.0.1", control_port), Control)
    forward.gate = control.gate = gate
    return forward, control


if __name__ == "__main__":
    forward, control = servers(*(int(value) for value in sys.argv[1:]))
    threading.Thread(target=control.serve_forever, daemon=True).start()
    forward.serve_forever()
