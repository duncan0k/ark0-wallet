"""Gate tests use a fake HTTP node on an ephemeral loopback port."""
import contextlib
import http.client
import http.server
import io
import json
import socket
import threading
import time
import unittest
import rpcgate


class Node(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        return

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        self.server.calls.append((self.path, list(self.headers.raw_items()), body))
        self.server.received.set()
        data = b' { "result": "node-answer", "error": null, "id": 7 }\n'
        self.send_response(200)
        self.send_header("X-Node", "unchanged")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class GateTest(unittest.TestCase):
    def setUp(self):
        self.log = io.StringIO()
        capture = contextlib.redirect_stdout(self.log)
        capture.__enter__()
        self.addCleanup(capture.__exit__, None, None, None)
        self.node = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Node)
        self.node.calls, self.node.received = [], threading.Event()
        self.forward, self.control = rpcgate.servers(0, 0, self.node.server_port, hold=0.3)
        for server in (self.node, self.forward, self.control):
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            self.addCleanup(self.stop, server, thread)

    @staticmethod
    def stop(server, thread):
        server.shutdown()
        server.server_close()
        thread.join()

    def command(self, command):
        conn = http.client.HTTPConnection(*self.control.server_address, timeout=2)
        conn.request("POST", "/", command)
        response = conn.getresponse()
        data = json.loads(response.read())
        conn.close()
        self.assertEqual(response.status, 200)
        return data

    def rpc(self, method="getblockcount", path="/wallet/funds", timeout=2):
        body = json.dumps({"id": 7, "method": method, "params": ["body-secret"]}).encode()
        conn = http.client.HTTPConnection(*self.forward.server_address, timeout=timeout)
        conn.request("POST", path, body, {"Authorization": "Basic header-secret", "X-Test": "header-secret"})
        try:
            response = conn.getresponse()
            return response.status, response.getheaders(), response.read()
        finally:
            conn.close()

    def test_forward_control_and_log(self):
        status, headers, body = self.rpc()
        self.assertEqual(status, 200)
        self.assertEqual(body, b' { "result": "node-answer", "error": null, "id": 7 }\n')
        self.assertIn(("X-Node", "unchanged"), headers)
        path, request_headers, raw = self.node.calls[-1]
        self.assertEqual(path, "/wallet/funds")
        self.assertIn(("Authorization", "Basic header-secret"), request_headers)
        self.assertEqual(json.loads(raw)["params"], ["body-secret"])
        self.rpc("delay-next-broadcast", "/fail-state")
        self.assertEqual(self.command("status"), {"next_broadcast": None, "fail_state": False})
        self.assertEqual(self.node.calls[-1][0], "/fail-state")
        self.assertEqual(self.node.calls[-1][2],
                         json.dumps({"id": 7, "method": "delay-next-broadcast", "params": ["body-secret"]}).encode())
        self.assertNotIn("body-secret", self.log.getvalue())
        self.assertNotIn("header-secret", self.log.getvalue())
        lines = self.log.getvalue().splitlines()
        self.assertEqual(len(lines), 2)
        for line, expected in zip(lines, ("getblockcount", "unknown")):
            timestamp, method = line.split()
            float(timestamp)
            self.assertEqual(method, expected)
        for server in (self.forward, self.control):
            self.assertEqual(server.server_address[0], "127.0.0.1")

    def test_wire_bytes(self):
        import socketserver
        seen = []
        request = (b"POST /wallet/funds HTTP/1.1\r\nHost: odd-host\r\n"
                   b"Authorization:  Basic secret\r\nX-Custom:   spaced\r\n"
                   b"Content-Length: 44\r\nConnection: close\r\n\r\n"
                   b'{"method":"getblockcount","id":9,"params":[]}')
        # Calculate only the request framing; preserve all other bytes.
        body = request.split(b"\r\n\r\n", 1)[1]
        request = request.replace(b"Content-Length: 44", f"Content-Length: {len(body)}".encode())
        response_body = b'{"result":null,"error":{"code":-1,"message":"fake"},"id":9}'
        response = (b"HTTP/1.1 500 Exact reason\r\nX-Exact:   spacing\r\n"
                    + f"Content-Length: {len(response_body)}\r\nConnection: close\r\n\r\n".encode()
                    + response_body)
        class Wire(socketserver.StreamRequestHandler):
            def handle(handler):
                raw = handler.rfile.readline()
                length = 0
                while True:
                    line = handler.rfile.readline()
                    raw += line
                    if line == b"\r\n":
                        break
                    if line.lower().startswith(b"content-length:"):
                        length = int(line.split(b":", 1)[1])
                raw += handler.rfile.read(length)
                seen.append(raw)
                handler.wfile.write(response)
        server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Wire)
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            self.forward.gate.upstream = server.server_address
            with socket.create_connection(self.forward.server_address, timeout=2) as conn:
                conn.sendall(request)
                chunks = []
                while True:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    chunks.append(chunk)
            self.assertEqual(seen, [request])
            self.assertEqual(b"".join(chunks), response)
        finally:
            self.stop(server, thread)

    def test_delay_concurrency_once(self):
        class Receipt(threading.Event):
            def set(self):
                if not self.is_set():
                    self.at = time.monotonic()
                super().set()

        # Leave a full second of margin between the second reply and the hold's end.
        hold = 3.0
        self.forward.gate.hold = hold
        self.node.received = Receipt()
        self.command("delay-next-broadcast")
        result = []
        started = time.monotonic()
        thread = threading.Thread(target=lambda: result.append(self.rpc("sendrawtransaction", timeout=5)))
        thread.start()
        try:
            self.assertTrue(self.node.received.wait(1), "broadcast must reach node before hold ends")
            reached_node = self.node.received.at
            self.assertTrue(thread.is_alive())
            self.assertEqual(self.rpc("scanblocks", timeout=5)[0], 200)
            second_answered = time.monotonic()
            self.assertLess(second_answered - reached_node, 1.0,
                            "the second reply must arrive well before the broadcast hold ends")
        finally:
            thread.join()
        self.assertGreaterEqual(time.monotonic() - started, hold)
        self.assertEqual(result[0][0], 200)
        self.assertIsNone(self.command("status")["next_broadcast"])
        before = time.monotonic()
        self.rpc("sendrawtransaction")
        self.assertLess(time.monotonic() - before, 0.3)

    def test_loss_once(self):
        self.command("lose-next-broadcast")
        started = time.monotonic()
        with self.assertRaises(http.client.RemoteDisconnected):
            self.rpc("sendrawtransaction")
        self.assertGreaterEqual(time.monotonic() - started, 0.3)
        self.assertEqual(self.node.calls, [])
        self.assertEqual(self.rpc("sendrawtransaction")[0], 200)
        self.assertEqual(len(self.node.calls), 1)
        self.assertIsNone(self.command("status")["next_broadcast"])

    def test_default_hold(self):
        self.assertEqual(rpcgate.Gate(("127.0.0.1", 1)).hold, 15)
        forward, control = rpcgate.servers(0, 0, self.node.server_port)
        try:
            self.assertEqual(forward.gate.hold, 15)
        finally:
            forward.server_close()
            control.server_close()

    def test_state(self):
        self.command("fail-state")
        for _ in range(2):
            status, _, body = self.rpc("getblockchaininfo")
            self.assertEqual(status, 500)
            value = json.loads(body)
            self.assertEqual(value["id"], 7)
            self.assertIsNone(value["result"])
            self.assertIsInstance(value["error"]["code"], int)
        self.assertEqual(self.node.calls, [])
        self.assertEqual(self.rpc()[0], 200)
        self.command("unfail-state")
        self.assertEqual(self.rpc("getblockchaininfo")[0], 200)


if __name__ == "__main__":
    unittest.main()
