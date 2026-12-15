"""HTTP front end: a threaded HTTP/1.1 server that hands parsed requests to `Service`."""
from __future__ import annotations

import os
import socket
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from service import Request, Service, dump, error_body

MAX_BODY = 64 * 1024 * 1024
_REASONS = {200: "OK", 201: "Created", 204: "No Content", 401: "Unauthorized",
            403: "Forbidden", 404: "Not Found", 405: "Method Not Allowed", 409: "Conflict",
            422: "Unprocessable Entity", 500: "Internal Server Error"}


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 256

    def __init__(self, address, service: Service):
        self.service = service
        super().__init__(address, Handler)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "exposure"
    sys_version = ""

    def setup(self) -> None:
        super().setup()
        try:
            self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass

    def log_message(self, format: str, *args) -> None:  # noqa: A002 - stdlib signature
        """Access lines go to stderr only when EXPOSURE_ACCESS_LOG is set."""
        if os.environ.get("EXPOSURE_ACCESS_LOG"):
            sys.stderr.write("%s %s\n" % (self.address_string(), format % args))

    def _body(self) -> bytes | None:
        if "chunked" in self.headers.get("Transfer-Encoding", "").lower():
            return self._chunked()
        raw = self.headers.get("Content-Length")
        if raw is None:
            return b""
        if not raw.isascii() or not raw.isdigit() or int(raw) > MAX_BODY:
            return None
        return self.rfile.read(int(raw))

    def _chunked(self) -> bytes | None:
        out = bytearray()
        while True:
            size_line = self.rfile.readline(65537)
            try:
                size = int(size_line.split(b";")[0].strip(), 16)
            except ValueError:
                return None
            if size == 0:
                while self.rfile.readline(65537) not in (b"\r\n", b"\n", b""):
                    pass
                return bytes(out)
            out += self.rfile.read(size)
            self.rfile.readline(65537)
            if len(out) > MAX_BODY:
                return None

    def _serve(self) -> None:
        body = self._body()
        if body is None:
            self.close_connection = True
            self._send(422, dump(error_body("validation_failed", "bad request body framing")),
                       None)
            return
        parts = urlsplit(self.path)
        headers = {name.lower(): value for name, value in self.headers.items()}
        status, payload, extra = self.server.service.handle(
            Request(self.command, parts.path, parts.query, headers, body))
        self._send(status, payload, extra)

    def _send(self, status: int, payload: bytes, extra: dict | None) -> None:
        head = [f"HTTP/1.1 {status} {_REASONS.get(status, 'Status')}"]
        if status != 204:
            if extra is None or "Content-Type" not in extra:
                head.append("Content-Type: application/json")
            head.append(f"Content-Length: {len(payload)}")
        else:
            payload = b""
        for name, value in (extra or {}).items():
            head.append(f"{name}: {value}")
        if self.close_connection:
            head.append("Connection: close")
        data = ("\r\n".join(head) + "\r\n\r\n").encode("ascii") + payload
        try:
            self.wfile.write(data)
        except OSError:
            self.close_connection = True

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = _serve
