"""Sends a POST request to PHP-FPM, like a web server would, and prints the response.

Usage: [SOCKET=PATH] fastcgi.py SCRIPT [NAME=VALUE]...
"""

import os
import socket
import struct
import sys
from urllib.parse import quote

BEGIN, PARAMS, STDIN, STDOUT = 1, 4, 5, 6


def record(kind, data):
    return struct.pack("!BBHHBB", 1, kind, 1, len(data), 0, 0) + data


def param(name, value):
    name, value = name.encode(), value.encode()
    return struct.pack("!BI", len(name), len(value) | 1 << 31) + name + value


body = "&".join(
    f"{name}={quote(value)}" for name, value in (a.split("=", 1) for a in sys.argv[2:])
).encode()
params = {
    "SCRIPT_FILENAME": sys.argv[1],
    "REQUEST_METHOD": "POST",
    "CONTENT_TYPE": "application/x-www-form-urlencoded",
    "CONTENT_LENGTH": str(len(body)),
}
path = os.environ.get("SOCKET")
with socket.socket(socket.AF_UNIX if path else socket.AF_INET) as s:
    s.settimeout(8)
    s.connect(path or ("127.0.0.1", 9000))
    s.sendall(
        record(BEGIN, struct.pack("!HB5x", 1, 0))
        + record(PARAMS, b"".join(param(*p) for p in params.items()))
        + record(PARAMS, b"")
        + record(STDIN, body)
        + record(STDIN, b"")
    )
    data = b""
    while chunk := s.recv(65536):
        data += chunk
while data:
    _, kind, _, length, padding, _ = struct.unpack("!BBHHBB", data[:8])
    if kind == STDOUT:
        sys.stdout.write(data[8 : 8 + length].decode(errors="replace"))
    data = data[8 + length + padding :]
