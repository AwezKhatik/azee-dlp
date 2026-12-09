"""Bounded forwarding to deployment-configured HTTPS destinations only."""
import http.client
import ipaddress
import socket
import ssl
from urllib.parse import quote
from .security import validate_webhook


def forward(url, data, filename):
    parsed = validate_webhook(url)
    addresses = socket.getaddrinfo(parsed.hostname, 443, type=socket.SOCK_STREAM)
    if not addresses or any(not ipaddress.ip_address(item[4][0]).is_global for item in addresses):
        raise ValueError('Unsafe upload destination')
    address = addresses[0][4][0]
    class PinnedHTTPS(http.client.HTTPSConnection):
        def connect(self):
            sock = socket.create_connection((address, 443), timeout=15)
            try:
                self.sock = self._context.wrap_socket(sock, server_hostname=parsed.hostname)
            except Exception:
                sock.close()
                raise
    connection = PinnedHTTPS(parsed.hostname, timeout=15, context=ssl.create_default_context())
    try:
        path = parsed.path or '/'
        if parsed.query:
            path += '?' + parsed.query
        connection.request('POST', path, body=data, headers={
            'Content-Type': 'application/octet-stream',
            'X-Azee-Filename': quote(filename, safe=''),
            'User-Agent': 'Azee-DLP-managed-upload/0.1'})
        response = connection.getresponse()
        if not 200 <= response.status < 300:
            raise ValueError('Upstream did not acknowledge upload')
        return response.status
    finally:
        connection.close()
