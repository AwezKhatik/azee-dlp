"""Send one complete CSV snapshot. Schedule this after the approved export."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener
from uuid import UUID, uuid4


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("server")
    parser.add_argument("dataset", type=UUID)
    parser.add_argument("csv", type=Path)
    args = parser.parse_args()
    server = urlsplit(args.server)
    local = server.hostname in {"localhost", "127.0.0.1", "::1"}
    if not server.hostname or server.username or server.password or server.query or server.fragment or (
        server.scheme != "https" and not (local and server.scheme == "http")
    ):
        parser.error("Use an HTTPS server URL, or HTTP on loopback only")
    token = os.environ.get("AZEE_EDM_REFRESH_TOKEN", "")
    if not token:
        parser.error("Set AZEE_EDM_REFRESH_TOKEN from the approved secret store")
    with args.csv.open("rb") as source:
        before = os.fstat(source.fileno())
        data = source.read(5 * 1024 * 1024 + 1)
        after = os.fstat(source.fileno())
    if before.st_mtime_ns != after.st_mtime_ns or before.st_size != after.st_size:
        parser.error("CSV changed during reading. Publish the export atomically.")
    if not data or len(data) > 5 * 1024 * 1024:
        parser.error("Choose a nonempty CSV within 5 MiB")
    timestamp = datetime.fromtimestamp(after.st_mtime, timezone.utc).isoformat()
    import_id = hashlib.sha256(timestamp.encode() + data).hexdigest()
    boundary = uuid4().hex
    fields = {"import_id": import_id, "source_timestamp": timestamp}
    body = b"".join(
        f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'.encode()
        for name, value in fields.items()
    )
    body += (f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="snapshot.csv"\r\n'
             'Content-Type: text/csv\r\n\r\n').encode() + data + f'\r\n--{boundary}--\r\n'.encode()
    request = Request(args.server.rstrip("/") + f"/api/edm-datasets/{args.dataset}/refresh", body,
                      {"Authorization": "Bearer " + token, "Content-Type": f"multipart/form-data; boundary={boundary}"})
    try:
        with build_opener(NoRedirect()).open(request, timeout=60) as response:
            print(json.dumps(json.load(response)))
    except HTTPError as error:
        parser.exit(1, f"EDM refresh rejected (HTTP {error.code}). Check refresh status in Azee-DLP.\n")
    except (URLError, TimeoutError):
        parser.exit(1, "EDM refresh connection failed. The same snapshot can be retried.\n")


if __name__ == "__main__":
    main()
