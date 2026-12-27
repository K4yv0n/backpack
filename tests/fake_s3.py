"""A tiny in-memory S3 with the overwrite rules R2 documents. Test use only."""
import hashlib
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from xml.sax.saxutils import escape


def serve(port=0, page=1000, conditional=True):
    files, lock = {}, threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        disable_nagle_algorithm = True

        def log_message(self, *args):
            pass

        def reply(self, status, body=b"", tag=None):
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            if tag:
                self.send_header("ETag", f'"{tag}"')
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def handle_one(self):
            url = urllib.parse.urlsplit(self.path)
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            if not self.headers.get("Authorization", "").startswith("AWS4-HMAC-SHA256") \
                    or self.headers.get("x-amz-content-sha256") != hashlib.sha256(body).hexdigest():
                return self.reply(403, b"<Error><Code>SignatureDoesNotMatch</Code></Error>")
            name = urllib.parse.unquote(url.path).split("/", 2)[2] if url.path.count("/") > 1 else ""
            tag = lambda: hashlib.md5(files[name]).hexdigest() if name in files else None
            with lock:
                if not name:
                    query = dict(urllib.parse.parse_qsl(url.query))
                    start = int(query.get("continuation-token", 0))
                    names = sorted(n for n in files if n.startswith(query["prefix"]))
                    rows = "".join(f"<Contents><Key>{escape(n)}</Key><ETag>&quot;{hashlib.md5(files[n]).hexdigest()}&quot;"
                                   f"</ETag><Size>{len(files[n])}</Size></Contents>" for n in names[start:start + page])
                    more = f"<NextContinuationToken>{start + page}</NextContinuationToken>" if len(names) > start + page else ""
                    xml = f'<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">{rows}{more}</ListBucketResult>'
                    return self.reply(200, xml.encode())
                if self.command == "PUT":
                    if conditional:
                        want = self.headers.get("If-Match")
                        if self.headers.get("If-None-Match") == "*" and name in files:
                            return self.reply(412)
                        if want and name not in files:
                            return self.reply(404)
                        if want and want.strip('"') != tag():
                            return self.reply(412)
                    files[name] = body
                    return self.reply(200, tag=tag())
                if self.command == "DELETE":
                    files.pop(name, None)
                    return self.reply(204)
                if name not in files:
                    return self.reply(404)
                return self.reply(200, files[name], tag())

        do_GET = do_PUT = do_HEAD = do_DELETE = handle_one

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.daemon_threads = True
    server.files = files
    return server


if __name__ == "__main__":
    serve(int(sys.argv[1])).serve_forever()
