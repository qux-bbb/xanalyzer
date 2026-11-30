"""A fixed local site for recording and checking the URL unit.

    python tools/mock_site.py            # serve on 127.0.0.1:18080 until Ctrl+C

Everything is deterministic: same paths, same bytes, same links, so `record`, `diff`
and `gate` see the same responses on every run.
"""
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = 80

ROBOTS = b"User-agent: *\nDisallow: /private\n"

INDEX = b"""<html><body>
<a href="/a.html">A</a>
<a href="/sub/b.html">B</a>
<a href="/img.png">img</a>
<a href="javascript:void(0)">js</a>
<a href="http://sub.example.com/x">sub</a>
<img src='/sub/c.html'>
</body></html>"""

PAGE_A = b"""<html><body>
<a href="/sub/d.html">D</a>
<a href="/outside/e.html">E</a>
</body></html>"""

SIMPLE = b"<html><body>plain</body></html>"

PAGES = {
    "/": ("text/html", INDEX),
    "/a.html": ("text/html", PAGE_A),
    "/sub/b.html": ("text/html", SIMPLE),
    "/sub/c.html": ("text/html", SIMPLE),
    "/sub/d.html": ("text/html", SIMPLE),
    "/outside/e.html": ("text/html", SIMPLE),
    "/robots.txt": ("text/plain", ROBOTS),
    "/img.png": ("image/png", b"\x89PNG\r\n\x1a\n" + b"\x00" * 32),
}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        content_type, body = PAGES.get(self.path, ("text/plain", b"not found"))
        status = 200 if self.path in PAGES else 404
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def serve(port=PORT):
    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else PORT
    httpd = serve(port)
    print(f"serving http://127.0.0.1:{port}/ (Ctrl+C to stop)")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
