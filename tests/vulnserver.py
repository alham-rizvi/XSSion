#!/usr/bin/env python3
"""Deliberately vulnerable HTTP server for exercising XSSion end-to-end.

Endpoints:
  /            reflects `name` RAW (vulnerable, URL-decoded), `safe` ESCAPED (not vuln),
               contains a DOM sink (location.hash -> innerHTML), links to /page2.
  /page2       reflects `name` RAW (crawler discovers this).
  /post?c=..   appends `c` RAW to the board (stored sink).
  /board       echoes all posted messages RAW (stored source).
  /waf?..      Cloudflare-style WAF: 403 on <script>/onerror/onload, sends CF headers.

NOTE: for testing only. Never expose this.
"""
from http.server import BaseHTTPRequestHandler, HTTPServer
import sys
import urllib.parse
import html
import socket

BOARD = []


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, body, code=200, headers=None):
        b = body.encode()
        self.send_response(code)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(u.query, keep_blank_values=True)
        path = u.path

        if path == "/status/429":
            return self._send("rate limited", 429, {"Retry-After": "2"})

        if path == "/status/404":
            return self._send("not found", 404)

        if path == "/status/drop":
            self.close_connection = True
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            self.connection.close()
            return

        if path == "/waf":
            decoded = urllib.parse.unquote(u.query).lower()
            cf = {"CF-RAY": "deadbeef-LHR", "Server": "cloudflare"}
            if any(s in decoded for s in ("<script", "onerror", "onload", "ontoggle")):
                return self._send(
                    "<h1>Attention Required! | Cloudflare</h1>access denied", 403, cf)
            return self._send("<html>ok</html>", 200, cf)

        if path == "/board":
            return self._send("<html><body>" + "".join(BOARD) + "</body></html>")

        if path == "/post":
            BOARD.append(q.get("c", [""])[0])  # stored RAW
            return self._send("<html>posted</html>")

        if path == "/page2":
            name = q.get("name", [""])[0]
            return self._send(f"<html><body>page2 {name}</body></html>")

        if path == "/forms":
            return self._send("""<html><body>
<form action="/search" method="get">
  <input name="term"><input type="text" name="category">
  <input type="submit" value="Search">
</form>
<form action="/ignored" method="post"><input name="comment"></form>
<a href="https://outside.invalid/?q=out-of-scope">external link</a>
</body></html>""")

        if path == "/search":
            term = q.get("term", [""])[0]
            category = q.get("category", [""])[0]
            return self._send(f"<html><body>search {term} in {category}</body></html>")

        # index
        name = urllib.parse.unquote(q.get("name", [""])[0])  # app decodes %3C -> <
        safe = q.get("safe", [""])[0]
        body = f"""<html><head>
<script>
var x = location.hash;
document.getElementById('o').innerHTML = x;
</script></head><body>
<h1>Hello {name}</h1><div id="o"></div>
<p>safe: {html.escape(safe)}</p>
<a href="/page2?name=hi">next page</a>
<a href="/forms">search forms</a>
</body></html>"""
        return self._send(body)


def main():
    host = "127.0.0.1"
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8099
    HTTPServer((host, port), Handler).serve_forever()


if __name__ == "__main__":
    main()
