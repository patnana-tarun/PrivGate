#!/usr/bin/env python3
"""
server.py - local plain-HTTP "demo shop" for the live Wireshark demo.
------------------------------------------------------------------------------
    python3 demo_web/server.py                 # http://127.0.0.1:8080
    python3 demo_web/server.py --port 8081     # if 8080 is taken

Every feature of the sanitizer has its own numbered case. The case number is
the first part of the URL (/c1/..., /c5/..., /c10/edge/...), so Wireshark's
Info column shows which case each packet belongs to, and this terminal prints
the case, the request and what the QNX server should mask.

Nothing is encrypted (plain HTTP), so Wireshark on "Loopback: lo" reads every
value. All values are fake. Standard library only. See demo_web/README.md.
------------------------------------------------------------------------------
"""
import argparse
import base64
import html
import http.server
import os
import secrets
import sys
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
STATIC_FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/static/style.css": ("style.css", "text/css; charset=utf-8"),
    "/static/app.js": ("app.js", "text/javascript; charset=utf-8"),
}

# path prefix -> (case, what it shows, what the QNX server should do)
CASES = {
    "/c1/":  ("C1",  "login form",            "password masked, e-mail user name masked (%40 form)"),
    "/c2/":  ("C2",  "account page + cookie", "Cookie header masked; e-mail in the reply masked"),
    "/c3/":  ("C3",  "password in the URL",   "pwd= value masked inside the GET line"),
    "/c4/":  ("C4",  "change password",       "passwd= and pass= values masked"),
    "/c5/":  ("C5",  "checkout with card",    "card masked except last 4 (spaces sent as +); e-mail masked"),
    "/c6/":  ("C6",  "card formats",          "dashes, no separators, 15-digit Amex: all masked except last 4"),
    "/c7/":  ("C7",  "Basic auth admin page", "Authorization header masked"),
    "/c8/":  ("C8",  "API token",             "Authorization: Bearer token masked"),
    "/c9/":  ("C9",  "support message",       "e-mail + card inside free text masked, phone kept"),
    "/c10/": ("C10", "edge case",             "see the edge case name"),
    "/c11/": ("C11", "clean page",            "nothing masked (no false positives)"),
}

EDGE_CASES = {
    "upper-case-keys":   "PASSWORD= and Pwd= in capitals: both masked (keys are case-insensitive)",
    "many-in-one":       "e-mail + password + card in one packet: 3 fields masked",
    "not-secrets":       "phone, 12-digit order id, date, IP, price: 0 masked",
    "card-length-edges": "13 digits masked, 12 and 20 digits kept",
    "word-password":     "the word 'password' without '=' is kept",
    "empty-password":    "password= with no value: nothing to mask, 0 fields",
    "email-variants":    "dots, +tag, sub-domains: user name masked, domain kept",
}

PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title><link rel="stylesheet" href="/static/style.css"></head>
<body><main class="result"><p class="tag">{case}</p><h1>{title}</h1>{body}
<p><a href="/">&larr; Back to all cases</a></p></main></body></html>
"""


def case_for(path):
    for prefix, info in CASES.items():
        if path.startswith(prefix):
            return info
    return None


class DemoHandler(http.server.BaseHTTPRequestHandler):
    server_version = "SanitizerDemo/2.0"

    # ------------------------------------------------------------ helpers --
    def send_body(self, status, body, content_type="text/html; charset=utf-8",
                  extra_headers=()):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")   # every click = new packets
        for name, value in extra_headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def send_page(self, case, title, body, extra_headers=()):
        self.send_body(200, PAGE.format(case=case, title=title, body=body),
                       extra_headers=extra_headers)

    def read_form(self):
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length).decode("utf-8", "replace")
        form = {key: values[0] for key, values in urllib.parse.parse_qs(
            raw, keep_blank_values=True).items()}
        return raw, form

    def announce(self, raw_body=""):
        info = case_for(self.path)
        if info is None:
            return
        case, name, expected = info
        if case == "C10":
            edge = self.path.rsplit("/", 1)[-1]
            name, expected = f"edge case '{edge}'", EDGE_CASES.get(edge, "")
        elif case == "C7" and "Authorization" not in self.headers:
            expected = "nothing yet: the server answers 401 and the browser asks for a password"
        print(f"\n[web] {case}  {name}")
        print(f"[web]   request : {self.command} {self.path}")
        for header in ("Cookie", "Authorization"):
            if header in self.headers:
                print(f"[web]   {header:8}: {self.headers[header]}")
        if raw_body:
            print(f"[web]   body    : {raw_body}")
        print(f"[web]   QNX should: {expected}")

    # ---------------------------------------------------------------- GET --
    def do_GET(self):
        path = urllib.parse.urlsplit(self.path).path
        if path == "/favicon.ico":
            self.send_response(204)           # keeps the capture free of 404s
            self.end_headers()
            return
        if path in STATIC_FILES:
            file_name, content_type = STATIC_FILES[path]
            with open(os.path.join(HERE, file_name), "rb") as static_file:
                self.send_body(200, static_file.read(), content_type)
            return

        self.announce()
        query = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(self.path).query))

        if path == "/c2/account":
            if "session_id=" not in self.headers.get("Cookie", ""):
                self.send_page("C2", "Not signed in",
                               "<p>No session cookie arrived. Run case C1 (sign in) first.</p>")
                return
            self.send_page("C2", "Your account",
                           "<p>Signed in with the session cookie your browser just sent.</p>"
                           "<ul><li>Name: Alice Kumar</li>"
                           "<li>E-mail: alice.kumar@example.com</li>"
                           "<li>Phone: +91 98765 43210</li>"
                           "<li>Saved card: ending 1111</li></ul>")
        elif path == "/c3/api/login":
            self.send_body(200, f"C3 OK: user {query.get('user', '?')} signed in via URL\n",
                           "text/plain; charset=utf-8")
        elif path == "/c7/admin":
            auth = self.headers.get("Authorization", "")
            if not auth.startswith("Basic "):
                self.send_body(401, PAGE.format(
                    case="C7", title="Sign-in needed",
                    body="<p>Enter any fake user name and password in the browser box.</p>"),
                    extra_headers=[("WWW-Authenticate", 'Basic realm="Demo admin"')])
                return
            try:
                user = base64.b64decode(auth[6:]).decode("utf-8", "replace").split(":", 1)[0]
            except ValueError:
                user = "?"
            self.send_page("C7", "Admin panel",
                           f"<p>Welcome, {html.escape(user)}. Your browser sent the user name "
                           "and password in the <code>Authorization</code> header of this "
                           "request (Base64, not encrypted).</p>")
        elif path == "/c8/api/orders":
            token_ok = self.headers.get("Authorization", "").startswith("Bearer ")
            self.send_body(200 if token_ok else 401,
                           '{"orders": [{"id": 7781, "item": "Raspberry Pi 4", "qty": 1}]}\n'
                           if token_ok else '{"error": "token missing"}\n',
                           "application/json")
        elif path == "/c11/catalog":
            self.send_page("C11", "Product catalog",
                           "<table><tr><th>Item</th><th>Order id</th><th>Price</th></tr>"
                           "<tr><td>Raspberry Pi 4 (4 GB)</td><td>100245</td><td>Rs 5,499</td></tr>"
                           "<tr><td>Ethernet cable 2 m</td><td>100246</td><td>Rs 199</td></tr>"
                           "<tr><td>32 GB microSD card</td><td>100247</td><td>Rs 449</td></tr>"
                           "</table><p>Shipping from 10.0.0.1 warehouse, dispatched 2026-10-16.</p>")
        else:
            self.send_body(404, "<h1>Not found</h1>")

    # --------------------------------------------------------------- POST --
    def do_POST(self):
        path = urllib.parse.urlsplit(self.path).path
        raw, form = self.read_form()
        self.announce(raw)

        if path == "/c1/login":
            email = html.escape(form.get("email", ""))
            cookie = f"session_id={secrets.token_hex(8)}; HttpOnly; Path=/c2"
            self.send_page("C1", "Welcome",
                           f"<p>Signed in as {email}.</p><p>The server also set a session "
                           "cookie. Open case C2 to see the browser send it back.</p>",
                           [("Set-Cookie", cookie)])
        elif path == "/c4/change-password":
            self.send_page("C4", "Password changed",
                           "<p>The old and the new password crossed the network in plain "
                           "text.</p>")
        elif path == "/c5/checkout":
            digits = "".join(ch for ch in form.get("card", "") if ch.isdigit())
            self.send_page("C5", "Order placed",
                           f"<p>Paid with the card ending {html.escape(digits[-4:])}. "
                           "A receipt goes to your e-mail.</p>")
        elif path.startswith("/c6/cards"):
            self.send_body(200, "C6 OK: card saved\n", "text/plain; charset=utf-8")
        elif path == "/c9/contact":
            self.send_page("C9", "Message sent",
                           "<p>Support will reply within one working day.</p>")
        elif path.startswith("/c10/edge/"):
            edge = path.rsplit("/", 1)[-1]
            self.send_body(200, f"C10 {edge}: received\n", "text/plain; charset=utf-8")
        else:
            self.send_body(404, "<h1>Not found</h1>")

    def log_message(self, fmt, *args):
        if case_for(self.path) is None:          # cases print their own lines
            print(f"[web] {self.address_string()} {fmt % args}")


def main():
    parser = argparse.ArgumentParser(description="Plain-HTTP demo shop for the sanitizer demo")
    parser.add_argument("--host", default="127.0.0.1",
                        help="address to listen on (default 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8080, help="port (default 8080)")
    arguments = parser.parse_args()
    sys.stdout.reconfigure(line_buffering=True)   # show lines at once, even in an IDE

    server = http.server.ThreadingHTTPServer((arguments.host, arguments.port), DemoHandler)
    print(f"[web] open http://{arguments.host}:{arguments.port}/ in the browser "
          f"(Ctrl+C to stop)")
    print(f"[web] Wireshark: capture on 'Loopback: lo', capture filter: tcp port "
          f"{arguments.port}, display filter: http")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[web] stopped")


if __name__ == "__main__":
    main()
