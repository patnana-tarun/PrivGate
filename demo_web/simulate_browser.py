#!/usr/bin/env python3
"""
simulate_browser.py - click through every case of the demo shop, like a browser.
------------------------------------------------------------------------------
    python3 demo_web/server.py &                       # the site must be running
    dumpcap -i lo -P -f "tcp port 8080" -w tests/datasets/web_demo.pcap &
    python3 demo_web/simulate_browser.py               # then stop dumpcap

Used to record the backup capture tests/datasets/web_demo.pcap and to test the
site. Bodies are encoded exactly as a browser encodes a form (spaces as '+',
'@' as %40); the C6/C10 bodies are read from index.html, so they always match
the buttons. Standard library only.
------------------------------------------------------------------------------
"""
import argparse
import base64
import html
import http.client
import os
import re
import time
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
BROWSER_HEADERS = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) sanitizer-demo",
                   "Accept": "*/*"}


def request(host, port, method, path, body=None, headers=None):
    connection = http.client.HTTPConnection(host, port, timeout=5)
    all_headers = dict(BROWSER_HEADERS, **(headers or {}))
    if body is not None:
        all_headers["Content-Type"] = "application/x-www-form-urlencoded"
    connection.request(method, path, body=body, headers=all_headers)
    reply = connection.getresponse()
    reply.read()
    connection.close()
    print(f"{method:4} {path:40} -> {reply.status}")
    time.sleep(0.2)                       # keeps the cases apart in Wireshark
    return reply


def form(fields):
    return urllib.parse.urlencode(fields)     # '+' for spaces, %40 for '@'


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    arguments = parser.parse_args()
    go = lambda *args, **kwargs: request(arguments.host, arguments.port, *args, **kwargs)

    with open(os.path.join(HERE, "index.html"), encoding="utf-8") as page:
        buttons = re.findall(r'data-post="([^"]+)" data-body="([^"]+)"', page.read())
    button_bodies = {path: html.unescape(body) for path, body in buttons}

    for path in ("/", "/static/style.css", "/static/app.js", "/favicon.ico"):
        go("GET", path)

    reply = go("POST", "/c1/login", form({"email": "alice@example.com",
                                          "password": "Secret123"}))
    cookie = reply.getheader("Set-Cookie", "").split(";", 1)[0]
    go("GET", "/c2/account", headers={"Cookie": cookie})
    go("GET", "/c3/api/login?user=bob&pwd=hunter2")
    go("POST", "/c4/change-password", form({"old_passwd": "Winter2025",
                                            "pass": "Summer2026!"}))
    go("POST", "/c5/checkout", form({"name": "Alice Kumar",
                                     "email": "alice.kumar@example.com",
                                     "card": "4111 1111 1111 1111", "expiry": "12/28"}))
    for path, body in button_bodies.items():
        if path.startswith("/c6/"):
            go("POST", path, body)
    go("GET", "/c7/admin")                                  # 401: browser asks
    basic = base64.b64encode(b"admin:Admin@123").decode()
    go("GET", "/c7/admin", headers={"Authorization": f"Basic {basic}"})
    go("GET", "/c8/api/orders", headers={
        "Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.ZmFrZS1kZW1vLXRva2Vu.c2lnbmF0dXJl"})
    go("POST", "/c9/contact", form({"message": "Hi, order 7781 failed. Reach me at "
                                    "priya.n@example.com or +91 98765 43210. I paid with "
                                    "4111 1111 1111 1111."}))
    for path, body in button_bodies.items():
        if path.startswith("/c10/"):
            go("POST", path, body)
    go("GET", "/c11/catalog")


if __name__ == "__main__":
    main()
