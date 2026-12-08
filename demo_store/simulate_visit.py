#!/usr/bin/env python3
"""
simulate_visit.py - one realistic customer visit to the Circuit Bazaar store.
------------------------------------------------------------------------------
    python3 demo_store/server.py &
    dumpcap -i lo -P -f "tcp port 8081" -w tests/datasets/web_store.pcap &
    python3 demo_store/simulate_visit.py          # then stop dumpcap

Accept cookies, search, add to cart, sign in with "Keep me signed in", pay
with a card, open the account, change the password, save an Amex card, write
to support, track an order, use the developer API, open the staff portal,
sign out, create a new account and ask for a password reset.
With --edge-cases it only presses the 13 edge-case buttons on /developers
(backup capture: tests/datasets/web_store_edges.pcap). Redirects are
followed one by one, cookies are kept like a browser keeps them, and forms
are encoded like a browser encodes them. Used to record the backup capture
and to test the store. Standard library only.
------------------------------------------------------------------------------
"""
import argparse
import base64
import http.client
import time
import urllib.parse

from server import BIG_BODY, EDGE_CASES        # the same bodies the buttons send

TOKEN = "eyJhbGciOiJIUzI1NiJ9.Y2lyY3VpdC1iYXphYXItZGVtbw.k3Y9fQx2"


class Browser:
    def __init__(self, host, port):
        self.host, self.port, self.jar, self.last = host, port, {}, "/"

    def go(self, method, path, fields=None, headers=None, raw=None):
        """One request; follows a 303 with a GET, like a browser. raw = a
        body sent exactly as given (the developer page's edge cases)."""
        body = urllib.parse.urlencode(fields) if fields is not None else raw
        all_headers = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) store-demo",
                       "Accept": "text/html,*/*", "Referer": f"http://{self.host}:{self.port}{self.last}"}
        if self.jar:
            all_headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.jar.items())
        if body is not None:
            all_headers["Content-Type"] = "application/x-www-form-urlencoded"
        all_headers.update(headers or {})
        connection = http.client.HTTPConnection(self.host, self.port, timeout=5)
        connection.request(method, path, body=body, headers=all_headers)
        reply = connection.getresponse()
        reply.read()
        connection.close()
        for header, value in reply.getheaders():
            if header.lower() == "set-cookie":
                name, rest = value.split("=", 1)
                cookie_value = rest.split(";", 1)[0]
                if "Max-Age=0" in value:
                    self.jar.pop(name, None)
                else:
                    self.jar[name] = cookie_value
        print(f"{method:4} {path:44} -> {reply.status}")
        time.sleep(0.15)
        if method == "GET" and not path.startswith(("/static/", "/favicon")):
            self.last = path                    # the page a browser shows
        location = reply.getheader("Location")
        if reply.status == 303 and location:
            return self.go("GET", location)
        return reply


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8081)
    parser.add_argument("--edge-cases", action="store_true",
                        help="only press the 13 edge-case buttons on /developers")
    arguments = parser.parse_args()
    browser = Browser(arguments.host, arguments.port)
    go = browser.go

    if arguments.edge_cases:
        go("POST", "/cookies", {"choice": "all"})
        go("GET", "/developers")
        for _, name, _, body, _ in EDGE_CASES:
            body = BIG_BODY if name == "big-request" else body
            kind = "application/json" if body.startswith("{") else None
            go("POST", f"/api/v1/edge/{name}", raw=body,
               headers={"Content-Type": kind} if kind else None)
        return

    for path in ("/", "/static/style.css", "/static/app.js", "/favicon.ico"):
        go("GET", path)
    go("POST", "/cookies", {"choice": "all"})
    go("GET", "/search?q=raspberry+pi")
    go("POST", "/cart/add", {"product": "sku-1001", "qty": "1"})
    go("POST", "/cart/add", {"product": "sku-1003", "qty": "2"})
    go("GET", "/checkout")                                   # -> sign-in page
    go("POST", "/login", {"next": "/checkout", "email": "alice@example.com",
                          "password": "Secret123", "remember": "yes"})
    go("POST", "/checkout", {"name": "Alice Kumar", "email": "alice@example.com",
                             "phone": "+91 98765 43210",
                             "address": "12 Lake View Road, Coimbatore 641112",
                             "card": "4111 1111 1111 1111", "expiry": "12/28",
                             "cvv": "123", "save_card": "yes"})
    go("GET", "/account")
    go("GET", "/account/password")
    go("POST", "/account/password", {"current_password": "Secret123",
                                      "new_password": "Summer2026!",
                                      "confirm_password": "Summer2026!"})
    go("GET", "/account/cards")
    go("POST", "/account/cards", {"holder": "Alice Kumar", "card_number": "3782 822463 10005",
                                  "expiry": "09/29", "cvc": "4321"})
    go("GET", "/support")
    go("POST", "/support", {"topic": "Payment problem", "order": "100245", "message":
                            "Hi, my payment for order 100245 failed but my card "
                            "4111 1111 1111 1111 was charged twice. Please reply to "
                            "priya.n@example.com or call +91 98765 43210."})
    go("GET", "/track?order=100245&phone=9876543210")
    go("GET", "/developers")
    go("GET", "/api/v1/orders", headers={"Authorization": f"Bearer {TOKEN}"})
    go("GET", "/api/v1/login?USER=bob&PWD=hunter2")
    go("GET", "/staff")                                      # 401: browser asks
    basic = base64.b64encode(b"admin:Admin@123").decode()
    go("GET", "/staff", headers={"Authorization": f"Basic {basic}"})
    go("POST", "/logout", {})
    go("GET", "/register")
    go("POST", "/register", {"name": "Ravi Shankar", "email": "ravi.s@example.in",
                             "phone": "+91 90000 12345", "password": "Ravi@2026",
                             "confirm_password": "Ravi@2026", "newsletter": "yes"})
    go("POST", "/logout", {})
    go("GET", "/forgot")
    go("POST", "/forgot", {"email": "alice@example.com"})


if __name__ == "__main__":
    main()
