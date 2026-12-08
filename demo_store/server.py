#!/usr/bin/env python3
"""
server.py - "Circuit Bazaar", a realistic (fictional) online store for the live
            Wireshark + QNX sanitizer demo.
------------------------------------------------------------------------------
    python3 demo_store/server.py               # http://127.0.0.1:8081
    python3 demo_store/server.py --port 8082   # if 8081 is taken

A normal-looking shop: sign in (with "Keep me signed in"), cookie banner,
create account, forgot password, account page, change password, saved cards,
cart, checkout, support form, staff portal (Basic auth) and a developer API
page (Bearer token, legacy login link). Each action sends one kind of secret.

Plain HTTP, so Wireshark on "Loopback: lo" (capture filter: tcp port 8081)
reads everything. For every request this terminal prints the demo case
(C1..C11, same numbers as demo_web/) and what the QNX server should mask.

Demo logins:  shop     alice@example.com / Secret123
              staff    admin / Admin@123  (the browser's own password box)
All data is fake. Standard library only. See demo_store/README.md.
------------------------------------------------------------------------------
"""
import argparse
import base64
import html
import http.server
import os
import secrets
import sys
import threading
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
STORE = "Circuit Bazaar"
API_TOKEN = "eyJhbGciOiJIUzI1NiJ9.Y2lyY3VpdC1iYXphYXItZGVtbw.k3Y9fQx2"

PRODUCTS = {
    "sku-1001": ("Raspberry Pi 4 Model B, 4 GB", 5499, "Pi"),
    "sku-1002": ("Official 15 W USB-C power supply", 849, "PSU"),
    "sku-1003": ("32 GB microSD card, Class 10", 449, "SD"),
    "sku-1004": ("Cat6 Ethernet cable, 2 m", 199, "LAN"),
    "sku-1005": ("Aluminium case with fan", 999, "CASE"),
    "sku-1006": ("USB 3.0 card reader", 349, "USB"),
}

lock = threading.Lock()
users = {"alice@example.com": {"name": "Alice Kumar", "password": "Secret123",
                               "phone": "+91 98765 43210",
                               "address": "12 Lake View Road, Coimbatore 641112",
                               "cards": ["Visa ending 1111"], "orders": []}}
sessions = {}                   # session id -> {"email", "cart": {sku: qty}}
next_order = [100245]

# What the terminal prints for each page: (case, what it shows, QNX should mask)
CASES = {
    ("POST", "/login"):            ("C1", "sign in", "password and e-mail user name; Set-Cookie in the reply"),
    ("POST", "/register"):         ("C10", "create account", "password AND confirm_password, e-mail user name; phone kept"),
    ("POST", "/forgot"):           ("C1", "forgot password", "e-mail user name only"),
    ("POST", "/cookies"):          ("C2", "cookie banner", "Set-Cookie consent cookie in the reply"),
    ("GET", "/account"):           ("C2", "account page", "Cookie header; e-mail shown in the page; phone kept"),
    ("POST", "/account/password"): ("C4", "change password", "current_password, new_password, confirm_password (3)"),
    ("POST", "/account/cards"):    ("C6", "save a card", "card number except last 4 (any format); cvc"),
    ("POST", "/cart/add"):         ("C11", "add to cart", "nothing in the form (product id, quantity); Cookie header only"),
    ("POST", "/checkout"):         ("C5", "checkout", "card except last 4, cvv, e-mail user name; name, address, phone kept"),
    ("POST", "/support"):          ("C9", "support message", "e-mail and card inside the text; order number and phone kept"),
    ("GET", "/staff"):             ("C7", "staff portal", "Authorization: Basic header"),
    ("GET", "/api/v1/login"):      ("C3", "legacy app login link", "PWD= value in the URL (capital letters)"),
    ("GET", "/api/v1/orders"):     ("C8", "orders API", "Authorization: Bearer token"),
    ("GET", "/search"):            ("C11", "search", "nothing: words and numbers in a search are not secrets"),
    ("GET", "/track"):             ("C11", "track an order", "nothing: 6-digit order id and 10-digit phone are kept"),
    ("POST", "/logout"):           ("C2", "sign out", "Set-Cookie that deletes the session"),
}

# Developers page, "Sanitizer edge cases": each "Try it" button POSTs the body
# exactly as shown to /api/v1/edge/<name>. (label, name, title, body, QNX should)
BIG_BODY = "notes=" + "a" * 10000 + "&password=LateSecret9"
EDGE_CASES = [
    ("E1", "capital-keys", "Keys in capital letters",
     "Password=Tiger77&PASSWD=Tiger77&Pwd=Tiger77",
     "3 values masked: keys are matched without caring about capital letters"),
    ("E2", "stop-chars", "Where a value ends",
     "password=Mango42;theme=dark&pass=OpenUp&lang=en",
     "2 values masked; masking stops at ';' and '&', so theme=dark and lang=en stay"),
    ("E3", "empty-password", "Empty password field",
     "email=&password=&remember=yes",
     "nothing: password= has no value, so 0 fields"),
    ("E4", "word-password", "The word \"password\" in a sentence",
     "message=I+forgot+my+password+again",
     "nothing: without '=' it is just a word"),
    ("E5", "card-formats", "One card number written 4 ways",
     "a=4111111111111111&b=4111-1111-1111-1111&c=4111+1111+1111+1111&d=3782+822463+10005",
     "4 cards masked, last 4 digits kept (no gaps, dashes, form spaces '+', Amex 4-6-5)"),
    ("E6", "card-length", "Card length limits",
     "twelve=411111111111&thirteen=4222222222222&nineteen=6011000000000000004"
     "&twenty=60110000000000000041",
     "13 and 19 digits masked; 12 and 20 digits kept (cards have 13 to 19 digits)"),
    ("E7", "not-secrets", "Numbers that are not secrets",
     "order=100245&phone=%2B91+98765+43210&date=2026-10-17&ip=192.168.1.10&price=5499.00",
     "nothing: order id, phone (12 digits), date, IP address and price are kept"),
    ("E8", "email-variants", "Unusual e-mail addresses",
     "a=first.last%2Bpromo%40mail.example.co.in&b=ravi_s-99%40example.in",
     "2 user names masked (dots, +tag, _ and -); the domains are kept"),
    ("E9", "not-email", "Things that look like e-mails",
     "user=Admin@123&version=v1@2.0&note=meet+%40+5pm",
     "nothing: Admin@123, v1@2.0 and 'meet @ 5pm' have no real domain like .com"),
    ("E10", "many-in-one", "Many secrets in one packet",
     "email=alice%40example.com&password=Secret123&card=4111+1111+1111+1111&cvv=123",
     "4 fields masked: e-mail user name, password, card (last 4 kept), cvv"),
    ("E11", "big-request", "A packet bigger than 9216 bytes",
     "notes=aaaa... (10 000 letters) ...&password=LateSecret9",
     "client keeps the first 9216 bytes; the password at the end is cut off and never leaves"),
    ("E12", "json-body", "Known limit: a JSON body",
     '{"email": "alice@example.com", "password": "Secret123"}',
     "only the e-mail user name is masked; JSON \"password\": is NOT (the rule looks for password=)"),
    ("E13", "over-mask", "Known limit: a key inside another word",
     "direction=compass&compass=north",
     "'north' is masked because compass= ends in pass= (safe side: more hidden, nothing leaked)"),
]
EDGE_BY_NAME = {case[1]: case for case in EDGE_CASES}


def rupees(amount):
    return f"Rs {amount:,}"


def esc(text):
    return html.escape(str(text))


# ---------------------------------------------------------------- layout --
def layout(title, body, user=None, consent=True, cart_count=0):
    who = (f'<a href="/account">Hi, {esc(user["name"].split()[0])}</a>'
           f'<form method="post" action="/logout" class="inline"><button class="link">'
           f'Sign out</button></form>' if user else '<a href="/login">Sign in</a>'
           '<a href="/register">Create account</a>')
    banner = "" if consent else (
        '<div class="banner"><p>We use cookies to keep you signed in and to remember your '
        'cart.</p><form method="post" action="/cookies"><button name="choice" value="all">'
        'Accept all</button><button name="choice" value="necessary" class="ghost">'
        'Only necessary</button></form></div>')
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(title)} | {STORE}</title><link rel="stylesheet" href="/static/style.css"></head>
<body><header class="top"><a class="brand" href="/">{STORE}</a>
<form class="search" action="/search"><input name="q" placeholder="Search parts" aria-label="Search"></form>
<nav><a href="/cart">Cart ({cart_count})</a>{who}</nav></header>
<main>{body}</main>
<footer><a href="/support">Support</a><a href="/track">Track an order</a>
<a href="/developers">Developers</a><a href="/staff">Staff portal</a>
<span>{STORE} is a fictional store for a QNX project demo.</span></footer>
{banner}<script src="/static/app.js"></script></body></html>"""


def product_tile(sku):
    name, price, badge = PRODUCTS[sku]
    return (f'<article class="product"><div class="art">{badge}</div><h3>{esc(name)}</h3>'
            f'<p class="price">{rupees(price)}</p><form method="post" action="/cart/add">'
            f'<input type="hidden" name="product" value="{sku}"><label class="qty">Qty '
            f'<input name="qty" type="number" min="1" max="9" value="1"></label>'
            f'<button>Add to cart</button></form></article>')


class StoreHandler(http.server.BaseHTTPRequestHandler):
    server_version = "CircuitBazaar/1.0"

    # ------------------------------------------------------------ helpers --
    def cookies(self):
        jar = {}
        for part in self.headers.get("Cookie", "").split(";"):
            if "=" in part:
                key, value = part.strip().split("=", 1)
                jar[key] = value
        return jar

    def session(self):
        with lock:
            return sessions.get(self.cookies().get("session_id", ""))

    def user(self):
        current = self.session()
        return users.get(current["email"]) if current else None

    def cart_count(self):
        current = self.session()
        return sum(current["cart"].values()) if current else 0

    def page(self, title, body, status=200, headers=()):
        html_text = layout(title, body, self.user(), "consent" in self.cookies(),
                           self.cart_count())
        self.send(status, html_text.encode(), "text/html; charset=utf-8", headers)

    def send(self, status, data, content_type, headers=()):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def redirect(self, location, headers=()):
        self.send_response(303)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()

    def form(self):
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length).decode("utf-8", "replace")
        self.raw_body = raw
        return {key: values[0] for key, values in
                urllib.parse.parse_qs(raw, keep_blank_values=True).items()}

    def announce(self, path):
        info = CASES.get((self.command, path))
        edge = EDGE_BY_NAME.get(path[len("/api/v1/edge/"):]) \
            if path.startswith("/api/v1/edge/") else None
        if edge:
            info = (edge[0], f"edge case '{edge[1]}'", edge[4])
        if info is None:
            return
        case, name, expected = info
        print(f"\n[store] {case}  {name}: {self.command} {self.path}")
        for header in ("Cookie", "Authorization"):
            if header in self.headers:
                print(f"[store]   {header}: {self.headers[header]}")
        body = getattr(self, "raw_body", "")
        if body:
            shown = body if len(body) <= 160 else f"{body[:60]} ... {body[-40:]}  ({len(body)} bytes)"
            print(f"[store]   body: {shown}")
        print(f"[store]   QNX should{'' if edge else ' mask'}: {expected}")

    def need_login(self, path):
        if self.user() is None:
            self.redirect("/login?next=" + urllib.parse.quote(path))
            return True
        return False

    def start_session(self, email, remember):
        guest = self.session()                  # keep a cart filled before sign-in
        sid = secrets.token_hex(12)
        with lock:
            sessions[sid] = {"email": email, "cart": dict(guest["cart"]) if guest else {}}
        age = "; Max-Age=2592000" if remember else ""
        headers = [("Set-Cookie", f"session_id={sid}; HttpOnly; Path=/{age}")]
        if remember:
            headers.append(("Set-Cookie", f"remember_token={secrets.token_hex(16)}; "
                                          "HttpOnly; Path=/; Max-Age=2592000"))
        return headers

    # ---------------------------------------------------------------- GET --
    def do_GET(self):
        parts = urllib.parse.urlsplit(self.path)
        path, query = parts.path, dict(urllib.parse.parse_qsl(parts.query))
        self.raw_body = ""
        if path == "/favicon.ico":
            self.send(204, b"", "image/x-icon")
            return
        if path.startswith("/static/") and path[8:] in ("style.css", "app.js"):
            kind = "text/css" if path.endswith(".css") else "text/javascript"
            with open(os.path.join(HERE, "static", path[8:]), "rb") as static_file:
                self.send(200, static_file.read(), kind + "; charset=utf-8")
            return
        self.announce(path)
        handler = {
            "/": self.get_home, "/login": self.get_login, "/register": self.get_register,
            "/forgot": self.get_forgot, "/account": self.get_account,
            "/account/password": self.get_password, "/account/cards": self.get_cards,
            "/cart": self.get_cart, "/checkout": self.get_checkout,
            "/support": self.get_support, "/track": self.get_track,
            "/search": self.get_search, "/developers": self.get_developers,
            "/staff": self.get_staff, "/api/v1/login": self.get_api_login,
            "/api/v1/orders": self.get_api_orders,
        }.get(path)
        if handler is None and path.startswith("/order/"):
            handler = self.get_order
        if handler is None:
            self.page("Not found", "<h1>Page not found</h1>", status=404)
            return
        handler(path, query)

    def get_home(self, path, query):
        tiles = "".join(product_tile(sku) for sku in PRODUCTS)
        self.page("Home", '<section class="hero"><h1>Parts for your next build</h1>'
                  '<p>Raspberry Pi boards, power, storage and cables. '
                  'Free delivery over Rs 999.</p></section>'
                  f'<section class="grid">{tiles}</section>')

    def get_login(self, path, query, error=""):
        note = f'<p class="error">{esc(error)}</p>' if error else ""
        self.page("Sign in", f"""<section class="panel narrow"><h1>Sign in</h1>{note}
<form method="post" action="/login"><input type="hidden" name="next" value="{esc(query.get('next', '/account'))}">
<label>E-mail<input name="email" type="email" autocomplete="username" required></label>
<label>Password<input name="password" type="password" autocomplete="current-password" required></label>
<label class="check"><input type="checkbox" name="remember" value="yes"> Keep me signed in (saves a cookie for 30 days)</label>
<button>Sign in</button></form>
<p><a href="/forgot">Forgot password?</a> &middot; New here? <a href="/register">Create an account</a></p></section>""")

    def get_register(self, path, query, error=""):
        note = f'<p class="error">{esc(error)}</p>' if error else ""
        self.page("Create account", f"""<section class="panel narrow"><h1>Create your account</h1>{note}
<form method="post" action="/register">
<label>Full name<input name="name" required></label>
<label>E-mail<input name="email" type="email" required></label>
<label>Mobile number<input name="phone" type="tel"></label>
<label>Password<input name="password" type="password" required></label>
<label>Confirm password<input name="confirm_password" type="password" required></label>
<label class="check"><input type="checkbox" name="newsletter" value="yes"> Send me offers</label>
<button>Create account</button></form></section>""")

    def get_forgot(self, path, query):
        self.page("Forgot password", """<section class="panel narrow"><h1>Reset your password</h1>
<p>Enter your e-mail and we will send you a reset link.</p>
<form method="post" action="/forgot"><label>E-mail<input name="email" type="email" required></label>
<button>Send reset link</button></form></section>""")

    def get_account(self, path, query):
        if self.need_login(path):
            return
        user = self.user()
        orders = "".join(f"<tr><td>{number}</td><td>{esc(items)}</td><td>{rupees(total)}</td>"
                         f"<td>Packed</td></tr>" for number, items, total in user["orders"])
        orders = orders or '<tr><td colspan="4">No orders yet.</td></tr>'
        cards = "".join(f"<li>{esc(card)}</li>" for card in user["cards"])
        self.page("My account", f"""<h1>My account</h1><div class="two">
<section class="panel"><h2>Profile</h2><dl><dt>Name</dt><dd>{esc(user['name'])}</dd>
<dt>E-mail</dt><dd>{esc(self.session()['email'])}</dd><dt>Mobile</dt><dd>{esc(user['phone'])}</dd>
<dt>Address</dt><dd>{esc(user['address'])}</dd></dl>
<p><a class="button ghost" href="/account/password">Change password</a></p></section>
<section class="panel"><h2>Saved cards</h2><ul>{cards}</ul>
<p><a class="button ghost" href="/account/cards">Add a card</a></p></section></div>
<section class="panel"><h2>Your orders</h2><table><tr><th>Order</th><th>Items</th><th>Total</th><th>Status</th></tr>{orders}</table></section>""")

    def get_password(self, path, query, message=""):
        if self.need_login(path):
            return
        note = f'<p class="note">{esc(message)}</p>' if message else ""
        self.page("Change password", f"""<section class="panel narrow"><h1>Change password</h1>{note}
<form method="post" action="/account/password">
<label>Current password<input name="current_password" type="password" required></label>
<label>New password<input name="new_password" type="password" required></label>
<label>Confirm new password<input name="confirm_password" type="password" required></label>
<button>Update password</button></form></section>""")

    def get_cards(self, path, query, message=""):
        if self.need_login(path):
            return
        note = f'<p class="note">{esc(message)}</p>' if message else ""
        self.page("Add a card", f"""<section class="panel narrow"><h1>Add a card</h1>{note}
<form method="post" action="/account/cards">
<label>Name on card<input name="holder" required></label>
<label>Card number<input name="card_number" inputmode="numeric" placeholder="1234 5678 9012 3456" required></label>
<div class="row"><label>Expiry (MM/YY)<input name="expiry" placeholder="MM/YY"></label>
<label>CVC<input name="cvc" inputmode="numeric" maxlength="4"></label></div>
<button>Save card</button></form></section>""")

    def get_cart(self, path, query):
        current = self.session()
        cart = current["cart"] if current else {}
        rows, total = "", 0
        for sku, qty in cart.items():
            name, price, _ = PRODUCTS[sku]
            total += price * qty
            rows += f"<tr><td>{esc(name)}</td><td>{qty}</td><td>{rupees(price * qty)}</td></tr>"
        if not rows:
            self.page("Cart", '<section class="panel"><h1>Your cart is empty</h1>'
                      '<p><a href="/">Continue shopping</a></p></section>')
            return
        self.page("Cart", f"""<section class="panel"><h1>Your cart</h1><table>
<tr><th>Item</th><th>Qty</th><th>Price</th></tr>{rows}
<tr><th colspan="2">Total</th><th>{rupees(total)}</th></tr></table>
<p><a class="button" href="/checkout">Checkout</a></p></section>""")

    def get_checkout(self, path, query):
        if self.need_login(path):
            return
        user, current = self.user(), self.session()
        total = sum(PRODUCTS[sku][1] * qty for sku, qty in current["cart"].items())
        if total == 0:
            self.redirect("/cart")
            return
        self.page("Checkout", f"""<section class="panel narrow"><h1>Checkout</h1>
<p>Order total: <strong>{rupees(total)}</strong></p>
<form method="post" action="/checkout">
<label>Full name<input name="name" value="{esc(user['name'])}" required></label>
<label>E-mail for the receipt<input name="email" type="email" value="{esc(current['email'])}" required></label>
<label>Mobile<input name="phone" value="{esc(user['phone'])}"></label>
<label>Delivery address<input name="address" value="{esc(user['address'])}"></label>
<label>Card number<input name="card" inputmode="numeric" placeholder="1234 5678 9012 3456" required></label>
<div class="row"><label>Expiry (MM/YY)<input name="expiry" placeholder="MM/YY" required></label>
<label>CVV<input name="cvv" inputmode="numeric" maxlength="4" required></label></div>
<label class="check"><input type="checkbox" name="save_card" value="yes"> Save this card for next time</label>
<button>Pay {rupees(total)}</button></form></section>""")

    def get_order(self, path, query):
        if self.need_login(path):
            return
        number = path.rsplit("/", 1)[-1]
        self.page("Order placed", f"""<section class="panel narrow"><h1>Thank you!</h1>
<p>Order <strong>{esc(number)}</strong> is confirmed. A receipt was sent to {esc(self.session()['email'])}.</p>
<p><a href="/account">See your orders</a></p></section>""")

    def get_support(self, path, query, message=""):
        note = f'<p class="note">{esc(message)}</p>' if message else ""
        self.page("Support", f"""<section class="panel narrow"><h1>Contact support</h1>{note}
<form method="post" action="/support">
<label>Topic<select name="topic"><option>Payment problem</option><option>Delivery</option><option>Returns</option></select></label>
<label>Order number<input name="order" placeholder="e.g. 100245"></label>
<label>Message<textarea name="message" rows="5" required></textarea></label>
<button type="button" class="ghost" data-example>Use an example message</button>
<button>Send message</button></form></section>""")

    def get_track(self, path, query):
        result = ""
        if query.get("order"):
            result = (f'<p class="note">Order {esc(query["order"])}: packed, ships tomorrow. '
                      f'SMS updates go to {esc(query.get("phone", "your phone"))}.</p>')
        self.page("Track an order", f"""<section class="panel narrow"><h1>Track an order</h1>{result}
<form action="/track"><label>Order number<input name="order" value="100245"></label>
<label>Mobile number<input name="phone" value="9876543210"></label><button>Track</button></form></section>""")

    def get_search(self, path, query):
        words = query.get("q", "").lower().split()
        hits = [sku for sku, (name, _, _) in PRODUCTS.items()
                if words and all(word in name.lower() for word in words)]
        tiles = "".join(product_tile(sku) for sku in hits) or "<p>No products found.</p>"
        self.page("Search", f'<h1>Results for "{esc(query.get("q", ""))}"</h1>'
                  f'<section class="grid">{tiles}</section>')

    def get_developers(self, path, query):
        host = self.headers.get("Host", "127.0.0.1")
        self.page("Developers", f"""<h1>Developer API</h1>
<section class="panel"><h2>Orders API (v2)</h2><p>Send your API key in the Authorization header.</p>
<pre><code id="orders-call">curl -H "Authorization: Bearer {API_TOKEN}" http://{esc(host)}/api/v1/orders
</code></pre><button data-try="orders">Try it</button><pre class="reply" id="orders-reply"></pre></section>
<section class="panel"><h2>Legacy login (v1, old mobile app)</h2>
<p>Deprecated: the old app sends the password inside the link.</p>
<pre><code id="legacy-call">GET /api/v1/login?USER=bob&amp;PWD=hunter2
</code></pre><button data-try="legacy">Try it</button><pre class="reply" id="legacy-reply"></pre></section>
<h2>Sanitizer edge cases</h2>
<p>Each button sends the body shown as one POST to <code>/api/v1/edge/&lt;name&gt;</code>.
Your Cookie line goes with it and is masked too. The store terminal prints what QNX should do.</p>
<section class="grid edges">{self.edge_tiles()}</section>""")

    def edge_tiles(self):
        tiles = ""
        for label, name, title, body, expected in EDGE_CASES:
            kind = "application/json" if body.startswith("{") else "application/x-www-form-urlencoded"
            tiles += (f'<article class="panel edge"><h3>{label} &middot; {esc(title)}</h3>'
                      f'<pre><code id="edge-{name}-body">{esc(body)}</code></pre>'
                      f'<p class="expect"><strong>QNX should:</strong> {esc(expected)}</p>'
                      f'<p class="filter">Wireshark: <code>http.request.uri == "/api/v1/edge/{name}"</code></p>'
                      f'<button data-edge="{name}" data-type="{kind}">Try it</button>'
                      f'<pre class="reply" id="edge-{name}-reply"></pre></article>')
        return tiles

    def post_edge(self, name):
        if name not in EDGE_BY_NAME:
            self.send(404, b'{"error": "unknown edge case"}\n', "application/json")
            return
        size = len(self.raw_body.encode())
        self.send(200, f'{{"edge_case": "{name}", "received_bytes": {size}}}\n'.encode(),
                  "application/json")

    def get_staff(self, path, query):
        auth = self.headers.get("Authorization", "")
        try:
            user, password = base64.b64decode(auth[6:]).decode().split(":", 1)
        except (ValueError, UnicodeDecodeError):
            user, password = "", ""
        if not auth.startswith("Basic ") or (user, password) != ("admin", "Admin@123"):
            self.send(401, b"<h1>Staff sign-in required</h1>", "text/html",
                      [("WWW-Authenticate", f'Basic realm="{STORE} staff"')])
            return
        rows = "".join(f"<tr><td>{number}</td><td>{esc(items)}</td><td>{rupees(total)}</td></tr>"
                       for record in users.values() for number, items, total in record["orders"])
        self.page("Staff portal", f"""<h1>Staff portal</h1><section class="panel">
<p>Signed in as <strong>{esc(user)}</strong> with the browser's password box.</p>
<table><tr><th>Order</th><th>Items</th><th>Total</th></tr>{rows or '<tr><td colspan="3">No orders yet.</td></tr>'}</table></section>""")

    def get_api_login(self, path, query):
        user = query.get("USER", query.get("user", ""))
        self.send(200, f'{{"status": "ok", "user": "{esc(user)}"}}\n'.encode(), "application/json")

    def get_api_orders(self, path, query):
        if self.headers.get("Authorization", "") != f"Bearer {API_TOKEN}":
            self.send(401, b'{"error": "invalid API key"}\n', "application/json")
            return
        self.send(200, b'{"orders": [{"id": 100245, "status": "packed", "total": 5948}]}\n',
                  "application/json")

    # --------------------------------------------------------------- POST --
    def do_POST(self):
        path = urllib.parse.urlsplit(self.path).path
        data = self.form()
        self.announce(path)
        handler = {
            "/login": self.post_login, "/register": self.post_register,
            "/forgot": self.post_forgot, "/cookies": self.post_cookies,
            "/logout": self.post_logout, "/account/password": self.post_password,
            "/account/cards": self.post_cards, "/cart/add": self.post_cart,
            "/checkout": self.post_checkout, "/support": self.post_support,
        }.get(path)
        if handler is None and path.startswith("/api/v1/edge/"):
            self.post_edge(path[len("/api/v1/edge/"):])
            return
        if handler is None:
            self.page("Not found", "<h1>Page not found</h1>", status=404)
            return
        handler(data)

    def post_login(self, data):
        email = data.get("email", "").strip().lower()
        account = users.get(email)
        if account is None or account["password"] != data.get("password", ""):
            self.get_login("/login", {"next": data.get("next", "/account")},
                           error="Wrong e-mail or password.")
            return
        target = data.get("next", "/account")
        self.redirect(target if target.startswith("/") else "/account",
                      self.start_session(email, data.get("remember") == "yes"))

    def post_register(self, data):
        email = data.get("email", "").strip().lower()
        if data.get("password") != data.get("confirm_password"):
            self.get_register("/register", {}, error="The two passwords do not match.")
            return
        if not email or email in users:
            self.get_register("/register", {}, error="That e-mail already has an account.")
            return
        with lock:
            users[email] = {"name": data.get("name", "New customer"), "password": data["password"],
                            "phone": data.get("phone", ""), "address": "Not set yet",
                            "cards": [], "orders": []}
        self.redirect("/account", self.start_session(email, False))

    def post_forgot(self, data):
        self.page("Check your e-mail", '<section class="panel narrow"><h1>Check your e-mail</h1>'
                  '<p>If an account exists for that address, a reset link is on its way.</p></section>')

    def post_cookies(self, data):
        choice = "all" if data.get("choice") == "all" else "necessary"
        back = self.headers.get("Referer", "/")
        back = urllib.parse.urlsplit(back).path or "/"
        self.redirect(back, [("Set-Cookie", f"consent={choice}; Path=/; Max-Age=31536000")])

    def post_logout(self, data):
        with lock:
            sessions.pop(self.cookies().get("session_id", ""), None)
        self.redirect("/", [("Set-Cookie", "session_id=; Path=/; Max-Age=0"),
                            ("Set-Cookie", "remember_token=; Path=/; Max-Age=0")])

    def post_password(self, data):
        user = self.user()
        if user is None:
            self.redirect("/login?next=/account/password")
        elif data.get("current_password") != user["password"]:
            self.get_password("/account/password", {}, "Current password is wrong.")
        elif not data.get("new_password") or data["new_password"] != data.get("confirm_password"):
            self.get_password("/account/password", {}, "The new passwords do not match.")
        else:
            user["password"] = data["new_password"]
            self.get_password("/account/password", {}, "Password updated.")

    def post_cards(self, data):
        user = self.user()
        if user is None:
            self.redirect("/login?next=/account/cards")
            return
        digits = "".join(ch for ch in data.get("card_number", "") if ch.isdigit())
        if not 13 <= len(digits) <= 19:
            self.get_cards("/account/cards", {}, "Please enter a full card number.")
            return
        brand = {"3": "Amex", "4": "Visa", "5": "Mastercard"}.get(digits[0], "Card")
        user["cards"].append(f"{brand} ending {digits[-4:]}")
        self.redirect("/account")

    def post_cart(self, data):
        current = self.session()
        headers = []
        if current is None:                     # guests get a cart session too
            sid = secrets.token_hex(12)
            with lock:
                sessions[sid] = current = {"email": "", "cart": {}}
            headers.append(("Set-Cookie", f"session_id={sid}; HttpOnly; Path=/"))
        sku = data.get("product", "")
        if sku in PRODUCTS:
            qty = max(1, min(9, int(data.get("qty", "1") or 1)))
            current["cart"][sku] = current["cart"].get(sku, 0) + qty
        self.redirect("/cart", headers)

    def post_checkout(self, data):
        user, current = self.user(), self.session()
        if user is None:
            self.redirect("/login?next=/checkout")
            return
        items = ", ".join(f"{qty} x {PRODUCTS[sku][0]}" for sku, qty in current["cart"].items())
        total = sum(PRODUCTS[sku][1] * qty for sku, qty in current["cart"].items())
        with lock:
            number = next_order[0]
            next_order[0] += 1
        user["orders"].append((number, items, total))
        digits = "".join(ch for ch in data.get("card", "") if ch.isdigit())
        if data.get("save_card") == "yes" and len(digits) >= 13:
            user["cards"].append(f"Card ending {digits[-4:]}")
        current["cart"] = {}
        self.redirect(f"/order/{number}")

    def post_support(self, data):
        self.get_support("/support", {}, "Thanks, we will reply within one working day.")

    def log_message(self, fmt, *args):
        pass                                    # announce() prints the useful lines


def main():
    parser = argparse.ArgumentParser(description=f"{STORE}: demo store for the sanitizer demo")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8081)
    arguments = parser.parse_args()
    sys.stdout.reconfigure(line_buffering=True)
    server = http.server.ThreadingHTTPServer((arguments.host, arguments.port), StoreHandler)
    print(f"[store] {STORE} at http://{arguments.host}:{arguments.port}/  (Ctrl+C to stop)")
    print("[store] shop login alice@example.com / Secret123 · staff portal admin / Admin@123")
    print(f"[store] Wireshark: 'Loopback: lo', capture filter: tcp port {arguments.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[store] stopped")


if __name__ == "__main__":
    main()
