# 🛒 09 · A whole visit to the realistic store

⬅️ [All examples](../README.md)

**In one line:** one customer visit to the fake online store "Circuit Bazaar" (`demo_store/`): cookies, sign in, checkout, account, support, API, staff portal.

## 🤔 Why this example exists

The demo shop (example 08) is a test page. This one looks like a real website, so the secrets appear where they would in real life, mixed with normal traffic that must **not** be masked (search words, product ids, order numbers, phone numbers).

## 📂 Files

| File | What it is |
| --- | --- |
| `web_store.pcap` | 478 real packets, recorded by `demo_store/simulate_visit.py` (already over 64 KB, no repeats) |
| `output_masked.pcap` | 478 frames, 76 fields masked |
| `output_stripped.pcap` | 478 frames, headers zeroed |
| `laptop_run.txt` | The 3 layers of packet 158 (sign in) |

## 📋 Step → packet

| Where on the site | What you do | Masked | Kept | No. |
| --- | --- | --- | --- | --- |
| Cookie banner | Accept all | the `Set-Cookie` in the reply | | 54 |
| Search box | search `raspberry pi` | nothing | search words | 74 |
| Product | Add to cart | nothing | product id, quantity | 88 |
| Sign in | e-mail + password, "Keep me signed in" | password, e-mail name; both `Set-Cookie`s in the reply (160) | `remember=yes` | 158 |
| Checkout | card `4111 1111 1111 1111`, `12/28`, CVV `123` | card (last 4 kept), CVV, e-mail name | name, phone, address, expiry | 182 |
| My account | open it | `Cookie` header, e-mail on the page | phone, address | 204 |
| Change password | current, new, confirm | all 3 passwords | | 230 |
| Add a card | Amex `3782 822463 10005`, CVC | card in 4-6-5 groups, CVC | holder, expiry | 256 |
| Support | example message, Send | card and e-mail inside the text | order number, phone | 292 |
| Track an order | order `100245`, phone `9876543210` | nothing | order id, phone | 304 |
| Developers, Orders API | Try it | `Authorization: Bearer` token | | 328 |
| Developers, Legacy login | Try it | `PWD=` value, also in the next request's `Referer` (352) | `USER=` | 340 |
| Staff portal | browser box `admin` / `Admin@123` | `Authorization: Basic` | | 364 |
| Sign out | | `Set-Cookie`s that delete the session | | 378 |
| Create account | name, e-mail, mobile, password, confirm | `password=`, `confirm_password=`, e-mail name | name, mobile | 412 |
| Forgot password | e-mail | e-mail name | | 470 |

## ▶️ Run it

```sh
build/test_pipeline examples/09_store_visit/web_store.pcap 158 0  # laptop
./pkt_client /tmp/web_store.pcap 158 0                              # on the Pi
./pkt_client /tmp/web_store.pcap 158 all                            # on the Pi: also break 1 packet per reject reason
```

## 🔍 What to look at (packet 158)

| | Payload |
| --- | --- |
| 📥 Input | `next=%2Fcheckout&email=alice%40example.com&password=Secret123&remember=yes` |
| 📤 Output | `next=%2Fcheckout&email=*****%40example.com&password=*********&remember=yes` |

## ✅ Expected result

```
[test] frames: 478  rejected: 0  masked fields: 76
```

---

➡️ **Next:** [10_store_edge_cases](../10_store_edge_cases/README.md)
