# 🧩 10 · Edge cases (and 2 honest limits)

⬅️ [All examples](../README.md)

**In one line:** the 13 "edge case" buttons on the store's Developers page, each a tricky input for the sanitizer.

## 🤔 Why this example exists

Easy cases prove little. These test where a value ends, capital letters, empty values, look-alike e-mails, card lengths, a packet that is too big, and 2 **known limits** we chose to document instead of hide.

## 📂 Files

| File | What it is |
| --- | --- |
| `web_store_edges.pcap` | 225 real packets, recorded by `demo_store/simulate_visit.py --edge-cases` |
| `output_masked.pcap` | 304 frames, 92 fields masked |
| `output_stripped.pcap` | 304 frames, headers zeroed |
| `laptop_run.txt` | The 3 layers of packet 49 (E1) |

Every request also carries the browser's `Cookie` line, which is masked too (+1 field each).

## 📋 Case → packet

| Case | Body sent (fake) | What the server does | No. |
| --- | --- | --- | --- |
| E1 capital letters | `Password=Tiger77&PASSWD=Tiger77&Pwd=Tiger77` | 3 values masked (keys ignore capitals) | 49 |
| E2 where a value ends | `password=Mango42;theme=dark&pass=OpenUp&lang=en` | 2 masked; stops at `;` and `&` | 63 |
| E3 empty password | `email=&password=&remember=yes` | nothing to mask | 77 |
| E4 the word "password" | `message=I+forgot+my+password+again` | nothing (no `=`) | 91 |
| E5 one card, 4 ways | no gaps, dashes, `+`, Amex 4-6-5 | 4 cards masked, last 4 kept | 105 |
| E6 card length | 12, 13, 19 and 20 digits | 13 and 19 masked; 12 and 20 kept | 119 |
| E7 not secrets | order id, phone `+91 98765 43210`, date, IP, price | nothing | 133 |
| E8 unusual e-mails | `first.last+promo@mail.example.co.in`, `ravi_s-99@example.in` | 2 user names masked, domains kept | 147 |
| E9 look like e-mails | `Admin@123`, `v1@2.0`, `meet @ 5pm` | nothing (no `.com`-style domain) | 161 |
| E10 many in one packet | e-mail + password + card + cvv | 4 fields masked | 175 |
| E11 packet > 9,216 bytes | 10,000 letters, then `&password=LateSecret9` | client keeps the first 9,216 bytes; the password is cut off and never leaves | 189 |
| E12 ⚠️ **known limit**: JSON | `{"email": "alice@example.com", "password": "Secret123"}` | e-mail name masked, JSON password **not** masked | 203 |
| E13 ⚠️ **known limit**: over-masking | `direction=compass&compass=north` | `north` masked (`compass=` ends in `pass=`): errs on the safe side | 217 |

## ▶️ Run it

```sh
build/test_pipeline examples/10_store_edge_cases/web_store_edges.pcap 49 0  # laptop
./pkt_client /tmp/web_store_edges.pcap 49 0                                   # on the Pi
```

## 🔍 What to look at (packet 49)

| | Payload |
| --- | --- |
| 📥 Input | `Password=Tiger77&PASSWD=Tiger77&Pwd=Tiger77` |
| 📤 Output | `Password=*******&PASSWD=*******&Pwd=*******` |

The Developers page itself is bigger than 9,216 bytes, so the log starts with `[batch] 2 frame(s) larger than 9216 bytes: kept the first 9216 bytes of each` (that page and E11), and the masked file shows them cut short. That is the trimming rule working, not an error.

## ✅ Expected result

```
[test] frames: 304  rejected: 0  masked fields: 92
```

---

➡️ **Next:** back to the [main reading order](../../README.md#-read-in-this-order-beginners-start-here), or set up the laptop: [docs/02_laptop_setup.md](../../docs/02_laptop_setup.md)
