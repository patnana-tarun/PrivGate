# 🗝️ 03 · Every kind of secret

⬅️ [All examples](../README.md)

**In one line:** 12 packets, each with a different kind of secret (or a clean one), to show every rule of the sanitizer.

## 🤔 Why this example exists

To prove that each masking rule works, and that clean text and look-alike numbers are **left alone** (no false alarms).

## 📂 Files

| File | What it is |
| --- | --- |
| `secrets.pcap` | 12 made-up packets, listed below |
| `output_masked.pcap` | 413 frames, 549 fields masked (16 per pass) |
| `output_stripped.pcap` | 413 frames, headers zeroed |
| `laptop_run.txt` | The 3 layers of packet 10 |

## 📋 Packet by packet

| No. | Content | Masked |
| --- | --- | --- |
| 1 | DNS query for portal.example.com | nothing (clean) |
| 2 | Login form `username=alice&password=Secret123` | password value |
| 3 | Server reply with `Set-Cookie:` | cookie value |
| 4 | URL `?user=bob&pwd=hunter2` | pwd value |
| 5 | `Authorization: Basic …` + `Cookie: …` | 2 headers |
| 6 | `Authorization: Bearer <token>` | token |
| 7 | Change-password form `old_passwd=…&pass=…` | 2 values |
| 8 | Plain HTML page | nothing (clean) |
| 9 | UDP syslog: e-mail + card `4111 1111 1111 1111` | `***********@example.com`, `**** **** **** 1111` |
| 10 | Order page: 2 e-mails, card with dashes, 15-digit Amex | 4 fields, last 4 digits kept |
| 11 | Time-sync text with numbers that are **not** card numbers | nothing (no false alarm) |
| 12 | Sign-up form: e-mail + password | 2 fields |

## ▶️ Run it

```sh
build/test_pipeline examples/03_every_kind_of_secret/secrets.pcap 10 0  # laptop
./pkt_client /tmp/secrets.pcap 10 0                                       # on the Pi
```
Good packets to show: **2** (login), **5** (two headers), **10** (cards and e-mails).

## 🔍 What to look at (packet 10)

```
IN : Order 7781 confirmed for dave@example.org (copy to sales@example.com).
     Visa 5500-0000-0000-0004, backup Amex 378282246310005.
OUT: Order 7781 confirmed for ****@example.org (copy to *****@example.com).
     Visa ****-****-****-0004, backup Amex ***********0005.
```
The order number `7781` is kept: it is too short to be a card number.

## ✅ Expected result

```
[test] frames: 413  rejected: 0  masked fields: 549
```

---

➡️ **Next:** [04_broken_packets](../04_broken_packets/README.md)
