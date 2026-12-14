# privgw-web: the PrivGate dashboard

`privgw-web` is a small HTTP/1.1 server (one C file, no libraries) that runs on
the Pi next to the gateway and shows, live, what PrivGate is doing:

- **Leak check.** The band at the top. For every message that appears on both
  sides, each personal value the simulator planted is looked up in the stored
  copy at the same offset, character by character, with the rules of
  `tools/check_leaks.py`: a letter or digit (other than `0`) that survives
  outside the part the policy may keep is a leak. It reads "0 of 836 personal
  values from the last 203 messages compared reached the stored copy", and
  counts apart the values that only a stricter policy has to mask. Each
  stored copy is judged by the policy it was masked under (`policy` in every
  `recent` item), so switching to a stricter policy does not flag the copies
  stored just before the switch; with an older gateway that does not send it,
  the page clears its history on a policy change instead. Without canaries in
  `/raw` it falls back to searching for the highlighted values verbatim.
- **The tape.** One row per message: on the left as the bench sent it, on the
  right as PrivGate stored it. The left side is fetched *by the browser* from
  the simulator on the laptop (`GET /raw`), with every personal or secret value
  in highlighter yellow. The right side is `/dev/privgw/recent`, with every
  masked span (`***`) drawn as a solid bar and GPS digits that were zeroed
  drawn hatched. Masks keep the value's length, so in the monospace font each
  bar is exactly as wide as the value it replaces. The dark strip between the
  two sides shows how many values were masked in that message.
- **Pairing.** The gateway's `recent` list holds only the last 20 frames, so
  the page keeps its own history of both sides (400 messages). A sent and a
  stored message are a pair when `dst`, `src` and `len` agree and the texts are
  equal except where the stored copy has `*`, or `0` over a digit. Masked
  messages of the same shape look alike, so pairs are chosen closest in time
  first, after taking out the clock offset between laptop and Pi (the median
  of messages with only one candidate); a pair more than 2 s off that offset is
  refused. Stored frames with no partner (replies, the dashboard's own
  traffic on a loopback test) are hidden and counted; "Show all stored
  frames" lists them.
- Header: gateway live / stalled / down, uptime, restart count. A restart by
  `privgw-sup` shows a notice for 8 s and flashes the restart counts.
- Policy buttons (lenient / standard / strict) that `POST /api/policy`, with
  a one-line description of what the selected policy masks.
- Instruments: traffic (packets, rate, MB, drops bpf + ring, rejected frames,
  restarts, files written); masks by type; model catches (key name, length,
  score, masked or flagged, **never the value**); latency p50 / p99 / max
  (µs), a 2-minute p99 sparkline, model time per token p50 / p99 (ns) and the
  model name.

The page polls `/api/stats` and `/api/recent` every 500 ms and `/raw` every
second. Errors never break it: it keeps the last data, dims it and says why
("Gateway down", "Gateway stalled", "Simulator not reachable"). No external
fonts, scripts or CDNs are used (the bench network is offline): the two
typefaces, Archivo and Fragment Mono (SIL Open Font License 1.1, licence
texts next to them), are served from `www/fonts/`. Light and dark
themes follow the OS; add `?theme=dark` or `?theme=light` to force one (for
the video).

## Command line

```text
privgw-web [-p 8088] [-b 0.0.0.0] [--dev DIR] [--www DIR]
           [--raw-url http://10.0.0.2:8090/raw] [--prio 10] [-v]
```

| Option | Default | Meaning |
| --- | --- | --- |
| `-p PORT` | `8088` | TCP port |
| `-b ADDR` | `0.0.0.0` | bind address; on the bench use `10.0.0.1` (see Security) |
| `--dev DIR` | `/dev/privgw` (QNX), `/tmp/privgw` (Linux) | gateway files `stats`, `recent`, `policy` |
| `--www DIR` | `www/` next to the binary, then `./privgw_web/www` | dashboard files |
| `--raw-url URL` | `http://10.0.0.2:8090/raw` | simulator raw view the page fetches |
| `--prio P` | `10` | SCHED_RR priority 1..63 (0 = leave as is); below the gateway's 21/20/12 |
| `-v` | off | log every request |

If the system refuses the real-time priority (Linux without root) it prints a
warning and runs with normal scheduling.

## Routes

| Route | Answer |
| --- | --- |
| `GET /` and static files | `www/index.html`, `app.js`, `style.css`, `favicon.svg`, `fonts/*.woff2` |
| `GET /api/stats` | fresh contents of `DEV/stats` (≤ 64 KB) |
| `GET /api/recent` | fresh contents of `DEV/recent` (≤ 64 KB) |
| `GET /api/config` | `{"raw_url":"…","dev":"…"}` |
| `GET /api/policy` | `{"policy":"standard"}` |
| `POST /api/policy` | body `strict`, or `{"policy":"strict"}` → `{"policy":"strict"}` |

Errors are JSON `{"error":"…"}`: `503` if the gateway files are missing
(`gateway not running`), `400` for an unknown policy name, `403` for a
cross-site POST or a policy file only root may write, `502` for a stats file
that is too large or not JSON, `404/405/413/414/431/501` for bad requests.
Every `/api` answer has `Cache-Control: no-store`.

```sh
curl http://10.0.0.1:8088/api/stats
curl -d strict http://10.0.0.1:8088/api/policy
```

## Run it on the Pi (QNX 8.0)

```sh
make                                   # on the laptop: build/privgw-web (aarch64le)
scp build/privgw-web root@10.0.0.1:/data/privgw/
scp -r privgw_web/www root@10.0.0.1:/data/privgw/www    # www/ next to the binary
# on the Pi, with privgw-sup / privgw already running:
/data/privgw/privgw-web -b 10.0.0.1 --raw-url http://10.0.0.2:8090/raw &
```

Open `http://10.0.0.1:8088/` from the laptop. It runs as root on the Pi so the
policy buttons can write the root-only `/dev/privgw/policy` (NFR-5); run as
another user and the buttons answer 403 while everything else works.

## Run it on Linux without the gateway (UI mock)

`mock_state.py` writes **fake** `stats`, `recent` and `policy` files every
250 ms and serves a fake `/raw` with CORS. The page then shows a striped
"UI MOCK" banner: these numbers are not results.

```sh
make build/host/privgw-web
python3 privgw_web/mock_state.py --dir /tmp/privgw --raw-port 8090 --restart-every 30 &
build/host/privgw-web -b 127.0.0.1 --dev /tmp/privgw --raw-url http://127.0.0.1:8090/raw
# open http://127.0.0.1:8088/
```

The mock reacts to policy changes (strict masks VINs and GPS fully, lenient only
flags AI catches), and `--restart-every N` fakes a supervisor restart. `--can`
makes it look like `privgw --can` (`"link":"can"`): the **CAN bus** card
(ids seen, ISO-TP diagnostics, J1939, wiped frames, bytes masked) takes the
model card's place and the tape shows stored CAN frames as hex. On the Pi the
CAN gateway has its own instance: `privgw-web -p 8089 --dev /dev/privgw_can`
(started by `tools/pi/can_up.sh`). With the
real gateway on Linux, use `privgw --state-dir /tmp/privgw` instead of the mock.

## Simulator `/raw` format

The raw panel accepts a JSON array or `{"items":[…]}`, items like the
`recent` ones: `{"t","proto","src","dst","len","text"}`. Two optional lists:

- `"canaries":[{"type","start","secret","keep","policy_min"}]`: each planted
  value, its offset in `text`, the `[from, to)` ranges inside it that a policy
  may keep (GPS degrees and kept decimals, card last 4) and the
  lowest policy that must mask it. `tools/vehicle_sim.py` sends these; the
  leak check uses them.
- `"secrets":["…"]`: exact sensitive substrings in `text` to highlight.

Without either, the page highlights values under common keys (password,
token, vin, lat/lon, email, Bearer …) and checks those verbatim.

## Security notes

- **Bench network only.** Bind to the bench address (`-b 10.0.0.1`) so the
  dashboard is not reachable from other networks; there is no login.
- **No raw data is ever served.** The server opens exactly three files in
  `DEV`: `stats`, `recent` and `policy`, by fixed names. It never opens
  `DEV/clean`. Raw messages appear only because the *browser* fetches them
  from the laptop simulator; they never pass through the Pi.
- **Policy writes are validated first.** Only `lenient`, `standard` and
  `strict` are written; anything else is a 400 and the file is untouched. The
  file must already exist (it is never created). A POST with a foreign
  `Origin` header is refused (403), so another web page cannot switch it.
- **Static files are confined to `www/`.** Paths are percent-decoded, limited to
  `[A-Za-z0-9._-/]`, `..` and dot-files are refused, and the `realpath()` of the
  file must lie inside `www/`, so symlinks cannot escape.
- **Bounded and non-blocking.** One thread with `poll()`: 64 connections, 8 KB
  headers, 1 KB bodies, 64 KB gateway files, 5 s to send a request, 10 s idle
  keep-alive. A slow client cannot stall the others. `SIGPIPE` is ignored.
- Responses carry `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`
  and a Content-Security-Policy that allows only the page's own scripts and
  styles. All data is inserted into the page as text, never as HTML.

## Tests

```sh
make host-test-web          # or: WEB_BIN=build/host/privgw-web sh tests/test_web.sh
```

`tests/test_web.sh` checks every route, policy validation and the Origin check,
path traversal, symlink escape, oversized and malformed requests, a stalled
client, keep-alive, a connection flood, a missing gateway folder, bad options,
and the mock end to end. It prints `ALL CHECKS PASSED`.
