# common/: Code shared by every program

[Main README](../README.md) | Code tour: **common** → [pkt_server](../pkt_server/README.md) → [pkt_client](../pkt_client/README.md) → [pkt_monitor](../pkt_monitor/README.md)

**Why this folder exists:** the client and the server must agree on the exact message layout, and both need to read packet headers. Keeping that code in one place means it can never get out of step (requirement 5: a common header).

| File | What it does | Used by |
| --- | --- | --- |
| `pkt_common.h` | The **contract** between client and server: the server name, limits, message types, the frame descriptor, the pulse value, the reject reasons | client, server |
| `pkt_layers.c/.h` | Reads (parses) and prints the 3 layers, and **masks secrets** in the payload | client, server, tests |
| `pkt_stats.c/.h` | Creates, opens and locks the **shared-memory** statistics | server, client, monitor, tests |

None of these files use QNX-only calls, so they also compile with plain `gcc` for the laptop tests.

The streaming gateway's code lives here too (`pg_*`): `pg_rules*.c` (masking rules for MQTT / HTTP / JSON), `pg_policy.c` (the three policies), `pg_ml.c` + `pg_model_gen.c` (on-device model), `pg_lat.c` (latency), and `pg_can.c/.h`, the CAN sanitizer: record parsing (`LINKTYPE_CAN_SOCKETCAN`), ISO-TP / OBD-II / UDS and J1939 masking, per-id rules and the strict allow-list. See [docs/ARCHITECTURE.md](../docs/ARCHITECTURE.md) section 9.

---

## pkt_common.h, the contract

| Name | Value | Meaning |
| --- | --- | --- |
| `SERVER_NAME` | `"pkt_sanitizer"` | Name used by `name_attach` (server) and `name_open` (client) |
| `CONNECT_TIMEOUT_SEC` | `10` | How long the client keeps trying to find the server |
| `CONNECT_RETRY_INTERVAL_MS` | `500` | Pause between tries |
| `MIN_PAYLOAD_BYTES` | 64 KB | Smallest batch the server accepts (requirement 4) |
| `MAX_BATCH_BYTES` | 1 MB | Largest batch |
| `MAX_FRAMES` | 2,048 | Frames per batch (the reject list is a 2,048-bit mask) |
| `MAX_FRAME_BYTES` | 9,216 | Longer frames are cut to this size |
| `MSG_SUBMIT_FRAMES`, `MSG_FETCH_RESULT` | message types | "here is a job" / "give me the result" |
| `PULSE_CODE_JOB_DONE` | pulse code | The "done" pulse. Its 32-bit value = job id (high 16 bits) + reject count (low 16 bits) |
| `frame_status_t` | `FRAME_OK` + 7 reasons | `TOO_SHORT`, `NOT_IPV4`, `IP_HEADER`, `IP_CHECKSUM`, `IP_LENGTH`, `L4_UNSUPPORTED`, `L4_HEADER` |
| `frame_desc_t` | 32 bytes | One per frame: where it starts, its length, time; the server fills status, header length, payload length, masked count |

See the picture of these layouts in [docs/batch/01_concepts.md](../docs/batch/01_concepts.md#4-iov-sending-three-pieces-as-one-message).

## pkt_layers.c, read, print and mask

| Function | Job |
| --- | --- |
| `layer2_parse` / `layer3_parse` / `layer4_parse` | Check one layer and fill a `frame_layers_t`; return `FRAME_OK` or the reject reason. **They only read the frame** |
| `frame_parse_all` | All three in a row |
| `layer2_print` / `layer3_print` / `layer4_print` | Print a layer the way Wireshark's Packet Details does |
| `hex_dump`, `payload_print_text` | Print bytes as hex and as readable text |
| `payload_sanitize` | Find and mask the secrets; returns how many fields it masked |

Multi-byte fields are read **byte by byte** (network order). That avoids unaligned memory access, which the Pi's ARM CPU does not like.

**What `payload_sanitize` masks:** `password=` / `passwd=` / `pwd=` / `pass=` and `cvv=` / `cvc=` values (keys in any capitals; a value ends at `&`, `;`, `"`, a space or the line end), the values of `Authorization:`, `Cookie:` and `Set-Cookie:` headers, e-mail user names (also `%40` form; the domain must look like `.com`), and card numbers of 13–19 digits with spaces, dashes or `+` (last 4 kept). Each masked character becomes `*`, so lengths never change.

## pkt_stats.c, statistics in shared memory

| Function | Who calls it | Job |
| --- | --- | --- |
| `stats_create` | server | `shm_open(O_CREAT)` + `ftruncate` + `mmap`, and a mutex with `PTHREAD_PROCESS_SHARED` |
| `stats_destroy` | server | Unmap and remove the object |
| `stats_open` / `stats_close` | client, monitor | Map an existing object / unmap it |
| `stats_lock` / `stats_unlock` | everyone | Take / release the shared mutex |
| `stats_snapshot` | client, monitor | Copy all counters at once, under the mutex |

The object is `/pkt_sanitizer_stats`. On QNX you can see it as `/dev/shmem/pkt_sanitizer_stats`.

---

**Next:** [pkt_server/README.md](../pkt_server/README.md)
