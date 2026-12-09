# Contributing to PrivGate

Thanks for helping. PrivGate masks personal data in vehicle test-bench logs (Ethernet and CAN bus) on QNX 8.0 and Linux, so a change is only done when it is tested and cannot leak.

## Build and test (Linux laptop, no QNX needed)

```sh
make host              # build/host/privgw, privgw-sup, privgw-web, tools
make host-test         # every unit, stream, CAN and end-to-end test
make sanitize-test     # the same under AddressSanitizer + UndefinedBehaviorSanitizer
make tsan-test         # threaded tests under ThreadSanitizer
```

All three must pass before a pull request is merged; CI runs them on every push. The QNX build (`make` with `qcc` from the QNX SDP 8.0) is checked on a Raspberry Pi; say in the pull request if you could not build for QNX.

## Rules for changes

- **Fail closed.** If code cannot inspect something, it wipes it. Never pass unknown data through.
- **Same length, in place.** Masks keep frame and field lengths, so pcaps stay valid in Wireshark.
- **Every leak becomes a test.** A fix to the rules engine (`common/pg_rules*.c`) needs a case in `tests/test_rules.c`; a CAN fix needs one in `tests/test_can.c`; a new protocol needs canaries in a dataset and a `tools/check_leaks.py` run.
- **No raw data outside `privgw`.** Dashboards, files and the resource manager only ever see masked data.
- **Real numbers only** in `docs/VALIDATION.md` and `results/`: measured, with the setup written down.
- **Fake data only.** No real personal data, no real VIN maker codes (use invented ones such as `ZQX`), no strings that match real provider secret formats (see [docs/INTERFACES.md](docs/INTERFACES.md), "Rules for test data").
- C: C99/gnu11, `-Wall -Wextra` clean, no allocation per packet in the pipeline, thread priorities at most 63.
- Scripts and sources use LF line endings (`.gitattributes`); QNX `sh` fails on CRLF.

## Where things live

| Change | Look at |
| --- | --- |
| Masking rules (MQTT, HTTP, JSON) | `common/pg_rules*.c`, `tests/test_rules.c` |
| CAN masking (ISO-TP, UDS, OBD-II, J1939) | `common/pg_can.c`, `tests/test_can.c` |
| Capture backends | `pkt_gateway/src/capture_*.c` |
| Pipeline, ring, writer | `pkt_gateway/src/gw_pipeline.c`, `pcap_roll.c` |
| Dashboard | `privgw_web/` |
| Interfaces between programs | [docs/INTERFACES.md](docs/INTERFACES.md): change it together with every program that uses it |

## Pull requests

Describe what changed and why, which tests you ran (paste the last lines of `make host-test`), and whether QNX was built. Keep one topic per pull request.

## Reporting a privacy leak or vulnerability

Do not open a public issue for a leak of real data or a security problem: see [SECURITY.md](SECURITY.md).

By contributing you agree that your contribution is licensed under the [MIT licence](LICENSE) and that you follow the [code of conduct](CODE_OF_CONDUCT.md).
