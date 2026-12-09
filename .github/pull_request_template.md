## What and why

<!-- One topic per pull request. -->

## Tests

- [ ] `make host-test` passes (paste the last line)
- [ ] `make sanitize-test` and `make tsan-test` pass
- [ ] A masking change has a new case in `tests/test_rules.c` or `tests/test_can.c`
- [ ] Built for QNX with `qcc` (or: not built, because …)

## Privacy checklist

- [ ] Unknown or uninspectable data is wiped, not passed through (fail closed)
- [ ] No raw data reaches files, the dashboard or `/dev/privgw/*`
- [ ] Test data is fake (invented VIN maker codes, no real credentials)
- [ ] `docs/INTERFACES.md` updated if a flag, file or JSON format changed
