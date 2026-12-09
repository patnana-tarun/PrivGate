# Security policy

PrivGate's job is to keep personal data out of stored logs, so a value that gets past it is a security issue.

## Report privately

Use GitHub's **private vulnerability reporting**: the repository's **Security** tab → **Report a vulnerability**. Do not open a public issue for:

- a way to get a secret, VIN, GPS position, driver id or other personal value past the masking into a stored file;
- a way for the dashboard, the resource manager files or any other output to expose raw data;
- memory-safety bugs in the packet or CAN parsers (crafted frames are untrusted input).

Please include the input that triggers it (a small pcap or the frame bytes, with **fake** data only), the policy (`lenient`, `standard`, `strict`) and the version or commit. We aim to answer within 7 days.

A masking gap that involves no real data and is already in the known limits ([README](README.md#limits-and-whats-next), [results/redteam.md](results/redteam.md)) can be a normal issue.

## Scope and limits

PrivGate is a research and hackathon project, not a certified product. It is a passive tap: it cannot block traffic, and its masking reduces risk; it does not prove that a log contains no personal data. The dashboard has no authentication and is meant for an isolated bench network only.

## Supported versions

| Version | Supported |
| --- | --- |
| `main` | yes |
| `v1.0-hackathon` tag | fixes go to `main` |
