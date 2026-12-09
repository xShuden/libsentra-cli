# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities privately to **security@libsentra.com** with reproduction steps and affected versions. Do not open public GitHub issues for undisclosed vulnerabilities.

## Scope Notes

- `libsentra-cli` is a zero-dependency pure Go client communicating exclusively over HTTPS with `https://libsentra.com/api/v1/*` (HTTP is permitted only for loopback test endpoints such as `localhost` or `127.0.0.1`).
- API keys (`LIBSENTRA_API_KEY`) are passed only via the `Authorization: Bearer` header and are never written to stdout, logs, or error output.
