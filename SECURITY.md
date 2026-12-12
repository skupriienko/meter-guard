# Security Policy

## Reporting a Vulnerability

Please do not open public issues for security vulnerabilities.
Report privately via GitHub Security Advisories for this repository.

## Security Guarantees

- Zero third-party Python runtime dependencies (`dependencies = []`).
- Pure Safe Rust (`#![forbid(unsafe_code)]`) with explicit argv subprocess boundaries.
- Strict input validation and bounded execution timeouts.
