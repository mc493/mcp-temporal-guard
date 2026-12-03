# Security Policy

## Supported Versions

The latest state is actively maintained on the `main` branch:

| Version / Branch | Supported |
| :--------------- | :-------- |
| `main`           | Yes       |
| Older tags       | No        |

## Reporting a Vulnerability

To report a security vulnerability, fail-open policy bypass, path-jail traversal, temporal predicate evasion, or SQLite store flaw:

1. **Do NOT open a public GitHub issue.**
2. Submit a private report through **GitHub Private Vulnerability Reporting** (Security tab -> "Report a vulnerability").
3. Alternatively, email the maintainers directly at `nemospecialis@gmail.com`.

### Recommended Report Contents

- Clear description of the bypass or fail-open edge case and affected module.
- Minimal, reproducible Python test script using synthetic mock tools and temporary SQLite databases.
- Suggested remediation or regression test if available.

### Response Policy

- Receipt of reports is acknowledged within **48 hours**.
- Confirmed vulnerabilities receive a regression test and patch prior to public disclosure.
- Reporters are credited in release notes unless anonymity is requested.
