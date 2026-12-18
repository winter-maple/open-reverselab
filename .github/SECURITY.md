# Security Policy

## Scope & Authorized Use

`open-reverselab` is an open-source reverse-engineering lab, executable knowledge base, and MCP toolset designed strictly for **authorized security research, CTF training, defensive malware analysis, and educational reverse engineering**.

For public/private data boundaries in this repository, see [PUBLICATION.md](../PUBLICATION.md).

## Supported Versions

Security fixes are applied to the latest `2.x` release line on `main`:

| Version | Supported |
| --- | --- |
| `2.x` (`main`) | Yes |
| `< 2.0` | No |

## Reporting a Vulnerability

If you discover a security issue in `open-reverselab` itself (for example: path-boundary bypass, command injection, unsafe subprocess/redirect handling, NTFS junction traversal, or VitePress site XSS):

1. **Do not open a public Issue** with working exploit details.
2. Submit a private report via GitHub Security Advisories:
   <https://github.com/winter-maple/open-reverselab/security/advisories/new>
3. Include a minimal reproduction, affected file/tool path, and impact summary.

### Privacy Reminder

- Never attach proprietary binaries, live malware samples, real target domains/IPs, personal machine paths, or API keys/tokens to any public issue or pull request.
- Use synthetic fixtures and `example.com` / `127.0.0.1` placeholders instead.
