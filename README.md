# MITM Transparent Proxy

A transparent HTTP/HTTPS proxy that logs requests and responses to individual JSON files. Written in Go, works as a system-level man-in-the-middle proxy - no application configuration needed.

## Features

- **Transparent interception** - All HTTP/HTTPS traffic automatically goes through the proxy
- **HTTPS support** - Dynamically generates trusted certificates for any host
- **Header filtering** - Include/exclude requests based on header patterns (regex)
- **Individual logs** - Each request/response pair saved as separate JSON files
- **Passthrough** - Non-matching requests are forwarded without logging
- **Two modes** - Normal proxy mode (explicit configuration) and transparent mode (iptables interception)

## Building

```bash
go build -o mitm-proxy
```

Or install directly:

```bash
go install github.com/kslamph/mitm-proxy@latest
```

## Quick Start

```bash
# 1. Build the binary
go build -o mitm-proxy

# 2. Install the CA certificate (one-time setup)
sudo ./mitm-proxy --install-cert

# 3. Run in normal proxy mode
sudo ./mitm-proxy -normal

# 4. Or run in transparent proxy mode (intercepts all traffic)
sudo ./mitm-proxy -transparent

# 5. Stop (Ctrl+C automatically cleans up)
```

## Usage

### Certificate Management

#### Install Certificate

Generates a CA certificate and installs it to the system trust store. Required for HTTPS interception.

```bash
sudo mitm-proxy --install-cert
```

**What happens:**
- Generates a 4096-bit RSA CA certificate
- Saves to `/usr/local/share/ca-certificates/mitm-proxy-ca.crt`
- Saves private key to `/etc/ssl/private/mitm-proxy-ca.key`
- Runs `update-ca-certificates` to add to system trust store

**After installation:** All applications will trust certificates signed by this CA.

#### Uninstall Certificate

Removes the CA certificate from the system.

```bash
sudo mitm-proxy --uninstall-cert
```

**What happens:**
- Removes certificate from system trust store
- Runs `update-ca-certificates` to refresh
- Removes CA certificate and private key files

### Running the Proxy

**Note:** You must specify a mode: `-normal` or `-transparent`.

#### Normal Proxy Mode

Applications must be explicitly configured to use the proxy.

```bash
sudo mitm-proxy -normal
```

Use with curl:
```bash
curl -x http://127.0.0.1:8080 http://example.com
curl -x http://127.0.0.1:8080 -k https://example.com
```

#### Transparent Proxy Mode

Intercepts all HTTP/HTTPS traffic via iptables. No application configuration needed.

```bash
sudo mitm-proxy -transparent
```

#### Filter by Header

Only log requests matching a header pattern:

```bash
# Log only requests with User-Agent containing "curl"
sudo mitm-proxy -normal -f "User-Agent:curl"

# Log only requests with specific API key
sudo mitm-proxy -normal -f "X-API-Key:.*"

# Multiple filters (OR logic)
sudo mitm-proxy -normal -f "User-Agent:curl,X-API-Key:.*"
```

#### Exclude by Header

Exclude certain requests from logging:

```bash
# Exclude localhost requests
sudo mitm-proxy -transparent -e "Host:localhost"

# Exclude multiple patterns
sudo mitm-proxy -transparent -e "Host:localhost,User-Agent:health-check"
```

#### Custom Output Directory

```bash
sudo mitm-proxy -normal -o ~/my-logs
```

#### Custom Ports

```bash
sudo mitm-proxy -normal -port 9090 -https-port 9443
```

#### Debug Logging

```bash
sudo mitm-proxy -normal -debug
```

Shows SNI hostnames, certificate details, and URLs being processed.

### Cleanup

#### Clean iptables Rules

Removes the iptables NAT rules:

```bash
sudo mitm-proxy -cleanup
```

**Note:** The proxy automatically cleans up rules when stopped with Ctrl+C.

## How Transparent Proxy Works

### Setup Flow

When you run `sudo mitm-proxy -transparent`:

```
┌─────────────────────────────────────────────────────────────────┐
│ 1. Proxy starts listening on ports 8080 (HTTP) and 8443 (HTTPS)│
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│ 2. iptables NAT rules are set up:                               │
│    - All outgoing TCP port 80 → redirect to 8080                 │
│    - All outgoing TCP port 443 → redirect to 8443                │
│    - Proxy's own traffic is excluded to prevent loops           │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│ 3. Applications make HTTP/HTTPS requests normally              │
│    (no proxy configuration needed!)                              │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│ 4. iptables intercepts and redirects connections to proxy       │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│ 5. Proxy uses SO_ORIGINAL_DST to get the real destination       │
│    - For HTTP: Parses Host header or URL                        │
│    - For HTTPS: Uses SNI from TLS handshake                     │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│ 6. Proxy connects to real server and forwards the request      │
│    - HTTPS: Generates on-the-fly cert signed by our CA          │
│    - Logs req.json and resp.json if filters match              │
│    - Returns response to client                                 │
└─────────────────────────────────────────────────────────────────┘
```

### iptables Rules

The proxy sets up these iptables NAT rules in transparent mode:

```bash
# Enable IP forwarding
sysctl -w net.ipv4.ip_forward=1

# Clear existing rules
iptables -t nat -F OUTPUT
iptables -t nat -F PREROUTING

# Skip redirect for traffic from proxy itself (prevents infinite loop)
iptables -t nat -A OUTPUT -p tcp -m owner --uid-owner <proxy_uid> -j RETURN
iptables -t nat -A OUTPUT -p tcp -m owner --gid-owner <proxy_gid> -j RETURN

# Redirect HTTP
iptables -t nat -A OUTPUT -p tcp --dport 80 -j REDIRECT --to-ports 8080

# Redirect HTTPS
iptables -t nat -A OUTPUT -p tcp --dport 443 -j REDIRECT --to-ports 8443
```

### Cleanup Flow

When you press Ctrl+C:

```
┌─────────────────────────────────────────────────────────────────┐
│ 1. Signal handler catches SIGINT/SIGTERM                         │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│ 2. iptables rules are cleared:                                   │
│    - iptables -t nat -F OUTPUT                                   │
│    - iptables -t nat -F PREROUTING                               │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│ 3. Proxy stops listening                                        │
│    - All existing connections complete gracefully                │
└─────────────────────────────────────────────────────────────────┘
```

## Log Format

### Directory Structure

```
~/.httplogs/
├── http/
│   └── {hostname}/
│       └── {YYYY-MM-DD}/
│           ├── {HHMMSS}-{MMM}-{random16}-req.json
│           └── {HHMMSS}-{MMM}-{random16}-resp.json
└── https/
    └── {hostname}/
        └── {YYYY-MM-DD}/
            ├── {HHMMSS}-{MMM}-{random16}-req.json
            └── {HHMMSS}-{MMM}-{random16}-resp.json
```

### Filename Format

- `{HHMMSS}` - Time in 24-hour format (e.g., `143052` = 14:30:52)
- `{MMM}` - Milliseconds (000-999)
- `{random16}` - 16-character random hex identifier (same for req/resp pair)
- `req.json` - Request data
- `resp.json` - Response data

**Example:**
```
~/.httplogs/https/api.example.com/2026-01-31/143052-123-a3b8c9d2e5f7g8h9-req.json
~/.httplogs/https/api.example.com/2026-01-31/143052-123-a3b8c9d2e5f7g8h9-resp.json
```

### Request JSON Format

```json
{
  "method": "GET",
  "protocol": "https",
  "host": "api.example.com",
  "path": "/v1/users",
  "headers": {
    "User-Agent": "curl/7.81.0",
    "Accept": "application/json",
    "Authorization": "Bearer token123"
  },
  "body": "",
  "remote_addr": "127.0.0.1:54321",
  "local_addr": "api.example.com:443",
  "timestamp": "2026-01-31T14:30:52.123456789Z",
  "request_id": "a3b8c9d2e5f7g8h9"
}
```

### Response JSON Format

```json
{
  "status_code": 200,
  "headers": {
    "Content-Type": "application/json",
    "Content-Length": "1024"
  },
  "body": "{\"users\":[...]}",
  "timestamp": "2026-01-31T14:30:52.234567890Z",
  "request_id": "a3b8c9d2e5f7g8h9",
  "latency_ms": 111
}
```

## Command Reference

```
sudo mitm-proxy -normal | -transparent [OPTIONS]

MODES (REQUIRED):
    -normal                    Run in normal proxy mode. Applications must be
                               configured to use http://127.0.0.1:8080 as proxy.

    -transparent               Run in transparent proxy mode. Intercepts all
                               HTTP/HTTPS traffic via iptables.

OPTIONS:
    -h, --help                 Show this help message
    -o, --output DIR           Output directory (default: ~/.httplogs)
    -p, --port PORT            HTTP proxy port (default: 8080)
    -https-port PORT           HTTPS proxy port (default: 8443)
    -f, --filter HEADER:REGEX  Include only requests matching header pattern
    -e, --exclude HEADER:REGEX Exclude requests matching header pattern
    -d, --debug                Enable debug logging (shows SNI, certs, URLs)
    -c, --cleanup              Clean up iptables rules and exit
    --install-cert             Generate and install CA certificate to system trust store
    --uninstall-cert           Remove CA certificate from system trust store
```

## Certificate Files

| File | Location | Purpose |
|------|----------|---------|
| CA Certificate | `/usr/local/share/ca-certificates/mitm-proxy-ca.crt` | Public certificate for signing host certs |
| CA Private Key | `/etc/ssl/private/mitm-proxy-ca.key` | Private key for signing (root only) |
| Runtime Cert | `/etc/ssl/certs/mitm-proxy-ca.pem` | Runtime path (symlink from update-ca-certificates) |

## Limitations

- **HSTS/Certificate Pinning**: Apps with strict certificate validation may reject the proxy
- **Root required**: All operations require sudo for CA key access and iptables setup
- **Linux only**: iptables rules are Linux-specific
- **HTTP/1.x only**: HTTP/2 support would require additional complexity

## Troubleshooting

### Certificate trust issues

If applications reject certificates:
```bash
# Reinstall certificate
sudo mitm-proxy --uninstall-cert
sudo mitm-proxy --install-cert
```

### iptables rules stuck

```bash
# Manual cleanup
sudo iptables -t nat -F OUTPUT
sudo iptables -t nat -F PREROUTING
```

### No logs appearing

- Check if filters are too restrictive
- Verify proxy is running with `sudo netstat -tlnp | grep mitm-proxy`
- Check iptables rules: `sudo iptables -t nat -L -n -v`

### "CA certificate not installed" error

```bash
# Install the certificate first
sudo mitm-proxy --install-cert
```

## Security Notes

- The CA private key is stored in `/etc/ssl/private/` with 0600 permissions
- Only root can read the private key
- The proxy should be stopped when not in use to remove iptables rules
- Consider uninstalling the CA certificate when done debugging

## Requirements

- Go 1.25 or later
- Linux system with iptables
- Root/sudo access for:
  - Reading CA private key from `/etc/ssl/private/`
  - Writing CA certificate to `/usr/local/share/ca-certificates/`
  - Modifying iptables routing table for transparent proxy mode