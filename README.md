# lego-provider-vps4you

Zero-dependency Go 1.24 ACME DNS-01 provider for the **VPS4You REST API v2**, designed to drop cleanly into [`go-acme/lego/providers/dns/vps4you`](https://github.com/go-acme/lego) and to run standalone as a `lego --dns exec` hook (including Traefik and Caddy setups).

## Features

- Zero external runtime dependencies (Go stdlib only).
- Longest-suffix zone discovery across paginated `/api/v2/domains` (prefers active `status_code=3` zones).
- Concurrent apex + wildcard (`example.hu` + `*.example.hu`) safety: tracks created record IDs per `(normalized_fqdn, txt_value)` under a mutex.
- Stateless fallback lookup via `GET /api/v2/domains/{id}/dns` when running as separate CLI hook processes.
- Normalizes trailing dots, relative labels, IDN/punycode labels, and optional quoted TXT values.
- Enforces HTTPS (`VPS4YOU_ALLOW_INSECURE_HTTP=1` or loopback host to override), blocks cross-origin redirects carrying `Authorization`, caps HTTP response sizes, and honors bounded `Retry-After` backoff.

## Environment Variables

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `VPS4YOU_API_TOKEN` | Yes | — | Scoped API token (`dns_acme` preset: `dns:read`, `dns:write`, `domain:read`, `allow_destructive: false`). |
| `VPS4YOU_API_URL` | No | `https://vps4you.hu/api/v2` | API v2 base URL (use `https://tfmworld.hu/api/v2` for TFMWorld). |
| `VPS4YOU_TTL` | No | `120` | TXT record TTL in seconds (clamped `60..86400`). |
| `VPS4YOU_PROPAGATION_TIMEOUT` | No | `120s` | Maximum wait for DNS propagation (duration or integer seconds). |
| `VPS4YOU_POLLING_INTERVAL` | No | `5s` | Propagation check polling interval. |
| `VPS4YOU_HTTP_TIMEOUT` | No | `30s` | HTTP client timeout. |
| `VPS4YOU_ALLOW_INSECURE_HTTP` | No | `false` | Allow non-HTTPS non-loopback URLs (testing only). |

## Build & Install Standalone Hook

```bash
go build -o /usr/local/bin/vps4you-lego-hook ./cmd/vps4you-lego-hook
```

### Usage with `lego --dns exec`

```bash
export VPS4YOU_API_TOKEN="v4y_live_..."
export EXEC_PATH="/usr/local/bin/vps4you-lego-hook"

lego --email admin@example.hu \
  --domains example.hu \
  --domains '*.example.hu' \
  --dns exec run
```

For `EXEC_MODE=RAW`, set `VPS4YOU_HOOK_RAW=1` (or pass `-raw`).

### Usage with Traefik (via `exec` provider)

```yaml
certificatesResolvers:
  vps4you:
    acme:
      email: admin@example.hu
      storage: /letsencrypt/acme.json
      dnsChallenge:
        provider: exec
        delayBeforeCheck: 10
```

Set environment variables on the Traefik container:

```env
EXEC_PATH=/usr/local/bin/vps4you-lego-hook
VPS4YOU_API_TOKEN=v4y_live_...
VPS4YOU_TTL=120
```

### Usage with Caddy

Mount `vps4you-lego-hook` into the Caddy container and use the `caddy-dns/lego` plugin or external `lego` renewal hook with:

```env
EXEC_PATH=/usr/local/bin/vps4you-lego-hook
VPS4YOU_API_TOKEN=v4y_live_...
```

## Development

```bash
go vet ./...
go test -race -v ./...
go build ./...
```

## License

MIT — see [LICENSE](LICENSE).
