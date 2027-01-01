# forward

`forward` sends queries to one or more upstreams and can pick upstreams by tag
in a sequence (`forward tag1 tag2`).

## Upstream fields

| Option | Default | Description |
| --- | --- | --- |
| `addr` | required | Upstream address. Supported schemes: `udp` (default when omitted), `tcp`, `tcp+pipeline`, `tls` (DoT), `tls+pipeline`, `https` (DoH), `h3` (DoH3), `quic` / `doq`. |
| `tag` | empty | Optional upstream tag used by `forward tag1 tag2` and metrics. |
| `dial_addr` | empty | Override the TCP/UDP dial address (for example a fixed IP for a hostname upstream). |
| `bootstrap` / `bootstrap_version` | empty / 0 | Plain DNS server used to resolve the upstream hostname. |
| `method` | `get` | DoH HTTP method: `get`, `post`, or `auto`. Only valid for `https`/`h3`; rejected for other schemes. `h3://` is normalized to `https://` with HTTP/3 enabled. Whitespace is ignored. `auto` tries GET first and falls back to POST on HTTP 403/405; a WAF/ACL 403 can also trigger that fallback. |
| `insecure_skip_verify` | `false` | Skip TLS certificate verification for TLS-based upstreams (DoT, DoH, DoH3, DoQ). |
| `tls_ca` | empty | PEM CA bundle used to verify the upstream server certificate. When empty, system roots are used. The file is still read and validated at startup even when `insecure_skip_verify` is true; verification is skipped with a warning. |
| `tls_client_cert` / `tls_client_key` | empty | Client certificate and key for mTLS. Both must be set together; the pair is loaded at startup, so rotating certificates requires a restart. |
| `enable_http3` | `false` | Use HTTP/3 for an `https` upstream (equivalent to `h3://`). |
| `enable_pipeline` | `false` | Enable DNS pipeline mode (or use `tcp+pipeline`/`tls+pipeline` schemes). |
| `idle_timeout` | `0` | Idle connection timeout in seconds. |

Global fields (`socks5`, `so_mark`, `bind_to_device`, `bootstrap`,
`bootstrap_version`) provide defaults for every upstream in the plugin.

## Examples

DoH with custom CA and mTLS:

```yaml
- tag: encrypted_dns
  type: forward
  args:
    upstreams:
      - addr: https://dns.example/dns-query
        method: post
        tls_ca: ./certs/ca.pem
        tls_client_cert: ./certs/client.crt
        tls_client_key: ./certs/client.key
```

DoT with a private CA:

```yaml
- tag: dot
  type: forward
  args:
    upstreams:
      - addr: tls://dns.example:853
        tls_ca: ./certs/ca.pem
```

TLS options (`tls_ca`, `tls_client_cert`, `tls_client_key`) on UDP/TCP
upstreams are rejected at startup instead of being silently ignored.
