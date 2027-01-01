# best_ip

`best_ip` selects usable CDN IPs by probing latency and download speed, then rewrites A/AAAA responses with the selected addresses.

The plugin is also registered as `cf_best_ip` for compatibility with older local configs. New configs should use `best_ip`.

## Notes

- This plugin actively opens TCP/HTTP connections and can consume noticeable bandwidth during full scans.
- Keep `routines`, `test_count`, `download_time`, and sample limits conservative on routers or small VPS instances.
- The plugin retains the previous cache when a full scan finds no valid result.
- `cache_file` is recommended so mosdns can serve cached addresses immediately after restart. Writes create missing parent directories, write a temporary file in the same directory, call `fsync`, then rename; caches written by the old `cf_best_ip` format (plain IP strings) are still readable.
- `match_location` requires `enable_httping`. With TCPing, locations are unknown at the probe stage and every candidate counts as a non-match; the plugin logs a warning at startup for that combination. The low-frequency download-speed check also re-checks location.
- If `download_url` differs from `url`, the low-frequency speed check derives locations from `download_url` response headers. A source without the expected CDN headers can make every result look like a location mismatch; keep both URLs on the same CDN or expect the previous pool to be retained.
- When `port` is not set, `url` and `download_url` each derive their default port from their own scheme (80 for `http://`, 443 for `https://`). Setting `port` explicitly applies it to both.
- Download speed tests do not follow redirects and accept only HTTP 200; a `download_url` returning 301/302 fails. A very small file that reaches EOF before `download_time` falls back to the average over the short elapsed time and can overestimate the real bandwidth.
- If a full scan loads candidates but none survive probing while both pools are still empty, the startup retry backoff runs again instead of waiting for the regular scan interval.
- An unconfigured address family does not trigger full rescans; if its cache contains stale addresses they are still pruned by health checks, but they cannot trigger a rescan.
- Low-frequency speed drops are applied to the live pool and cache even when every TCP health probe succeeded.
- List files are read into memory (non-empty lines only) and shuffled before sampling; CIDR expansion stops early once the family candidate budget is full.
- If startup finds no candidate IP (for example an `ip_set` plugin is not registered yet), the loop retries after 1s, 5s, and then 30s (up to 5 retry attempts) before falling back to the regular health-check schedule. Put `ip_set` definitions before `best_ip` in `config.yaml` to avoid the retry.
- A health-check-triggered rescan still respects a minimum 30-minute interval since the previous full scan.
- `best_ip` implements `IPMatcherProvider`, so its current addresses can be used by `resp_ip` as a data source.
- `match_colo` is accepted as a deprecated alias of `match_location` for old `cf_best_ip` configs.
- A full scan runs every `interval` seconds (minimum 60). Between scans, the health-check tick is `min(interval, 5 minutes)`.
- `min_speed` and `max_loss_rate` use their default when set to 0 (or below 0.001 for `max_loss_rate`); there is no "0 disables filtering" value. Use a small positive number (for example `min_speed: 0.001`) if you only want to drop dead peers. `min_speed` is measured in MiB/s.
- `ip_list_file` / `ipv6_list_file` non-empty lines are read into memory and shuffled before sampling, so a large file does not starve entries listed near the end when the per-scan candidate budget is reached; lines for an unrequested address family are ignored without stopping the file scan.

## Important Options

| Option | Default | Description |
| --- | --- | --- |
| `url` | `https://speed.cloudflare.com/__down?bytes=50000000` | HTTP URL used for HTTPing probes. |
| `download_url` | same as `url` | URL used for download speed tests; may differ from `url`. |
| `port` | derived per URL (`443` for `https://`, `80` for `http://`) | TCP port used by TCPing, HTTPing, and download tests. When omitted, `url` and `download_url` each derive their default port from their own scheme. |
| `ipv4_sets` / `ipv6_sets` | empty | `ip_set` tags used as candidate CIDR sources. Nested `ip_set` chains are supported. |
| `ip_list_file` / `ipv6_list_file` | empty | Files containing IPs or CIDRs. |
| `return_count` | `2` | Maximum number of A/AAAA records returned per query. |
| `interval` | `3600` | Full scan period in seconds (minimum 60). Health-check tick is `min(interval, 5 minutes)`. |
| `speed_check_interval` | `14400` | Low-frequency speed recheck interval in seconds. `0` or negative uses the default. |
| `routines` | `200` | Probe concurrency limit. |
| `test_count` | `return_count * 5` | Number of desired download-test results. Download attempts are capped at `3 * test_count`. |
| `download_time` | `5` | Download test duration per candidate in seconds. |
| `min_speed` | `15` | Minimum download speed in MiB/s. `0` or a negative value means "use the default", not "no limit". |
| `min_latency` | `0` | Minimum probe latency in milliseconds; results below it are discarded. `0` accepts every latency. |
| `max_latency` | `200` (600 with `enable_httping`) | Maximum probe latency in milliseconds; results above it are discarded. If larger than the prober's default timeout (1s TCP, 2s HTTP), the per-probe timeout is raised to `max_latency`. |
| `ping_times` | `3` | Number of probes per candidate: TCP handshakes for TCPing, HTTP HEAD requests for HTTPing (the warm-up HEAD adds one more request). |
| `ttl` | `60` | TTL of rewritten A/AAAA records; `0` uses the default. |
| `max_loss_rate` | `0.2` | Maximum probe loss rate (0–1). Values `<= 0.001` mean "use the default", not "no loss allowed". |
| `max_samples_per_prefix` | `256` | Maximum random samples generated from one IPv4 CIDR. |
| `ipv6_samples_per_prefix` | `256` | Maximum random samples generated from one IPv6 CIDR / IPv6 list file. |
| `max_total_samples` | `20000` | Maximum total candidates for one full scan. When both families are configured, the budget is split between IPv4 and IPv6. |
| `match_location` | empty | Optional CDN location allow-list, such as `SJC` or `LAX`. Unknown locations do not match. Requires `enable_httping`. |
| `match_colo` | empty | Deprecated alias of `match_location`. |
| `enable_httping` | `false` | Use HTTP HEAD probes before download tests. |
| `httping_status_code` | `0` | Expected HTTP status for HTTPing. `0` accepts 200/301/302; any other value requires an exact match. |
| `insecure_skip_verify` | `false` | Skip TLS certificate verification during HTTPing and download tests (for self-signed or special sources). |
| `cache_file` | empty | JSON cache path; written atomically. Writes use a same-directory temporary file + rename. |
| `health_max_retries` | `3` | TCP probes for the periodic health check. |

## Example

See `examples/best_ip.yaml`.
