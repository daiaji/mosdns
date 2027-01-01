# black_hole

`black_hole` answers A/AAAA queries with addresses from its config and leaves
every other query type untouched.

## Configuration

```yaml
plugins:
  - tag: hole
    type: black_hole
    args:
      ips:
        - 192.0.2.1
        - 2001:db8::1
```

The sequence form is `exec: black_hole 192.0.2.1 2001:db8::1`.

- An A query is answered only if at least one IPv4 address is configured, and
  an AAAA query only if at least one IPv6 address is configured.
- Answers carry TTL 300 and use the question name.
- No response is set for other qtypes, so the rest of the sequence still runs.

## Compatibility notes

`resp_ip` is not registered as an executable name for this behavior. It is the
plugin type of the response-address matcher (`plugin/matcher/resp_ip`), and
`black_hole` is the only executable name (inline or as a plugin type) that
answers A/AAAA queries from a configured address list. The test
`TestRespIPExecAliasRemoved` pins that decision down, so configs that still
spell the executable as `resp_ip` must rename it to `black_hole`.
