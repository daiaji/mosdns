# domain_set geosite loader

`domain_set` can load selected [v2fly domain-list-community](https://github.com/v2fly/domain-list-community)
GeoSite tags from a `dlc.dat` (GeoSite protobuf) file via the `geosite` field.

## Configuration

```yaml
plugins:
  - tag: geosite_cn
    type: domain_set
    args:
      geosite:
        - file: ./dlc.dat
          tags:
            - cn
            - category-ads-all
```

`geosite` entries are loaded together with `exps`, `files`, and `sets`. Each
source requires a non-empty `file` and at least one tag. Tag names and the
requested `tags` are matched case-insensitively.

## Supported domain types

The loader decodes the protobuf wire format directly and supports the four
GeoSite domain types:

- plain (keyword)
- regex (including expressions containing `:` such as `(?:a|b)`)
- root domain
- full match

Unsupported domain types fail the load instead of being silently skipped.
If a requested tag is missing, all missing tags are reported in sorted order.

## Attribute filter limitation

The GeoSite `Domain.attribute` field (field 3) is **ignored**. Filters such as
`@cn` or `@!cn` are not implemented; all domains in a requested tag are
loaded. A domain carrying attributes still loads normally.
