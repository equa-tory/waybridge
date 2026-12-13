# Ideas

- Route Discord's TCP and UDP voice traffic through Waybridge on Windows without a separate proxy application. Restrict routing to Discord so games keep their normal network path. Investigate how to intercept traffic safely and support DNS, Discord updates, and failure handling; SOCKS5 UDP alone does not make Discord use the proxy.
- Optional geodata-based routing (for example GeoIP/geosite lists), including a clear way to update the datasets and choose which regions go direct.
- Optional ad and tracker blocking, with configurable lists and a way to allow blocked domains.
