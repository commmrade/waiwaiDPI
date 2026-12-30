# waiwaiDPI

waiwaiDPI is an experimental Linux tool for inspecting and modifying selected outbound network packets. It is intended for exploring DPI circumvention techniques with a configurable packet-processing pipeline.

The program installs firewall rules for the ports in a TOML configuration and sends matching packets through a Netfilter queue. It tracks connections, reassembles payloads when needed, classifies supported application protocols, and applies the configured modifiers. Depending on the modifier, packets can be split, reordered, or supplemented with forged packets.

This project is under active development. Its available classifiers and modifiers are limited to the implementations listed below; configurations and behavior may change as the project develops.

## Current capabilities

- TCP profiles with HTTP and TLS ClientHello classifiers, and UDP profiles with a QUIC classifier.
- Configurable `splitter`, `disorder`, `fake`, and `hostfakesplit` modifiers.
- `nftables` or `iptables` firewall integration, selected at launch, configured at compile-time.
- IPv4 and IPv6-aware packet parsing and connection tracking.

## Quick start

You need a Linux system and an already-built `main` executable. Packet interception and raw packet sending require elevated privileges, so run it with `sudo`. The application creates firewall rules from the profile configuration while it runs and removes its firewall table or chain on normal shutdown.

Create a TOML file such as `waiwai.toml`:

```toml
[profile.web_tls]
port = 443
protocol = "tcp"

[[profile.web_tls.classifiers]]
name = "tls_handshake_classifier"

[[profile.web_tls.modifiers]]
name = "splitter"
split_at = ["hostmid"]
```

Then start the executable with that file:

```sh
sudo ./main --config ./waiwai.toml
```

The defaults are queue number `1489`, address family `inet`, and firewall backend `nftables`. You can override them with `--queue-number`, `--family` (`inet`, `ipv4`, or `ipv6`), and `--fw-type` (`nftables` or `iptables`), for example:

```sh
sudo ./main --config ./waiwai.toml --queue-number 1489 --family inet --fw-type nftables
```

Press `Ctrl-C` to stop. The configuration is organized into profiles keyed by transport protocol and destination port. Each profile must include at least one classifier and a `modifiers` array. The examples in [`config/`](config/) show more options, but some refer to local blob files and host lists; update those paths and values for your setup before using them.

## Documentation

This README covers the project at a glance and running an existing executable. The build process and current architecture are documented separately. Additional focused guides can be added here as they are written:

- [Building](README_build.md) — prerequisites, CMake options, presets, tests, and packaging.
- [Architecture](README_architecture.md) — current packet flow and major components.
- [Modifiers and configuration](README_modifiers.md) — profile format, modifier behavior, and supported options.
- [Troubleshooting](troubleshooting.md) — common runtime and setup issues.

The troubleshooting guide is planned and may not exist yet.

## Credits

This project is an independent learning and experimentation effort. Its approach to packet manipulation was informed by studying [zapret](https://github.com/bol-van/zapret) and [zapret2](https://github.com/bol-van/zapret2), alongside other public references. They are inspiration and references, not components bundled by waiwaiDPI.
