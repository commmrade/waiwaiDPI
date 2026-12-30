# Modifiers and configuration

This guide covers the TOML profile format and the modifier implementations currently registered in waiwaiDPI. 

For the runtime flow around profiles and modifiers, see [Architecture](README_architecture.md). For configuring and compiling the program, see [Building](README_build.md).

## Profile structure

A profile selects one transport protocol and destination port, then defines classifiers and modifiers for matching packets:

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

The profile key (`web_tls` above) is just a TOML table name. Runtime lookup uses `port` and `protocol`, and duplicate port/protocol pairs are rejected. The supported classifiers are `tls_handshake_classifier` and `http_classifier` for TCP, and `quic_classifier` for UDP. Every profile needs at least one classifier and a `modifiers` array; the array can be empty.

Modifier tables are applied in the order they appear. Each table needs a `name` matching one of `splitter`, `disorder`, `fake`, or `hostfakesplit`. A modifier may be skipped when its `l7_payload` doesn’t match the classified payload. Profile-level `allowed_ips` and `allowed_hosts` filters apply to the whole modifier chain:

```toml
[profile.web_tls]
port = 443
protocol = "tcp"
allowed_ips = ["203.0.113.10", "2001:db8::10"]
allowed_hosts = ["example.com", "www.example.com"]

[[profile.web_tls.classifiers]]
name = "tls_handshake_classifier"

[[profile.web_tls.modifiers]]
name = "splitter"
split_at = ["sniext"]
```

`allowed_ips` entries are parsed as IPv4 or IPv6 addresses. `allowed_hosts` requires the payload marker parser to find a host. There is a current implementation caveat: the host-filter code uses the extracted host length but starts its comparison at the beginning of the full payload, rather than at `hoststart`. Treat `allowed_hosts` filtering as unreliable until that is corrected.

## Common option values

Where supported, `l7_payload` is a string selecting the detected application payload. The current accepted strings are:

| Value | Meaning |
| --- | --- |
| `http` | HTTP. |
| `tls` | TLS ClientHello. |
| `quic_initial` | QUIC Initial carrying a ClientHello. |
| `empty` | Empty payload. |
| `unknown` | Unknown payload. |

`split_at` and the `disorder` `seqovl` option accept positions. A position can be a non-negative integer byte offset into the combined payload, or a marker expression:

| Marker | Meaning |
| --- | --- |
| `hoststart` | First byte of the parsed HTTP Host value or TLS SNI hostname. |
| `hostmid` | Middle of that hostname. |
| `hostend` | First byte after that hostname. |
| `sniext` | Start of the TLS extension containing the SNI entry. |

Add or subtract an integer offset with expressions such as `hoststart+1`, `hostmid-2`, or `sniext+1`. The `sniext` marker is TLS-specific; host markers depend on finding a Host header or SNI. Numeric positions work without those markers. The marker parser is used for HTTP/TLS, while QUIC marker discovery reuses the TLS ClientHello parser.

Blob-valued options accept either a path to a file or a hexadecimal string prefixed with `0x`, for example `"0xdeadbeef"`. A relative file path is resolved from the process working directory.

## `splitter`

`splitter` divides original payload bytes at one or more positions. Each `split_at` entry can create another TCP segment. If no `split_at` is provided, it still applies any configured packet adjustments.

| Option | Type | Behavior |
| --- | --- | --- |
| `split_at` | array of integer or string positions | Split at each listed position, in order. |
| `l7_payload` | string | Run only for this classified payload. |
| `seqovl` | integer | Prepend this many bytes to the first original packet payload and lower its TCP sequence number by the same amount. TCP only. |
| `seqovl_pattern` | string | File path or `0x` bytes used to fill the prepended overlap. Unspecified bytes are zero. |
| `seq_off` | integer | Offset TCP sequence numbers. |
| `ts_off` | integer | Offset TCP timestamp values. |
| `ip_ttl` | integer | Set the IP TTL/hop-limit on original packets. |
| `badcksum` | boolean | Apply the bad-checksum fooling helper to original packets. |
| `tcp_md5` | boolean | Add the TCP MD5 option to original packets. |
| `repeats` | integer | Accepted by the parser, but currently has no effect in `splitter`. |

Example:

```toml
[[profile.web_tls.modifiers]]
name = "splitter"
l7_payload = "tls"
split_at = ["2", "hoststart+1"]
```

## `disorder`

`disorder` applies its configured adjustments to original packets, then reverses the order of the original packets in the output vector. It does not reorder fake packets.

| Option | Type | Behavior |
| --- | --- | --- |
| `l7_payload` | string | Run only for this classified payload. |
| `seqovl` | integer or string position | Add an overlap to the second original segment and adjust its TCP sequence number. TCP only. |
| `seqovl_pattern` | string | File path or `0x` bytes used to fill overlap bytes. Unspecified bytes are zero. |
| `seq_off` | integer | Offset TCP sequence numbers. |
| `ts_off` | integer | Offset TCP timestamp values. |
| `ip_ttl` | integer | Set the IP TTL/hop-limit on original packets. |
| `badcksum` | boolean | Apply the bad-checksum behavior to original packets. |
| `tcp_md5` | boolean | Add the TCP MD5 option to original packets. |
| `repeats` | integer | Accepted by the parser, but currently has no effect in `disorder`. |

The marker-position form of `seqovl` uses `hoststart`, `hostmid`, `hostend`, or `sniext` plus an optional offset. The implementation expects a second original packet to exist after the first; configure it only where an earlier split or segmentation produces that second packet. For example:

```toml
[[profile.web_tls.modifiers]]
name = "disorder"
l7_payload = "tls"
seqovl = "hostmid"
seqovl_pattern = "0x414243"
```

## `fake`

`fake` creates one or more packets using the first original packet’s headers and a replacement payload from `fake_blob`, then prepends those fake packets to the packet vector. This modifier requires `fake_blob`.

| Option | Type | Behavior |
| --- | --- | --- |
| `fake_blob` | string | Required file path or `0x` byte string used as the fake payload. |
| `repeats` | integer | Number of fake packet copies; defaults to `1`. |
| `ip_ttl` | integer | Set the IP TTL/hop-limit on generated fake packets. |
| `seq_off` | integer | Offset TCP sequence numbers on generated packets. |
| `ts_off` | integer | Offset TCP timestamp values on generated packets. |
| `badcksum` | boolean | Apply bad-checksum fooling to generated packets. |
| `tcp_md5` | boolean | Add the TCP MD5 option to generated packets. |

Example:

```toml
[[profile.web_tls.modifiers]]
name = "fake"
fake_blob = "./blobs/fake-client-hello.bin"
repeats = 2
ip_ttl = 4
```

## `hostfakesplit`

`hostfakesplit` splits the original packet stream at the parsed host boundaries, generates a same-length fake hostname, and inserts fake-host packets around the original host data. It requires a recognized HTTP Host value or TLS SNI marker and operates on TCP.

| Option | Type | Behavior |
| --- | --- | --- |
| `l7_payload` | string | Run only for this classified payload. |
| `repeats` | integer | Number of fake copies inserted on each side; defaults to `1`. |
| `tl_charset` | string | Characters used for generated hostname bytes; defaults to lowercase ASCII letters. |
| `tl_suffix` | string | Optional hostname tail to preserve/force when it fits the original hostname length. |
| `ip_ttl` | integer | Set the IP TTL/hop-limit on generated packets. |
| `seq_off` | integer | Offset TCP sequence numbers on generated packets. |
| `ts_off` | integer | Offset TCP timestamp values on generated packets. |
| `badcksum` | boolean | Apply bad-checksum fooling to generated packets. |
| `tcp_md5` | boolean | Add the TCP MD5 option to generated packets. |

Example:

```toml
[[profile.web_tls.modifiers]]
name = "hostfakesplit"
l7_payload = "tls"
tl_charset = "abcdefghijklmnopqrstuvwxyz0123456789"
tl_suffix = ".com"
repeats = 1
```

## Modifier ordering and generated packets

Each modifier mutates the same packet vector, so order matters. For example, `fake` can prepend fake packets, after which `splitter` or `disorder` operates on the original packets while keeping fake packets distinguishable. Modifiers don’t issue Netfilter verdicts themselves. The runtime later accepts or drops each queued original and sends generated packets through the raw socket.

The shared packet context (payload and marker offsets) is computed once before the modifier list runs. If one modifier changes packet contents, later modifiers still receive that original context.