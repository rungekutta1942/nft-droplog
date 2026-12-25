# nft-droplog

Records the packets that an nftables ruleset drops. `nft-droplog` receives them through NFLOG, exports counters for Prometheus and stores the packets in SQLite, grouped into flows. It replaces a combination of ulogd, a database and a separate exporter.

Each log rule names a reason, such as `geoip` or `default`, as its log prefix. The metrics count dropped packets by reason, interface, source country, protocol and destination port. The databases also contain the addresses, ports, TCP flags, ICMP types and source MAC addresses.

`nft-droplog` only observes. It does not modify the ruleset, and the kernel drops packets in the same way whether or not the daemon is running.

## Flows

Packets with the same reason, interface, source, destination, protocol and destination port are stored as one row for each minute. The row contains the number of packets and bytes and the times of the first and last packet. The times of the packets in between and the source ports of all packets but the first are not stored.

Flows are collected in memory and written to disk every 5 minutes. A flood therefore makes each write larger, but does not cause more writes. If the system crashes, the flows since the last write are lost. A normal shutdown writes them first.

## Requirements

- Linux with nftables
- systemd 253 or later, for example Debian 13
- An NFLOG group that no other program receives. Only one process can receive a group, so ulogd must use a different one.

## Installation on Debian

Download the package for your architecture (`amd64` or `arm64`) from the [releases page](https://github.com/rungekutta1942/nft-droplog/releases) and install it:

```sh
sudo apt install ./nft-droplog_*_amd64.deb
```

Add log rules to `/etc/nftables.conf` as described under [Log rules](#log-rules), and load the ruleset. The default configuration receives NFLOG group 100. To change it, edit `/etc/nft-droplog.toml` and validate the file with `nft-droplog check`.

Then start the service:

```sh
sudo systemctl enable --now nft-droplog.service
```

Verify that the daemon receives records. The counter increases within about a second of a logged packet:

```sh
curl -s http://localhost:9101/metrics | grep nft_droplog_records_total
```

To upgrade, install the newer package in the same way. `apt purge` deletes the databases, and `apt remove` keeps them.

## Installation on NixOS

Add the flake as an input:

```nix
inputs.nft-droplog.url = "github:rungekutta1942/nft-droplog/v0.1.0";
```

Import the module in the machine's configuration. `settings` accepts the same keys as [`example.toml`](example.toml) and is validated at build time.

```nix
imports = [ inputs.nft-droplog.nixosModules.default ];

services.nft-droplog = {
  enable = true;
  settings.groups = [ 100 ];
};
```

## Installation on other distributions

Download the archive for your architecture and `SHA256SUMS` from the [releases page](https://github.com/rungekutta1942/nft-droplog/releases), install the files as shown below, and then continue with the configuration steps for Debian.

```sh
sha256sum --check --ignore-missing SHA256SUMS
tar -xzf nft-droplog-linux-amd64.tar.gz
cd nft-droplog-linux-amd64
sudo install -m 755 nft-droplog /usr/local/bin/nft-droplog
sudo install -m 644 example.toml /etc/nft-droplog.toml
sudo install -m 644 systemd/nft-droplog.service /etc/systemd/system/
sudo systemctl daemon-reload
```

## Log rules

Add a `log` statement with a `group` to each rule whose packets you want to record:

```
ip saddr @blocklist log prefix "blocklist" group 100 snaplen 64 drop
```

The prefix becomes the `reason` label of the metrics, so keep it short and stable. `snaplen 64` limits the copy to the headers.

Logging takes CPU time in the kernel for every packet. During a flood, unlimited logging can reduce the rate at which the kernel drops packets by more than half. Limit the rate in rules that a flood can match:

```
table inet filter {
  counter dropped_default { }

  chain input {
    type filter hook input priority filter; policy drop;
    # your accept rules

    limit rate 200000/second burst 5000 packets log prefix "default" group 100 snaplen 64
    counter name dropped_default drop
  }
}
```

The limit must be in a rule of its own. In the rule that drops the packet, it would let the packets that exceed the limit continue to the next rule.

Packets that exceed the limit are in neither the metrics nor the databases. The named counter includes them. Read it with `nft list counter inet filter dropped_default`.

## Queries

The databases are in `/var/lib/nft-droplog`, one for each day in local time, and only root can read them. `systemctl reload` writes the flows in memory to disk and returns when they are available:

```sh
sudo systemctl reload nft-droplog.service
sudo sqlite3 -header -column /var/lib/nft-droplog/drops-$(date +%F).db "
  SELECT time(first_ms / 1000, 'unixepoch', 'localtime') AS first, reason, src, country, dport, packets
  FROM drops WHERE proto = 'tcp' AND dport = 22 ORDER BY first_ms DESC LIMIT 20"
```

| Column | Description |
|---|---|
| `first_ms`, `last_ms` | Time of the first and last packet, in milliseconds since the Unix epoch |
| `packets`, `bytes` | Number of packets, and the sum of their IP datagram lengths |
| `reason` | Log prefix of the rule |
| `interface` | Interface on which the packets arrived, empty for drops in the output hook |
| `country` | Country code of the source address |
| `proto` | Protocol name, or its number if it has no name here |
| `src`, `dst` | Addresses, NULL if the flow table was full |
| `sport` | Source port of the first packet |
| `dport` | Destination port |
| `icmp_type`, `icmp_code` | ICMP or ICMPv6 type and code |
| `tcp_flags` | All TCP flags that occurred in the flow |
| `mac` | Source MAC address of the first packet |

Databases are deleted after 90 days, or earlier if they exceed 4 GB in total. Both limits are configurable under `[store]`.

## Country data

Without country data, every country is `unknown`. `nft-droplog` reads the format of [geoip-nft](https://github.com/rungekutta1942/geoip-nft), which downloads the free database of DB-IP. If `geoip-nft` is installed and has fetched its data, set the following and restart the service:

```toml
ranges_file = "/run/nft-droplog/geoip-nft/ranges.csv"
```

The systemd unit makes the data available under that path. New data is loaded within one commit interval, without a restart.

## Prometheus metrics

The endpoint is `http://localhost:9101/metrics`. Set `listen` to make it reachable from other machines. It has no authentication.

| Metric | Description |
|---|---|
| `nft_droplog_packets_total{reason,interface,country,country_name,proto,family}` | Dropped packets |
| `nft_droplog_bytes_total{reason,interface,country,country_name,proto,family}` | Dropped bytes |
| `nft_droplog_port_packets_total{interface,proto,port}` | Dropped packets by destination port |
| `nft_droplog_records_total{group}` | Records received from the kernel |
| `nft_droplog_records_lost_total{group}` | Records that the kernel discarded because the daemon was too slow |
| `nft_droplog_flows` | Flows in memory |
| `nft_droplog_packets_combined_total` | Packets stored without addresses and ports |
| `nft_droplog_packets_discarded_total` | Packets that are in the metrics but were not stored |
| `nft_droplog_last_commit_timestamp_seconds` | Time of the last successful write |
| `nft_droplog_country_ranges` | Number of address ranges in the country data |

The first scrape of a new series returns 0, and the next one returns the actual value. `rate()` and `increase()` would otherwise miss the packets that created the series.

Useful alerts are `nft_droplog_last_commit_timestamp_seconds` older than a few commit intervals, and an increase of `nft_droplog_records_lost_total`.

## Behaviour under load

| Condition | Effect |
|---|---|
| More than `max_flows` flows between two writes | Further flows are combined by reason, interface, country and protocol. The metrics remain complete. |
| A flood matches one rule | Its flows use at most half of `max_flows`, so packets with other reasons are still stored in full. |
| The daemon is too slow | The kernel discards records and `nft_droplog_records_lost_total` increases. |
| The disk is full or fails | Flows stay in memory and are written when the disk is available again. |
| A database is damaged | The file is renamed, and a new one is created. |

The daemon uses at most two CPU cores and 512 MB of memory. With the default settings, a permanent flood from forged addresses can fill about 3 GB a day, and the size limit then deletes older databases early.

## Security

The daemon parses data from hostile packets, so it runs as an unprivileged user in a systemd sandbox. Its only capability is `CAP_NET_ADMIN`, which NFLOG requires. This capability also permits changes to the network configuration.

## Development

```sh
go test ./...
nix flake check       # also runs the service in a virtual machine
nix build -L .#flood  # measures the throughput of a flood
```

To make a release, set the version in `nix/package.nix` and push a matching tag, such as `v0.1.0`.

## Licence

[MIT](LICENSE)
