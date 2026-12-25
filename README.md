# nft-droplog

Records the packets that an nftables ruleset drops. `nft-droplog` receives them through NFLOG, exports counters for Prometheus and stores the packets in SQLite, grouped into flows. It replaces a combination of ulogd, a database and a separate exporter (see [Comparison with ulogd](#comparison-with-ulogd)).

Each log rule names a reason, such as `geoip` or `default`, as its log prefix. The metrics count dropped packets by reason, interface, source country, protocol and destination port. The databases also contain the addresses, ports, TCP flags and ICMP types.

`nft-droplog` only observes. It does not modify the ruleset, and the kernel drops packets in the same way whether or not the daemon is running.

## Flows

Packets with the same reason, interface, source, destination, protocol and destination port are stored as one row for each minute. The row contains the number of packets and bytes and the times of the first and last packet. The times of the packets in between and the source ports of all packets but the first are not stored.

Flows are collected in memory and written to disk every 5 minutes. A flood therefore makes each write larger, but does not cause more writes. If the system crashes, the flows since the last write are lost. A normal shutdown writes them first.

## Comparison with ulogd

ulogd can record the same packets in SQLite, but it has no metrics endpoint and does not limit the size of its database. A comparable setup therefore needs an exporter that reads the database, and a job that rotates it. `nft-droplog` differs from such a setup in these respects:

- **One service.** Capture, metrics, storage and the deletion of old databases are in a single daemon with one configuration file.
- **Few writes.** The SQLite output of ulogd commits every packet in a separate transaction. On disk, this limits the capture to a few hundred packets per second, unless the database is in RAM. `nft-droplog` writes once every 5 minutes, regardless of the packet rate, so the databases can be on disk.
- **Metrics that do not depend on the database.** Packets are counted when they arrive. A scrape does not query the database, and the counters remain correct if the disk is full.
- **Higher throughput.** The daemon can record a flood of about a million packets per second (see the table below).
- **Visible losses.** If the kernel discards records, `nft_droplog_records_lost_total` shows how many.
- **Source countries.** The country of the source address is a metric label and a database column.

ulogd is the better choice if you need every packet as a separate record, other outputs such as PCAP, JSON or PostgreSQL, or connection tracking events.

The flood test of this repository sends UDP packets from forged addresses on four CPUs of a virtual machine. ulogd had its database in RAM. The absolute numbers depend on the hardware:

| Logging | Dropped by the kernel | Recorded | Records lost |
|---|---|---|---|
| None | 3.0 million/s | | |
| ulogd | 1.4 million/s | 87,000/s | 94% |
| `nft-droplog` | 1.0 million/s | 1.0 million/s | 0% |
| `nft-droplog`, with a limit of 200,000/s | 2.4 million/s | 196,000/s | 0% |

The kernel creates a record for each logged packet and queues it for the program that receives the group. If the program reads too slowly, the queue fills up and the kernel discards further records. *Records lost* is the share of records that were discarded in this way. The packets themselves are dropped by the firewall in any case, but the lost ones are missing from the metrics and the database.

Packets that exceed the limit in the last row are not logged, so no record is created for them and they do not count as lost. A named counter in the ruleset still counts them.

Without a limit, the kernel drops fewer packets per second with `nft-droplog` than with ulogd, because it delivers more records. The section [Rate limit](#rate-limit) describes how to avoid this.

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

### Example ruleset

This ruleset for a web server records three reasons: packets from a blocklist, SSH connections from outside the management network, and everything else that no rule accepts. The example output in the following sections was recorded with this ruleset. All addresses are from the ranges reserved for documentation, and the countries are made up.

```
table inet filter {
  counter dropped_default { }

  set blocklist {
    type ipv4_addr
    flags interval
    elements = { 203.0.113.0/24 }
  }

  chain input {
    type filter hook input priority filter; policy drop;
    ct state vmap { established : accept, related : accept, invalid : drop }
    iif lo accept
    meta l4proto { icmp, ipv6-icmp } accept

    ip saddr @blocklist log prefix "blocklist" group 100 snaplen 64 drop
    tcp dport 443 accept
    ip saddr 192.0.2.0/24 tcp dport 22 accept
    tcp dport 22 log prefix "ssh" group 100 snaplen 64 drop

    limit rate 200000/second burst 5000 packets log prefix "default" group 100 snaplen 64
    counter name dropped_default drop
  }
}
```

### Rate limit

Logging takes CPU time in the kernel for every packet. During a flood, unlimited logging can reduce the rate at which the kernel drops packets by more than half. The last two rules of the example prevent this: the first one logs at most 200,000 packets per second, and the second one drops every packet.

The limit is part of the ruleset. `nft-droplog` has no setting for it, because a limit in the daemon would apply only after the kernel has created the record.

- Put the limit in a rule of its own, before the rule that drops the packet. In the drop rule itself, it would let the packets that exceed the limit continue to the next rule.
- Add a limit to each rule that a flood can match. Each limit applies only to its own rule.
- Reduce the limit if `nft_droplog_records_lost_total` increases during a flood.

Packets that exceed the limit are in neither the metrics nor the databases. The named counter includes them:

```console
$ sudo nft list counter inet filter dropped_default
table inet filter {
	counter dropped_default {
		packets 440 bytes 31786
	}
}
```

If the counter increases faster than the sum of `nft_droplog_packets_total{reason="default"}`, the limit was exceeded or records were lost.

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

### Example output

An excerpt of the output for the example ruleset, without the byte counters and most of the ports:

```console
$ curl -s http://localhost:9101/metrics | grep ^nft_droplog
nft_droplog_country_ranges 4
nft_droplog_flows 56
nft_droplog_packets_combined_total 0
nft_droplog_packets_discarded_total 0
nft_droplog_packets_total{country="BR",country_name="Brazil",family="ipv4",interface="wan0",proto="tcp",reason="blocklist"} 27
nft_droplog_packets_total{country="BR",country_name="Brazil",family="ipv4",interface="wan0",proto="udp",reason="blocklist"} 5
nft_droplog_packets_total{country="DE",country_name="Germany",family="ipv6",interface="wan0",proto="tcp",reason="default"} 9
nft_droplog_packets_total{country="DE",country_name="Germany",family="ipv6",interface="wan0",proto="tcp",reason="ssh"} 9
nft_droplog_packets_total{country="NL",country_name="Netherlands",family="ipv4",interface="wan0",proto="tcp",reason="default"} 414
nft_droplog_packets_total{country="NL",country_name="Netherlands",family="ipv4",interface="wan0",proto="tcp",reason="ssh"} 9
nft_droplog_packets_total{country="NL",country_name="Netherlands",family="ipv4",interface="wan0",proto="udp",reason="default"} 3
nft_droplog_packets_total{country="US",country_name="United States",family="ipv4",interface="wan0",proto="tcp",reason="ssh"} 128
nft_droplog_packets_total{country="US",country_name="United States",family="ipv4",interface="wan0",proto="udp",reason="default"} 14
nft_droplog_port_packets_total{interface="wan0",port="22",proto="tcp"} 155
nft_droplog_port_packets_total{interface="wan0",port="3389",proto="tcp"} 18
nft_droplog_port_packets_total{interface="wan0",port="5060",proto="udp"} 14
nft_droplog_records_lost_total{group="100"} 0
nft_droplog_records_total{group="100"} 618
```

### PromQL examples

| Question | PromQL |
|---|---|
| Dropped packets per second, by reason | `sum by (reason) (rate(nft_droplog_packets_total[5m]))` |
| The 10 countries with the most drops in 24 hours | `topk(10, sum by (country_name) (increase(nft_droplog_packets_total[24h])))` |
| The 10 most probed ports in 24 hours | `topk(10, sum by (proto, port) (increase(nft_droplog_port_packets_total[24h])))` |
| Bandwidth of the dropped traffic, in bit/s | `sum by (interface) (rate(nft_droplog_bytes_total[5m])) * 8` |

### Alert examples

The threshold of the first alert depends on the normal traffic of the host. The job name in the last alert must match the scrape configuration.

```yaml
groups:
  - name: nft-droplog
    rules:
      - alert: FirewallDropRateHigh
        expr: sum by (instance, reason) (rate(nft_droplog_packets_total[1m])) > 100
        for: 2m
      # The kernel discarded records, so the metrics are too low.
      - alert: DropRecordsLost
        expr: rate(nft_droplog_records_lost_total[5m]) > 0
        for: 5m
      # No successful write for 20 minutes, or four commit intervals. The
      # timestamp is 0 until the first write, which "for" allows for.
      - alert: DropsNotStored
        expr: time() - nft_droplog_last_commit_timestamp_seconds > 1200
        for: 10m
      - alert: DropRecorderDown
        expr: up{job="nft-droplog"} == 0
        for: 5m
```

## Databases

The databases are in `/var/lib/nft-droplog`, one for each day in local time, and only root can read them. `systemctl reload` writes the flows in memory to disk and returns when they are available:

```sh
sudo systemctl reload nft-droplog.service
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
| `mac` | Source MAC address of the first packet, NULL if the interface has no link-layer addresses, such as PPP or WireGuard |

The MAC address is that of the previous hop. It identifies the sender only if the sender is on a directly connected network. Packets from the internet have the address of the provider's gateway. The column is therefore mainly useful for internal interfaces, for example to find the device that sends from a forged IP address.

Databases are deleted after 90 days, or earlier if they exceed 4 GB in total. Both limits are configurable under `[store]`.

### SQL examples

The most recent SSH attempts today:

```console
$ sudo sqlite3 -header -column /var/lib/nft-droplog/drops-$(date +%F).db "
    SELECT time(first_ms / 1000, 'unixepoch', 'localtime') AS first, reason, src, country, dport, packets
    FROM drops WHERE proto = 'tcp' AND dport = 22 ORDER BY first_ms DESC LIMIT 20"
 first     reason         src        country  dport  packets
--------  ---------  --------------  -------  -----  -------
20:12:36  ssh        2001:db8:5::9   DE          22        9
20:12:36  ssh        198.51.100.200  US          22      128
20:12:36  blocklist  203.0.113.50    BR          22        9
20:12:36  ssh        198.51.100.7    NL          22        9
```

The sources with the most dropped packets:

```console
$ sudo sqlite3 -header -column /var/lib/nft-droplog/drops-$(date +%F).db "
    SELECT src, country, sum(packets) AS packets, count(DISTINCT dport) AS ports,
           group_concat(DISTINCT reason) AS reasons
    FROM drops WHERE src IS NOT NULL GROUP BY src ORDER BY packets DESC LIMIT 5"
     src        country  packets  ports    reasons
--------------  -------  -------  -----  -----------
198.51.100.7    NL           423     47  default,ssh
198.51.100.200  US           128      1  ssh
203.0.113.50    BR            23      3  blocklist
2001:db8:5::9   DE            18      2  ssh,default
198.51.100.201  US            14      1  default
```

Port scans, here defined as at least 20 different TCP ports from one source:

```console
$ sudo sqlite3 -header -column /var/lib/nft-droplog/drops-$(date +%F).db "
    SELECT src, country, count(DISTINCT dport) AS ports, min(dport) AS lowest, max(dport) AS highest
    FROM drops WHERE proto = 'tcp' AND src IS NOT NULL
    GROUP BY src HAVING ports >= 20 ORDER BY ports DESC"
    src       country  ports  lowest  highest
------------  -------  -----  ------  -------
198.51.100.7  NL          47      20     8080
```

All records of one address, on every stored day:

```console
$ for db in $(sudo sh -c 'ls /var/lib/nft-droplog/drops-*.db'); do
    sudo sqlite3 "$db" "
      SELECT datetime(first_ms / 1000, 'unixepoch', 'localtime'), reason, proto, dport, packets
      FROM drops WHERE src = '203.0.113.50' ORDER BY first_ms"
  done
2026-12-25 20:12:36|blocklist|tcp|443|9
2026-12-25 20:12:36|blocklist|tcp|22|9
2026-12-25 20:12:36|blocklist|udp|53|5
```

## Country data

Without country data, every country is `unknown`. `nft-droplog` reads the format of [geoip-nft](https://github.com/rungekutta1942/geoip-nft), which downloads the free database of DB-IP. If `geoip-nft` is installed and has fetched its data, set the following and restart the service:

```toml
ranges_file = "/run/nft-droplog/geoip-nft/ranges.csv"
```

The systemd unit makes the data available under that path. New data is loaded within one commit interval, without a restart.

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
