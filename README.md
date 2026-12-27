# nft-droplog

Shows what an nftables firewall drops. `nft-droplog` counts the dropped packets for Prometheus and stores their addresses and ports in SQLite databases.

The metrics answer questions such as how many packets are dropped, by which rule and from which countries. The databases show the details, for example which address scanned the host last night and which ports it tried.

## How it works

1. A rule in the nftables ruleset logs a packet before dropping it. The rule sends the log data to an NFLOG group, which is a numbered channel from the kernel to a program.
2. `nft-droplog` receives the headers of the packet, the interface and the log prefix of the rule. The prefix is the *reason* for the drop, for example `ssh` or `blocklist`.
3. The daemon increases the counters for Prometheus and adds the packet to a flow in memory.
4. Every 5 minutes, it writes the flows to a SQLite database. Each day has its own file.

A *flow* consists of the packets that arrive within the same minute and have the same reason, interface, source, destination, protocol and destination port, or ICMP type and code. It is stored as one row with the number of packets and bytes, and the times of the first and last packet. A source that sends 10,000 packets to one port in a minute uses one row.

The daemon does not modify the ruleset, which drops the same packets whether or not the daemon is running.

## Requirements

- Linux with nftables. The kernel needs the options `CONFIG_NFT_LOG` and `CONFIG_NETFILTER_NETLINK_LOG`, which the kernels of common distributions include. `nft-droplog` has been tested with Linux 6.12 and 6.18.
- systemd 253 or later, for example Debian 13
- The `sqlite3` command-line program, version 3.37 or later. The packages for Debian and NixOS install it as a dependency.
- An NFLOG group that no other program uses, because only one program can receive a group. The default is group 100.
- Optional: [geoip-nft](https://github.com/rungekutta1942/geoip-nft), to show the country of each source address (see [Country data](#country-data))

## Installation

### Debian

Download the package for your architecture (`amd64` or `arm64`) from the [releases page](https://github.com/rungekutta1942/nft-droplog/releases) and install it:

```sh
sudo apt install ./nft-droplog_*_amd64.deb
```

Then continue with [Configuration](#configuration). To upgrade, install the newer package in the same way. If apt prompts about `/etc/nft-droplog.toml`, answer `N` to keep your version. `apt remove` keeps the databases, and `apt purge` deletes them.

### NixOS

Add the flake as an input:

```nix
inputs.nft-droplog.url = "github:rungekutta1942/nft-droplog/v0.1.0";
```

Import the module in the configuration of the machine. `settings` accepts the same keys as [`example.toml`](example.toml) and is validated at build time. The module also starts the service, so only the [log rules](#log-rules) remain to be added.

```nix
imports = [ inputs.nft-droplog.nixosModules.default ];

services.nft-droplog = {
  enable = true;
  settings.groups = [ 100 ];
};
```

### Other distributions

Download the archive for your architecture and `SHA256SUMS` from the [releases page](https://github.com/rungekutta1942/nft-droplog/releases) and install the files:

```sh
sha256sum --check --ignore-missing SHA256SUMS
tar -xzf nft-droplog-linux-amd64.tar.gz
cd nft-droplog-linux-amd64
sudo install -m 755 nft-droplog /usr/local/bin/nft-droplog
sudo install -m 644 example.toml /etc/nft-droplog.toml
sudo install -m 644 systemd/nft-droplog.service /etc/systemd/system/
sudo systemctl daemon-reload
```

Then continue with [Configuration](#configuration). To upgrade, repeat these steps without installing `example.toml`, which would overwrite your configuration, and restart the service.

## Configuration

1. Add log rules to the ruleset, as described under [Log rules](#log-rules), and load it.
2. Edit `/etc/nft-droplog.toml` if the defaults do not suit you. The comments in the file describe each setting. Validate the file with `nft-droplog check`.
3. Start the service:

   ```sh
   sudo systemctl enable --now nft-droplog.service
   ```

4. Verify that the daemon receives packets. This counter increases within about a second of a logged packet:

   ```sh
   curl -s http://localhost:9101/metrics | grep nft_droplog_records_total
   ```

After a later change to `/etc/nft-droplog.toml`, restart the service.

## Log rules

Add a `log` statement to each rule whose packets you want to see:

```
ip saddr @blocklist log prefix "blocklist" group 100 snaplen 64 drop
```

- `prefix` is the reason that appears in the metrics and databases. Keep it short, and do not change it later, because a new prefix starts a new time series.
- `group` is the NFLOG group. It must be listed under `groups` in `/etc/nft-droplog.toml`.
- `snaplen 64` passes on only the first 64 bytes of the packet, which normally contain all headers.

### Example ruleset

This ruleset is for a web server that accepts HTTPS from everywhere and SSH only from the network 192.0.2.0/24. It logs with three reasons:

- `blocklist`: packets from the addresses in a blocklist
- `ssh`: SSH connections from any other network
- `default`: everything else that no rule accepts, except packets that connection tracking considers invalid, which are dropped without logging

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

The last two rules work as a pair, which the next section explains. To keep the example short, the other two log rules have no rate limit, although a flood can match them as well. The example output further down was recorded with this ruleset. Its addresses are reserved for documentation, and the countries are made up.

### Rate limit

Logging a packet takes the kernel longer than dropping it. If a flood of packets matches a rule that logs every packet, the firewall can handle less than half as many packets as without logging.

Limit the logging in every rule that a flood can match. This takes two rules, as for `default` in the example:

```
limit rate 200000/second burst 5000 packets log prefix "default" group 100 snaplen 64
counter name dropped_default drop
```

The first rule logs up to 200,000 packets per second. The second rule drops every packet, whether it was logged or not. The two must remain separate: in a single rule, the limit would also apply to `drop`, and a packet above the limit would continue to the next rule instead of being dropped.

Packets above the limit are missing from the metrics and the databases. To know the total, the second rule counts every packet in a counter named `dropped_default`:

```console
$ sudo nft list counter inet filter dropped_default
table inet filter {
	counter dropped_default {
		packets 440 bytes 31786
	}
}
```

## Prometheus metrics

The metrics are available at `http://localhost:9101/metrics`. To allow access from other machines, change `listen` in the configuration file. The endpoint has no authentication, so restrict access to it in the firewall.

All metric names start with the value of the setting `metric_prefix`. This README uses the default, `nft_droplog`.

These metrics describe the dropped packets:

| Metric | Description |
|---|---|
| `nft_droplog_packets_total` | Packets, by `reason`, `interface`, `country`, `country_name`, `proto` and `family` (`ipv4` or `ipv6`) |
| `nft_droplog_bytes_total` | Bytes, with the same labels |
| `nft_droplog_port_packets_total` | Packets by `interface`, `proto` and destination `port` |

To limit the number of time series, ports from 1024 up are combined under `port="other"`, except for a list of commonly probed ports, which the setting `ports` can replace. Protocols other than TCP, UDP, ICMP, ICMPv6, IGMP and GRE are combined under `proto="other"`.

These metrics describe the daemon itself. The last column shows what to look for:

| Metric | Description | Expected |
|---|---|---|
| `nft_droplog_records_total` | Logged packets received from the kernel, by `group` | Increases |
| `nft_droplog_records_lost_total` | Logged packets that the daemon could not receive in time, by `group` | 0 |
| `nft_droplog_flows` | Flows in memory that are not written yet | Below `max_flows` |
| `nft_droplog_packets_combined_total` | Packets stored without addresses and ports, because too many flows were in memory | 0 |
| `nft_droplog_packets_discarded_total` | Packets that were counted but could not be stored | 0 |
| `nft_droplog_last_commit_timestamp_seconds` | Time of the last successful write | At most 5 minutes ago, or 0 before the first write |
| `nft_droplog_country_ranges` | Number of address ranges in the [country data](#country-data) | Above 0 if country data is configured |

[Overload and failures](#overload-and-failures) describes the situations in which these values differ from the expected ones.

A new time series starts at 0 in the first scrape and has its actual value from the second scrape on. Prometheus calculates rates from the difference between two scrapes and would otherwise miss the first packets. The first scrape is the first request from any client. If you query the page with `curl` before Prometheus has scraped a new time series, Prometheus can miss the packets up to its own first scrape. The databases are not affected.

### Example output

This is an excerpt for the example ruleset, without the byte counters, the time of the last write and most of the ports:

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

Adapt the threshold of the first alert to the normal traffic of the host, and the job name in the last alert to your scrape configuration.

```yaml
groups:
  - name: nft-droplog
    rules:
      - alert: FirewallDropRateHigh
        expr: sum by (instance, reason) (rate(nft_droplog_packets_total[5m])) > 100
        for: 2m
      # The daemon missed logged packets, so the other metrics are too low.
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

The databases are in `/var/lib/nft-droplog`, and only root can read them. The file for 25 December 2026 is `drops-2026-12-25.db`. Days follow local time.

The newest flows are still in memory. This command writes them to disk at once and returns when they can be queried:

```sh
sudo systemctl reload nft-droplog.service
```

Each database has one table, `drops`, with one row for each flow:

| Column | Description |
|---|---|
| `first_ms`, `last_ms` | Time of the first and last packet, in milliseconds since the Unix epoch |
| `packets`, `bytes` | Number of packets, and the sum of their sizes including the IP header |
| `reason` | Log prefix of the rule |
| `interface` | Interface on which the packets arrived, empty for packets sent by the host itself |
| `country` | Country code of the source address, or `unknown` |
| `proto` | Protocol: `tcp`, `udp`, `icmp`, `icmpv6`, `igmp`, `gre` or the protocol number |
| `src`, `dst` | Source and destination address |
| `sport` | Source port of the first packet |
| `dport` | Destination port |
| `icmp_type`, `icmp_code` | ICMP or ICMPv6 type and code |
| `tcp_flags` | All TCP flags that occurred in the flow, for example `SYN,ACK` |
| `mac` | Source MAC address of the first packet |

Columns that do not apply to a packet are NULL, for example the ports of an ICMP packet. The IP and MAC addresses, ports, and ICMP type and code are also NULL if there were too many flows to store them (see [Overload and failures](#overload-and-failures)).

The MAC address belongs to the device that sent the packet on the directly connected network. For packets from the internet, this is the router of the provider and not the original sender. The column is therefore mainly useful on internal networks, for example to find the device that sends from a forged IP address. It is NULL on interfaces without MAC addresses, such as PPP and WireGuard.

Databases are deleted when they are older than 90 days or when all of them together exceed 4 GB, oldest first. Both limits are configurable. The newest database is always kept, so the limit can be exceeded if a flood makes the database of one day larger than 4 GB.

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

To show the country of each source address, `nft-droplog` needs the address data that [geoip-nft](https://github.com/rungekutta1942/geoip-nft) downloads. Without it, every country is `unknown`.

`geoip-nft` consists of two services:

- **Fetch** downloads the address ranges of all countries once a week. `nft-droplog` needs this service.
- **Load** copies the ranges of selected countries into the nftables ruleset, for rules that block or allow traffic by country. `nft-droplog` does not need this service.

### Debian and other distributions

1. Install the `geoip-nft` package or archive as described in its README. The rest of its setup is only needed for the load service. The default configuration is sufficient, because its `countries` setting does not restrict the downloaded data.
2. If you do not use the load service, mask it. The fetch service starts it after each download, and it would fail without the maps that it expects in the ruleset:

   ```sh
   sudo systemctl mask geoip-nft-load.service
   ```

   If this command reports that the file already exists, the unit was installed from the archive. Delete `/etc/systemd/system/geoip-nft-load.service` instead, and run `sudo systemctl daemon-reload`.

3. Enable the weekly download, and run the first one now:

   ```sh
   sudo systemctl enable --now geoip-nft-fetch.timer
   sudo systemctl start geoip-nft-fetch.service
   ```

4. Add this line to `/etc/nft-droplog.toml` above `[store]`. The systemd unit of `nft-droplog` makes the data available under this path:

   ```toml
   ranges_file = "/run/nft-droplog/geoip-nft/ranges.csv"
   ```

5. Restart `nft-droplog`, and verify that the number of address ranges is above 0:

   ```sh
   sudo systemctl restart nft-droplog.service
   curl -s http://localhost:9101/metrics | grep ^nft_droplog_country_ranges
   ```

The restart is only necessary after the first download. Later downloads are loaded within 5 minutes.

### NixOS

Add `geoip-nft` as an input, as described in its README, and extend the configuration of the machine:

```nix
imports = [ inputs.geoip-nft.nixosModules.default ];

services.geoip-nft = {
  enable = true;
  # Required, but has no effect on the data that nft-droplog reads.
  settings.countries = [ "NO" ];
};

# Disable the load service, which nft-droplog does not need. Without its maps in
# the ruleset, the service would fail after each download. Omit this line if your
# firewall rules use geoip-nft to block or allow traffic by country.
systemd.services.geoip-nft-load.enable = false;

services.nft-droplog.settings.ranges_file = "/run/nft-droplog/geoip-nft/ranges.csv";
```

The first download starts about 10 seconds after the configuration is activated. Restart `nft-droplog.service` once after it has finished.

## Overload and failures

The daemon uses at most two CPU cores and, during a write, a third one for `sqlite3`. Together they use at most 512 MB of memory. The daemon handles overload and failures as follows:

| Situation | Effect |
|---|---|
| More than 100,000 flows between two writes (`max_flows`) | Further packets are stored without addresses and ports. The metrics are not affected. |
| A flood matches one rule | The flows of one reason can use only half of `max_flows`. Further packets with that reason are stored without addresses and ports, and packets with other reasons are still stored in full. |
| Packets arrive faster than the daemon can receive them | The excess packets are missing from the metrics and the databases, and `nft_droplog_records_lost_total` counts them. The firewall still drops them. |
| The disk is full or fails | The flows stay in memory, within the limit of `max_flows`, and are written when the disk is available again. The metrics are not affected. |
| The host or the daemon crashes | The flows since the last write are lost. A normal shutdown writes them first. If a query has locked the database, the daemon waits for it for up to 40 seconds. |
| A database is damaged | The file is renamed, and a new one is created. |

A flood makes each write larger, but does not cause more writes. With the default settings, a permanent flood from forged addresses can fill about 3 GB a day, and older databases are then deleted before the 90 days have passed.

### Throughput

The flood test of this repository sends UDP packets from forged addresses, on four CPUs of a virtual machine, to a firewall that drops all of them. The daemon runs on two other CPUs:

| Setup | Packets dropped per second | Packets recorded per second |
|---|---|---|
| No logging | 3.0 million | none |
| `nft-droplog` without a rate limit | 1.0 million | 1.0 million |
| `nft-droplog` with a rate limit of 200,000 per second | 2.4 million | 196,000 |

Recorded packets are included in the metrics. Because of the forged addresses, almost every packet is a new flow. Most of them therefore exceed `max_flows` and are stored without addresses and ports.

Without the rate limit, the daemon missed up to 16% of the logged packets in some runs. With it, the daemon missed none and used 0.6 CPU cores. Four cores instead of two did not increase the number of recorded packets in either case, because each NFLOG group has a single queue in the kernel and is received by a single thread.

## Comparison with ulogd

[ulogd](https://www.netfilter.org/projects/ulogd/) is the usual program for receiving NFLOG packets and can also store them in SQLite. `nft-droplog` is significantly more efficient, because it does not write a row for every packet:

- **ulogd** inserts one row per packet, each in a transaction of its own. On a disk, this limits it to a few hundred packets per second, so the database has to be in RAM to keep up with more.
- **`nft-droplog`** combines the packets into flows in memory and writes one row per flow, all in one transaction every 5 minutes. The database can therefore be on a disk.

In the [throughput test](#throughput), ulogd recorded 87,000 packets per second with its database in RAM, and `nft-droplog` 1.0 million. With the rate limit, `nft-droplog` recorded 196,000, and the firewall dropped 2.4 million packets per second instead of 1.4 million.

`nft-droplog` also has these advantages:

- It exports metrics. ulogd needs a separate exporter that reads the database.
- It reports how many packets it missed during a flood.
- It deletes old databases. With ulogd, this needs a separate job.
- It adds the country of the source address, with the data of `geoip-nft`.

Use ulogd if you need each packet as a separate row, other output formats such as PCAP, JSON or PostgreSQL, or connection tracking events. Both can run at the same time with different NFLOG groups.

## Security

The daemon parses data from hostile packets, so it runs as an unprivileged user in a systemd sandbox. It starts with a single capability, `CAP_NET_ADMIN`, which NFLOG requires. Because this capability also permits changes to the network configuration, the daemon drops it once it has opened the NFLOG groups and before it processes any packets.

`sqlite3` runs as the same user in the same sandbox. It is only started after the capability has been dropped, so it does not inherit any capabilities. Its safe mode prevents SQL statements from running programs or opening other files.

## Development

Build the daemon without cgo, because it otherwise cannot drop its capability after startup:

```sh
CGO_ENABLED=0 go build
```

Run the tests:

```sh
go test ./...
nix flake check       # also runs the service in a virtual machine
nix build -L .#flood  # measures the throughput of a flood
```

The only Go module besides the standard library is `golang.org/x/sys`, for the netlink socket. The daemon writes to the databases through the `sqlite3` program of the distribution, so updates of SQLite do not require a new release of `nft-droplog`. The tests also need `sqlite3`.

To make a release, set the version in `nix/package.nix` and in the [NixOS example](#nixos) of this file, and push a matching tag, such as `v0.1.0`.

## Licence

[MIT](LICENSE)
