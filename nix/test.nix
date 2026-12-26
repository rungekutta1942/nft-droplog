# Runs the module with real drops from another network namespace, so the unit runs
# with its real limits.
{
  testers,
  writeText,
  sqlite,
  curl,
  prometheus,
  module,
}:

let
  ranges = writeText "ranges.csv" ''
    # The addresses of the sender are in Norway.
    10.0.0.0,10.0.0.255,NO
  '';
in
testers.runNixOSTest {
  name = "nft-droplog";

  nodes.machine = {
    imports = [ module ];

    services.nft-droplog = {
      enable = true;
      settings = {
        ranges_file = "/run/nft-droplog/geoip-nft/ranges.csv";
        store.commit_interval = "1h";
      };
    };
    environment.systemPackages = [
      sqlite
      curl
      prometheus.cli
    ];
    # The same permissions as those of the state directory of geoip-nft
    systemd.tmpfiles.rules = [
      "d /var/lib/private 0700 root root"
      "d /var/lib/private/geoip-nft 0755 nobody nogroup"
      "C /var/lib/private/geoip-nft/ranges.csv 0644 nobody nogroup - ${ranges}"
    ];
    systemd.services.nft-droplog.after = [ "systemd-tmpfiles-setup.service" ];

    networking.nftables.enable = true;
    networking.nftables.ruleset = ''
      table inet filter {
        chain input {
          type filter hook input priority filter;
          udp dport 7000-7999 log prefix "test" group 100 snaplen 64 drop
        }
      }
    '';
  };

  testScript = ''
    import re

    def send(port, count=1):
        machine.succeed(f"ip netns exec sender bash -c 'for i in $(seq {count}); do echo x > /dev/udp/10.0.0.1/{port}; done'")
        machine.sleep(2)  # the kernel holds records for up to one second

    def query(statement):
        return machine.succeed(f"sqlite3 -bail /var/lib/nft-droplog/drops-????-??-??.db \"{statement}\"").strip()

    def packets(port):
        return query(f"SELECT coalesce(sum(packets), 0) FROM drops WHERE dport = {port}")

    def metric(line):
        machine.succeed(f"curl -sf localhost:9101/metrics | grep -xF '{line}'")

    machine.wait_for_unit("nft-droplog.service")
    machine.succeed(
        "ip netns add sender",
        "ip link add veth0 type veth peer name eth0 netns sender",
        "ip addr add 10.0.0.1/24 dev veth0", "ip link set veth0 up",
        "ip -n sender link set eth0 address 02:00:00:00:00:01",
        "ip -n sender addr add 10.0.0.2/24 dev eth0", "ip -n sender link set eth0 up",
    )
    machine.sleep(1)

    with subtest("reload writes the flows to disk"):
        send(7001, 3)
        machine.succeed("systemctl reload nft-droplog")
        columns = "reason, interface, country, proto, src, dst, dport, mac"
        row = query(f"SELECT DISTINCT {columns} FROM drops WHERE dport = 7001")
        assert row == "test|veth0|NO|udp|10.0.0.2|10.0.0.1|7001|02:00:00:00:00:01", row
        assert packets(7001) == "3"

    with subtest("the metrics start at zero"):
        labels = 'country="NO",country_name="Norway",family="ipv4",interface="veth0",proto="udp",reason="test"'
        metric(f"nft_droplog_packets_total{{{labels}}} 0")
        metric(f"nft_droplog_packets_total{{{labels}}} 3")
        metric('nft_droplog_records_lost_total{group="100"} 0')
        metric("nft_droplog_country_ranges 1")
        machine.succeed("curl -sf localhost:9101/metrics | promtool check metrics")

    with subtest("no thread keeps a capability"):
        status = machine.succeed("cat /proc/$(systemctl show -P MainPID nft-droplog)/task/*/status")
        capabilities = [line for line in status.splitlines() if re.match("Cap(Inh|Prm|Eff|Amb):", line)]
        assert len(capabilities) > 4
        assert all(int(line.split()[1], 16) == 0 for line in capabilities), capabilities

    with subtest("a second daemon cannot take the group"):
        machine.succeed("sed 's/^\\[store\\]/listen = \"localhost:9999\"\\n[store]/' /etc/nft-droplog.toml > /tmp/second.toml")
        output = machine.fail("nft-droplog run -config /tmp/second.toml 2>&1")
        assert "bind to NFLOG group 100: the group is in use by another process" in output, output

    with subtest("stopping writes the flows to disk"):
        send(7002)
        machine.succeed("systemctl stop nft-droplog")
        assert packets(7002) == "1"
        machine.succeed("systemctl start nft-droplog")

    with subtest("stopping waits for a query"):
        send(7007)
        reader = "(echo 'BEGIN; SELECT count(*) FROM drops;'; sleep 15) | sqlite3 /var/lib/nft-droplog/drops-????-??-??.db"
        machine.succeed(f"systemd-run --unit reader -E PATH=$PATH bash -c \"{reader}\"")
        machine.sleep(1)
        machine.succeed("systemctl is-active reader")
        machine.succeed("systemctl stop nft-droplog")
        machine.fail("systemctl is-active reader")
        assert packets(7007) == "1"
        machine.succeed("systemctl start nft-droplog")

    with subtest("the daemon recovers after it was killed"):
        send(7003)
        machine.succeed("systemctl reload nft-droplog")
        machine.succeed("systemctl kill -s KILL nft-droplog")
        machine.wait_until_succeeds("systemctl is-active nft-droplog", timeout=30)
        send(7004)
        machine.succeed("systemctl reload nft-droplog")
        assert packets(7003) == "1"
        assert packets(7004) == "1"

    with subtest("flows stay in memory while the disk is full"):
        machine.succeed("systemctl stop nft-droplog")
        machine.succeed("mount -t tmpfs -o size=1M tmpfs /var/lib/private/nft-droplog")
        machine.succeed("systemctl start nft-droplog")
        machine.execute("dd if=/dev/zero of=/var/lib/private/nft-droplog/fill bs=4k 2>/dev/null")
        send(7005)
        machine.succeed("systemctl reload nft-droplog")
        machine.succeed("journalctl -u nft-droplog | grep 'commit failed, flows stay in memory'")
        send(7006)
        metric("nft_droplog_flows 2")
        # The failed commit deletes the first of these, which makes room for the next.
        machine.succeed("cd /var/lib/private/nft-droplog && mv fill drops-2020-01-01.db && touch drops-2020-01-02.db")
        machine.succeed("systemctl reload nft-droplog")
        machine.succeed("systemctl reload nft-droplog")
        metric("nft_droplog_flows 0")
        assert packets(7005) == "1"
        assert packets(7006) == "1"

    print(machine.succeed("systemd-analyze security --no-pager nft-droplog.service | tail -1"))
    print(machine.succeed("journalctl -u nft-droplog -o cat"))
  '';
}
