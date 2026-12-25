# Measures how fast the kernel can drop packets while different programs record
# them. pktgen sends from one CPU for each veth pair, and the packets are dropped
# on the same CPU in another network namespace. The rate of drops therefore shows
# what logging costs in the packet path. The recorder runs on the CPUs that pktgen
# does not use.
{
  lib,
  testers,
  writeText,
  callPackage,
  ulogd,
  sqlite,
  nftables,
  curl,
}:

let
  droplog = callPackage ./package.nix { };

  droplogConfig =
    groups:
    writeText "nft-droplog.toml" ''
      groups = ${builtins.toJSON groups}
      [store]
      dir = "/run/capture"
      commit_interval = "2s"
    '';

  ulogdConfig = writeText "ulogd.conf" ''
    [global]
    logfile="/run/ulogd.log"
    stack=drop1:NFLOG,base1:BASE,ip2str1:IP2STR,sqlite3drops:SQLITE3
    [drop1]
    group=100
    numeric_label=0
    [sqlite3drops]
    db="/run/capture/drops.db"
    table="drops"
  '';

  ulogdSchema = writeText "ulogd.sql" ''
    PRAGMA page_size=512;
    CREATE TABLE drops (oob_time_sec INTEGER, oob_time_usec INTEGER, oob_prefix TEXT, oob_family INTEGER,
      ip_saddr_str TEXT, ip_daddr_str TEXT, ip_protocol INTEGER, udp_sport INTEGER, udp_dport INTEGER, ip_totlen INTEGER);
    PRAGMA journal_mode=WAL;
  '';

  log = group: "log prefix \"flood\" group ${toString group} snaplen 64";
  ruleset =
    name: rules:
    writeText "${name}.nft" ''
      flush ruleset
      table inet filter {
        counter seen { }
        chain prerouting {
          type filter hook prerouting priority raw;
          meta l4proto != udp accept
          counter name seen
          ${rules}
        }
      }
    '';
  rulesets = lib.mapAttrs ruleset {
    unlogged = "drop";
    logged = "${log 100} drop";
    split = ''
      udp dport & 1 == 1 ${log 101} drop
      ${log 100} drop'';
    capped = ''
      limit rate 200000/second burst 5000 packets ${log 100}
      drop'';
  };
in
testers.runNixOSTest {
  name = "nft-droplog-flood";

  nodes.machine = {
    virtualisation.cores = 6;
    virtualisation.memorySize = 2048;
    boot.kernelModules = [ "pktgen" ];
    environment.systemPackages = [
      droplog
      ulogd
      sqlite
      nftables
      curl
    ];
  };

  testScript = ''
    import re, time

    SECONDS = 2
    rulesets = {${lib.concatStrings (lib.mapAttrsToList (n: f: "'${n}': '${f}', ") rulesets)}}
    ns = "ip netns exec sink "

    def pktgen(file, *commands):
        for command in commands:
            machine.succeed(f"echo '{command}' > /proc/net/pktgen/{file}")

    def seen():
        out = machine.succeed(ns + "nft list counter inet filter seen")
        return int(re.findall(r"packets (\d+)", out)[0])

    def cpu(unit):
        return int(machine.succeed(f"systemctl show -p CPUUsageNSec --value {unit}")) / 1e9

    def metrics():
        text = machine.succeed(ns + "curl -s localhost:9101/metrics")
        def total(name):
            return sum(float(v) for v in re.findall(rf"^nft_droplog_{name}(?:{{.*}})? (\S+)$", text, re.M))
        memory = int(machine.succeed("systemctl show -p MemoryPeak --value recorder"))
        return total("records_total"), total("records_lost_total"), total("packets_combined_total"), memory / 2**20

    def configure(threads, forged):
        for cpu_index in range(6):
            pktgen(f"kpktgend_{cpu_index}", "rem_device_all")
        for i in range(threads):
            pktgen(f"kpktgend_{i}", f"add_device src{i}")
            mac = machine.succeed(ns + f"cat /sys/class/net/dst{i}/address").strip()
            source = ["src_min 11.0.0.0", "src_max 11.255.255.255", "flag IPSRC_RND"] if forged else [f"src_min 11.0.0.{i + 1}", f"src_max 11.0.0.{i + 1}"]
            pktgen(f"src{i}", "count 0", "clone_skb 0", "pkt_size 60", "delay 0", "dst 10.0.0.1", f"dst_mac {mac}",
                   "udp_src_min 53", "udp_src_max 53", "udp_dst_min 1000", "udp_dst_max 1003", "flag UDPDST_RND", *source)

    def start_flood():
        machine.execute("echo start > /proc/net/pktgen/pgctrl &")

    def stop_flood():
        machine.succeed("echo stop > /proc/net/pktgen/pgctrl")

    def start_recorder(recorder):
        machine.succeed("rm -rf /run/capture; mkdir /run/capture")
        if recorder == "ulogd":
            machine.succeed("sqlite3 /run/capture/drops.db < ${ulogdSchema}")
            command = "ulogd -c ${ulogdConfig}"
        elif recorder == "droplog-2":
            command = "nft-droplog run -config ${
              droplogConfig [
                100
                101
              ]
            }"
        else:
            command = "nft-droplog run -config ${droplogConfig [ 100 ]}"
        machine.succeed(f"systemd-run --unit recorder -p CPUAffinity=4,5 -E GOMAXPROCS=2 -E PATH=$PATH {ns}{command}")
        if recorder != "ulogd":
            machine.wait_until_succeeds(ns + "curl -sf localhost:9101/metrics", timeout=20)
        else:
            machine.succeed("sleep 1")
        machine.succeed("systemctl is-active recorder")

    machine.wait_for_unit("multi-user.target")
    # The test driver selects acpi_pm. Each read of that clock exits the virtual
    # machine, and pktgen, NFLOG and nft limits read the clock for every packet.
    machine.succeed("echo kvm-clock > /sys/devices/system/clocksource/clocksource0/current_clocksource")
    machine.succeed("ip netns add sink", ns + "ip link set lo up")
    for i in range(4):
        machine.succeed(f"ip link add src{i} type veth peer name dst{i} netns sink",
                        f"ip link set src{i} up", ns + f"ip link set dst{i} up")

    results = []
    basic = [("unlogged", None), ("logged", "ulogd"), ("logged", "droplog")]
    more = [("logged", None), ("split", "droplog-2"), ("capped", "droplog")]
    for threads, forged, scenarios in [(1, True, basic), (4, False, basic[1:]), (4, True, basic + more)]:
        configure(threads, forged)
        for rules, recorder in scenarios:
            machine.succeed(ns + f"nft -f {rulesets[rules]}")
            if recorder:
                start_recorder(recorder)
            flood_began = time.time()
            start_flood()
            time.sleep(1)
            packets, began = seen(), time.time()
            busy = cpu("recorder") if recorder else 0
            time.sleep(SECONDS)
            elapsed = time.time() - began
            rate = (seen() - packets) / elapsed
            busy = (cpu("recorder") - busy) / elapsed if recorder else 0
            stop_flood()
            duration = time.time() - flood_began
            time.sleep(1)
            stored = lost = combined = memory = 0
            if recorder == "ulogd":
                stored = int(machine.succeed("sqlite3 /run/capture/drops.db 'SELECT count(*) FROM drops'"))
                lost = seen() - stored
            elif recorder:
                stored, lost, combined, memory = metrics()
            if recorder:
                machine.succeed("systemctl stop recorder")
                machine.execute("systemctl reset-failed recorder")
            results.append(f"{threads} {'forged' if forged else 'fixed ':6} {rules:9} {str(recorder):10} "
                           f"{rate / 1e3:8.0f} {stored / duration / 1e3:9.0f} {100 * lost / max(1, stored + lost):6.1f} {busy:6.2f} {combined / 1e6:9.2f} {memory:7.0f}")

    with subtest("the recorder starts during a flood"):
        configure(4, True)
        machine.succeed(ns + f"nft -f {rulesets['logged']}")
        start_flood()
        for _ in range(3):
            start_recorder("droplog")
            machine.succeed("systemctl stop recorder")
        stop_flood()

    print("RESULT cpus source rules recorder  dropped_k/s recorded_k/s lost_% cpu combined_M peak_MB")
    for line in results:
        print("RESULT", line)
  '';
}
