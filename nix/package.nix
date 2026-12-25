{ lib, buildGoModule }:

buildGoModule (finalAttrs: {
  pname = "nft-droplog";
  version = "0.1.0-rc1";

  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../go.mod
      ../go.sum
      ../contrib
      (lib.fileset.fileFilter (file: file.hasExt "go") ../.)
    ];
  };
  vendorHash = "sha256-RLtl07ItgD0520wmC5Fs9cQmkvTH4iB+MVySXkdTsB4=";

  env.CGO_ENABLED = 0;
  ldflags = [
    "-s"
    "-X main.version=${finalAttrs.version}"
  ];

  # The module uses this unit too, so that both ways to install the daemon run it
  # with the same limits.
  postInstall = ''
    install -Dm644 -t $out/lib/systemd/system contrib/systemd/*
    substituteInPlace $out/lib/systemd/system/*.service \
      --replace-fail /usr/local/bin/nft-droplog $out/bin/nft-droplog
  '';

  meta = {
    description = "Record packets dropped by nftables, with Prometheus metrics and SQLite storage";
    homepage = "https://github.com/rungekutta1942/nft-droplog";
    license = lib.licenses.mit;
    mainProgram = "nft-droplog";
    platforms = lib.platforms.linux;
  };
})
