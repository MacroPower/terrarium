{
  lib,
  pkgs,
  terrarium,
  ...
}:
let
  testImage = pkgs.dockerTools.buildLayeredImage {
    name = "terrarium-test";
    tag = "latest";
    contents = pkgs.buildEnv {
      name = "test-image-env";
      paths = [ pkgs.curl pkgs.cacert pkgs.nginx pkgs.openssl pkgs.coreutils ];
      pathsToLink = [ "/bin" "/etc" "/lib" "/share" ];
    };
    # Minimal passwd/group so nginx can resolve user "nobody".
    fakeRootCommands = ''
      mkdir -p ./etc ./tmp ./var/log/nginx
      echo 'root:x:0:0:root:/root:/bin/false' > ./etc/passwd
      echo 'nobody:x:65534:65534:nobody:/nonexistent:/bin/false' >> ./etc/passwd
      echo 'root:x:0:' > ./etc/group
      echo 'nobody:x:65534:' >> ./etc/group
      echo 'nogroup:x:65533:' >> ./etc/group
    '';
    config.Env = [ "PATH=/bin" ];
  };
in
{
  environment.systemPackages = [ terrarium pkgs.envoy-bin pkgs.nginx pkgs.socat pkgs.openssl pkgs.curl pkgs.nerdctl pkgs.cni-plugins pkgs.conntrack-tools pkgs.strace pkgs.perf ];

  # Containerd for running bridge-networked test containers.
  virtualisation.containerd.enable = true;

  # Docker (rootful + rootless). Both daemons give their containers
  # 1.1.1.1 as the DNS server. Terrarium redirects the DNS queries of a
  # container to its DNS proxy on 127.0.0.1:53 whatever their
  # destination, so the specific IP is cosmetic, and 1.1.1.1 is
  # convenient.
  #
  # The VM forwards the queries of a rootful container from the kernel
  # bridge, so the nat_prerouting chain DNATs them (addNATPreRouting and
  # addUnrestrictedNATPreRouting in firewall/chains.go). Under a blocked
  # policy, the FORWARD chain drops them instead.
  #
  # The rootful daemon needs the setting for user-defined networks,
  # whose containers query the embedded DNS server of Docker. Without
  # the setting, that server sends the queries to the nameserver in
  # /etc/resolv.conf of the VM. It sends them from the network namespace
  # of the VM instead of from the network namespace of the container
  # (dialExtDNS in daemon/libnetwork/resolver.go of moby). The server is
  # part of the daemon, and the daemon runs as root. The nat_output
  # chain accepts the packets of root before the DNS redirect
  # (addDNSRedirect in firewall/chains.go), so those queries skip the
  # DNS proxy.
  #
  # The rootless daemon runs under RootlessKit. This file does not
  # select a network driver for RootlessKit, so dockerd-rootless.sh
  # picks slirp4netns. The docker package of nixpkgs puts slirp4netns on
  # the PATH of that script. slirp4netns runs in the VM as an
  # unprivileged user and sends the queries of a rootless container from
  # its own socket. The nat_output chain redirects those queries
  # (addDNSRedirect in firewall/chains.go).
  #
  # The rootless daemon gets the same setting, so that the containers of
  # both daemons name the same DNS server. Without the setting, the
  # queries of rootless containers go to 10.0.2.3, the built-in DNS
  # address of slirp4netns. The setting does not work around a fault of
  # that address.
  #
  # Rootful dockerd attaches to the system containerd socket above
  # (moby/daemon.go systemContainerdRunning check) using the "moby"
  # namespace, so nerdctl's "default"-namespace test fixtures stay
  # isolated. Rootless runs its own bundled containerd under
  # /run/user/<uid>/docker/containerd/containerd.sock.
  virtualisation.docker = {
    enable = true;
    daemon.settings.dns = [ "1.1.1.1" ];
    rootless = {
      enable = true;
      setSocketVariable = true;
      daemon.settings.dns = [ "1.1.1.1" ];
    };
  };

  # br_netfilter forces bridged L2 frames through netfilter inet hooks
  # so terrarium's nftables rules see container-to-container traffic.
  boot.kernelModules = [ "br_netfilter" ];
  boot.kernel.sysctl = {
    "net.bridge.bridge-nf-call-iptables" = 1;
    "net.bridge.bridge-nf-call-ip6tables" = 1;
    "net.ipv4.ip_forward" = 1;
    # route_localnet on default ensures dynamically-created interfaces
    # (cni0, veth*) inherit the setting. Required for DNAT to 127.0.0.1
    # on bridge interfaces.
    "net.ipv4.conf.default.route_localnet" = 1;
    # The reverse path filter of the kernel must be off for the bridge
    # ports of containers (veth*). Terrarium takes the forwarded UDP of
    # a container away from the bridge, so the packet arrives on the
    # bridge port. The port has no IPv4 address, and the kernel then
    # drops the packet in strict mode and in loose mode. New interfaces
    # inherit the "default" value. The glob replaces the
    # "net.ipv4.conf.*.rp_filter = 2" line of systemd's 50-default.conf,
    # which udev applies to each interface that appears.
    "net.ipv4.conf.default.rp_filter" = 0;
    "net.ipv4.conf.*.rp_filter" = 0;
    # Pinned for jail confinement assertions. Without these, a future
    # kernel default change (e.g., ptrace_scope=0) could mask a silent
    # regression where a positive cap test passes without the cap
    # actually being granted.
    "kernel.yama.ptrace_scope" = 1;
    "kernel.dmesg_restrict" = 1;
    "kernel.perf_event_paranoid" = 2;
  };

  # Terrarium handles egress only; the host firewall manages inbound
  # filtering. checkReversePath must be "loose" for TPROXY and
  # br_netfilter routing. extraInputRules accepts terrarium's intercepted
  # traffic patterns: DNATted bridge-container traffic and TPROXY-marked
  # forwarded packets.
  networking.firewall = {
    enable = true;
    checkReversePath = "loose";
    allowedTCPPorts = [ 22 ]; # SSH for Lima guest agent
    extraInputRules = ''
      ct status dnat accept
      meta mark & 0x1 == 0x1 accept
    '';
    # TPROXY-marked forwarded packets use policy routing table 100
    # (local default dev lo), which changes the FIB reverse path
    # result. Without this exception, the rpfilter chain drops them
    # because fib saddr . mark resolves via table 100 instead of main.
    extraReversePathFilterRules = ''
      meta mark & 0x1 == 0x1 accept
    '';
  };

  # CNI bridge network for test containers. ipMasq is disabled to
  # avoid MASQUERADE rules that could interact with terrarium's
  # nftables table.
  environment.etc."cni/net.d/10-bridge.conflist".text = builtins.toJSON {
    cniVersion = "1.0.0";
    name = "bridge";
    plugins = [
      {
        type = "bridge";
        bridge = "cni0";
        isGateway = true;
        ipMasq = false;
        ipam = {
          type = "host-local";
          ranges = [ [ { subnet = "172.20.0.0/16"; gateway = "172.20.0.1"; } ] ];
          routes = [ { dst = "0.0.0.0/0"; } ];
        };
      }
      { type = "portmap"; capabilities = { portMappings = true; }; }
      { type = "loopback"; }
    ];
  };

  # Second bridge network on a separate subnet for the tests of
  # forwarded TCP between two networks. The VM kernel routes the
  # traffic from the default bridge (172.20.0.0/16) to this subnet at
  # L3. The NAT PREROUTING chain sends the TCP to Envoy on the ports
  # that Envoy proxies, except the TCP that a CIDR rule or an FQDN rule
  # without ports allows. The FORWARD chain evaluates the other TCP.
  environment.etc."cni/net.d/20-tproxy-test.conflist".text = builtins.toJSON {
    cniVersion = "1.0.0";
    name = "tproxy-test";
    plugins = [
      {
        type = "bridge";
        bridge = "br-tproxy";
        isGateway = true;
        ipMasq = false;
        ipam = {
          type = "host-local";
          ranges = [ [ { subnet = "172.21.0.0/16"; gateway = "172.21.0.1"; } ] ];
          routes = [ { dst = "0.0.0.0/0"; } ];
        };
      }
      { type = "portmap"; capabilities = { portMappings = true; }; }
      { type = "loopback"; }
    ];
  };

  # Pre-load the test container image into containerd.
  systemd.services.load-test-image = {
    after = [ "containerd.service" ];
    requires = [ "containerd.service" ];
    wantedBy = [ "multi-user.target" ];
    serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
      TimeoutStartSec = "60s";
      ExecStartPre = "${pkgs.writeShellScript "wait-containerd" ''
        for i in $(seq 1 30); do
          ${pkgs.nerdctl}/bin/nerdctl version >/dev/null 2>&1 && exit 0
          sleep 1
        done
        exit 1
      ''}";
      ExecStart = "${pkgs.nerdctl}/bin/nerdctl load -i ${testImage}";
    };
  };

  # Boot-time deny-all firewall. This table loads before terrarium
  # starts and blocks all non-loopback traffic. Terrarium replaces it
  # with policy-based rules on startup. If terrarium never starts,
  # crashes, or is stopped, the deny-all rules remain in the kernel.
  networking.nftables = {
    enable = true;
    tables.terrarium = {
      family = "inet";
      content = ''
        chain output {
          type filter hook output priority filter; policy drop;
          oifname "lo" accept
          ct state established,related accept
        }
      '';
    };
  };

  # Prevent nixos-rebuild switch from restarting lima-init or its
  # dependent lima-guestagent. This allows the provisioning script
  # (which runs inside lima-init) to call switch without killing itself.
  systemd.services.lima-init.restartIfChanged = lib.mkForce false;
  systemd.services.lima-guestagent.restartIfChanged = lib.mkForce false;

  # Test user (UID 1000) for container assertion commands.
  users.users.testuser = {
    isNormalUser = true;
    uid = 1000;
  };

  # Envoy user (UID 1001) matching Terrarium's default.
  users.users.envoy = {
    isSystemUser = true;
    uid = 1001;
    group = "envoy";
  };
  users.groups.envoy = { };

  # Terrarium VM-wide network filter daemon.
  systemd.services.terrarium = {
    description = "Terrarium VM-wide network filter daemon";
    after = [ "network-online.target" "nftables.service" "dnsmasq.service" ];
    wants = [ "network-online.target" "dnsmasq.service" ];
    wantedBy = [ "multi-user.target" ];
    environment = {
      # Terrarium resolves default paths from XDG and HOME. Point
      # these at writable directories so the daemon does not attempt
      # writes under /home.
      #
      # The daemon keeps the CA key in $XDG_DATA_HOME/terrarium/ca and
      # the leaf keys in $XDG_DATA_HOME/terrarium/certs. The
      # terrarium.workload profile denies reads in those two
      # directories by their paths. When you change XDG_DATA_HOME, or
      # pass --ca-dir or --certs-dir to the daemon, change the read
      # rules of lima/terrarium-workload.profile to the new
      # directories.
      HOME = "/var/lib/terrarium";
      XDG_DATA_HOME = "/var/lib/terrarium";
      XDG_STATE_HOME = "/var/lib/terrarium";
    };

    path = [ pkgs.envoy-bin ];

    serviceConfig = {
      Type = "notify";
      # Seed the mutable config from the NixOS-managed default if it
      # does not already exist. Tests overwrite this file at runtime.
      ExecStartPre = pkgs.writeShellScript "terrarium-seed-config" ''
        if [ ! -f /var/lib/terrarium/config.yaml ]; then
          cp /etc/terrarium/config.yaml /var/lib/terrarium/config.yaml
        fi
      '';
      ExecStart = pkgs.writeShellScript "terrarium-daemon" ''
        exec ${terrarium}/bin/terrarium daemon \
          --config="$TERRARIUM_CONFIG" \
          --exclude-dns-uids="$(${pkgs.coreutils}/bin/id -u dnsmasq)" \
          --pid-file=/run/terrarium/terrarium.pid
      '';
      ExecReload = pkgs.writeShellScript "terrarium-reload" ''
        exec ${terrarium}/bin/terrarium daemon reload \
          --config="$TERRARIUM_CONFIG" \
          --pid-file=/run/terrarium/terrarium.pid
      '';
      EnvironmentFile = "/etc/environment";
      RuntimeDirectory = "terrarium";
      StateDirectory = "terrarium";
      WatchdogSec = "30s";
      Restart = "always";
      RestartSec = "5s";
      StartLimitBurst = 0;
    };
  };

  # Terrarium egress policy, applied on every boot.
  # Edit and run `task lima:rebuild` to apply changes.
  environment.etc."terrarium/config.yaml".text = builtins.toJSON {
    logging = {
      firewall.enabled = true;
    };
    egress = [
      {
        toFQDNs = [
          { matchName = "jacobcolvin.com"; }
          { matchPattern = "*.jacobcolvin.com"; }
          { matchName = "cache.nixos.org"; }
        ];
        toPorts = [
          {
            ports = [
              { port = "443"; protocol = "TCP"; }
              { port = "80"; protocol = "TCP"; }
            ];
          }
        ];
      }
    ];
  };

  # Harden SSH: disable root login and password auth. Lima's guest
  # agent connects as the default user, not root.
  services.openssh.settings = {
    PermitRootLogin = "no";
    PasswordAuthentication = false;
    KbdInteractiveAuthentication = false;
  };

  # Guard table: a separate nftables table the terrarium daemon never
  # touches. The daemon manages only the tables named "terrarium". This
  # provides deny-all egress when the daemon's table is absent --
  # during the brief startup window when the daemon deletes the
  # boot-time table before applying its own, or if someone manually
  # deletes the terrarium table.
  #
  # Priority 10 fires after the daemon's filter output chain
  # (priority 0). The daemon's output chain sets fwmark bit 0x2 on
  # every packet that enters policy evaluation. Accepted packets carry
  # this bit to the guard; dropped packets never reach here. The guard
  # checks this single bit instead of enumerating terrarium-internal
  # details (UIDs, TPROXY mark, ICMP).
  #
  # ct state established,related appears after the mark check so that
  # established connections survive daemon restart (graceful draining)
  # even without the mark.
  networking.nftables.tables.terrarium-guard = {
    family = "inet";
    content = ''
      chain output {
        type filter hook output priority 10; policy accept;
        ip daddr 127.0.0.0/8 accept
        ip6 daddr ::1 accept
        meta mark & 0x2 == 0x2 accept
        ct state established,related accept
        # Allow dnsmasq to forward DNS queries to the upstream resolver.
        # dnsmasq runs as a dedicated user (not root) and must reach the
        # Lima gateway when the terrarium daemon is not running.
        udp dport 53 accept
        tcp dport 53 accept
        drop
      }
    '';
  };

  # Ensure the CA certificate directory exists for terrarium's
  # installCA, which copies the MITM CA cert here at runtime.
  systemd.tmpfiles.rules = [
    "d /usr/local/share/ca-certificates 0755 root root -"
    "f /etc/dnsmasq-hosts 0644 root root -"
  ];

  # Local DNS forwarder for e2e tests. Listens on a separate loopback
  # address (127.0.0.53) to avoid conflicting with terrarium's DNS
  # proxy on 127.0.0.1:53. The test driver writes hostname entries to
  # /etc/dnsmasq-hosts and reloads dnsmasq before restarting terrarium.
  # The Lima DHCP gateway IP (192.168.5.3) varies by network mode.
  services.dnsmasq = {
    enable = true;
    resolveLocalQueries = false;
    settings = {
      listen-address = "127.0.0.53";
      bind-interfaces = true;
      server = [ "192.168.5.2" ];
      addn-hosts = "/etc/dnsmasq-hosts";
    };
  };

  # Point resolv.conf at dnsmasq. The terrarium daemon reads
  # /etc/resolv.conf to discover 127.0.0.53 as its upstream DNS, then
  # starts its own proxy on 127.0.0.1:53. DNS is intercepted via
  # nftables NAT REDIRECT, so resolv.conf is never modified.
  networking.nameservers = lib.mkForce [ "127.0.0.53" ];

  # Install the e2e test CA into the system trust store so Envoy's MITM
  # DFP cluster validates upstream TLS connections signed by this CA.
  security.pki.certificateFiles = [ ./test-ca.pem ];

  # AppArmor profile for workloads launched via `terrarium jail`. The
  # profile transition attaches on execve, not UID, so admin paths like
  # lima-init and `nixos-rebuild switch` stay unconfined. See
  # lima/terrarium-workload.profile for the policy body.
  #
  # killUnconfinedConfinables = false avoids killing already-running
  # processes when AppArmor first activates. This matters for
  # `task lima:rebuild` against an existing VM (terrarium and envoy
  # are already running); fresh-boot paths (task lima:image ->
  # limactl delete terrarium -> task lima:create) have no
  # pre-existing confinable processes, so the flag is irrelevant there.
  security.apparmor = {
    enable = true;
    killUnconfinedConfinables = false;
    policies."terrarium.workload" = {
      profile = builtins.readFile ./terrarium-workload.profile;
      state = "enforce";
    };
  };

  # Expose the profile source at a deterministic path so the e2e
  # `apparmor_profile_parses` assertion has a stable file to lint.
  environment.etc."terrarium/terrarium-workload.profile".source =
    ./terrarium-workload.profile;

  # Kernel integrity lockdown is required to backstop the profile's
  # defense against /dev/mem, /dev/kmem, and kernel-module loads. This
  # is a *boot* parameter -- `nixos-rebuild switch` does not reload it.
  # Activating it requires `task lima:image` -> `limactl delete terrarium`
  # -> `task lima:create`.
  boot.kernelParams = [ "lockdown=integrity" ];

  # Fail a unit when the kernel does not enforce the terrarium.workload
  # profile. `terrarium jail` refuses to start a workload without the
  # profile, and the unit reports the missing profile before a workload
  # needs it.
  #
  # The unit also fails on a kernel that does not mediate unix sockets,
  # because `terrarium jail` refuses to start a workload on that kernel
  # too. Kernels before Linux 6.17 load the profile and do not check
  # its deny rules on the systemd, D-Bus, and Nix daemon sockets. The
  # kernel feature `network_v9/af_unix` reads `yes` when the kernel
  # checks them.
  #
  # The check is a systemd unit that starts after apparmor.service,
  # because that service loads the profiles. An activation script runs
  # too early. At boot it runs before systemd starts a unit, and during
  # `nixos-rebuild switch` it runs before the switch reloads
  # apparmor.service.
  #
  # The check reads the profile list of the kernel, not the state of
  # apparmor.service. systemd skips that service without an error when
  # AppArmor is off in the running kernel (ConditionSecurity=apparmor).
  # AppArmor is off when the VM booted with a kernel command line that
  # does not name it. `nixos-rebuild switch` does not change the
  # command line of the running kernel.
  #
  # The pattern accepts the profile name with and without the
  # `:root://` namespace prefix, because `terrarium jail` accepts both
  # names.
  #
  # The unit does not set RemainAfterExit, so it is inactive after each
  # run. `nixos-rebuild switch` starts each active target again after
  # it reloads and restarts the changed units, and multi-user.target
  # then starts the inactive unit. So the check runs at each boot and
  # at each switch. After a boot, `systemctl --failed` lists the unit
  # when the check failed. The switch exits with a non-zero status when
  # the unit fails, and `task lima:rebuild` then fails.
  systemd.services.terrarium-profile-check = {
    description = "Check that the kernel enforces the terrarium.workload AppArmor profile";
    after = [ "apparmor.service" ];
    wants = [ "apparmor.service" ];
    wantedBy = [ "multi-user.target" ];
    serviceConfig = {
      Type = "oneshot";
      ExecStart = pkgs.writeShellScript "terrarium-profile-check" ''
        profiles=/sys/kernel/security/apparmor/profiles
        if [ ! -e "$profiles" ]; then
          echo "AppArmor is not enabled in the running kernel" >&2
          exit 1
        fi
        feature=/sys/kernel/security/apparmor/features/network_v9/af_unix
        if ! ${pkgs.gnugrep}/bin/grep -qx yes "$feature" 2>/dev/null; then
          echo "the kernel does not mediate unix sockets (AppArmor feature network_v9/af_unix)" >&2
          exit 1
        fi
        if ! ${pkgs.gnugrep}/bin/grep -qxE '(:root://)?terrarium\.workload \(enforce\)' "$profiles"; then
          echo "the kernel does not enforce the terrarium.workload AppArmor profile" >&2
          exit 1
        fi
      '';
    };
  };
}
