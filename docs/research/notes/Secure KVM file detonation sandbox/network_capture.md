# Network capture and containment for the FILia KVM detonation sandbox

Researched 2026-12-17. Scope: how malware sandboxes record every network attempt (internet calls, DNS, LAN scanning) while nothing leaves the machine. Source dates are given where known. Statements without a URL are under Inferences or Gaps.

## 1. No NIC at all vs an isolated virtual NIC with host-side capture

### Takeaway
With no NIC, the guest only ever sees "network unreachable", so the only evidence is guest-side syscall tracing, which a compromised guest can tamper with. An isolated NIC (default-deny, reflected to a sink, captured outside the guest) is how the containment literature and every major sandbox records attempts. The cost is the virtio-net/vhost-net attack surface, which has a real CVE history. To limit it: use QEMU's userspace virtio-net without vhost-net, put the device in a per-VM network namespace, and never bridge it to a physical NIC.

### Cited Findings
- The GQ paper (Kreibich, Weaver, Kanich, Cui, Paxson, IMC 2011, based on six years of operation) recommends this strategy. Start "from a complete default-deny of interaction with the outside world", run the specimen with a "sink server" that accepts arbitrary traffic without meaningfully responding, and have the containment server *reflect all outbound traffic* to it. In the authors' words: "We thus understand the extent to which the specimen comes alive, and can inspect the nature of the attempted communication." — [GQ paper PDF](https://cryptosec.ucsd.edu/miscpapers/IMCGQ.pdf), [MSR listing](https://www.microsoft.com/en-us/research/?p=161706)
- GQ's per-flow verdicts are FORWARD, LIMIT, DROP, REDIRECT, REFLECT and REWRITE. Inmates are isolated at the link layer, and each inmate gets a unique VLAN ID enforced by physical or virtual switches. The simplest catch-all sink is "a mere 100 lines of code". All containment activity is recorded by a Bro/Zeek analyzer. — [GQ paper](https://cryptosec.ucsd.edu/miscpapers/IMCGQ.pdf)
- GQ also warns that malware "changes its behavior once it detects suspiciously diminishing connectivity". This is why sandboxes answer traffic with a sink or fake services instead of silently dropping it. — [GQ paper](https://cryptosec.ucsd.edu/miscpapers/IMCGQ.pdf)
- Attack surface of the NIC device model:
  - CVE-2019-14835 is a vhost-net guest-to-host kernel escape during live migration. Red Hat's mitigation is to disable vhost-net per guest or blacklist `vhost_net`, at a performance cost. — [Red Hat](https://access.redhat.com/security/vulnerabilities/kernel-vhost), [RH Bugzilla](https://bugzilla.redhat.com/show_bug.cgi?id=1750727)
  - CVE-2022-26353 is a QEMU virtio-net flaw: a malicious privileged guest could crash QEMU or possibly execute code in the QEMU process. — [Red Hat CVE-2022-26353](https://access.redhat.com/security/cve/CVE-2022-26353)
  - CVE-2021-3748 is a QEMU virtio-net use-after-free with guest-to-QEMU code execution potential. — [ManageEngine CVE-2021-3748](https://www.manageengine.com/vulnerability-management/vulnerability-database/CVE-2021-3748.html)
  - CVE-2023-6693 is a QEMU virtio-net stack overflow in the TX flush path. — [Rapid7](https://www.rapid7.com/db/vulnerabilities/cve-2023-6693/)
  - A November 2026 news report describes a public PoC for a vhost IOTLB caching flaw. It needs a vhost device with a vIOMMU and ring-reset, and its advice is to restrict access to vhost device nodes. I could not verify the CVE number against NVD or Red Hat. — [Cyber Security News (unverified)](https://cybersecuritynews.com/poc-released-for-linux-vhost-flaw/)
- Firecracker's jailer can join a given network namespace (`--netns`, `setns(fd, CLONE_NEWNET)`) before dropping privileges. It creates a private `/dev/net/tun` node inside the chroot, so the TAP lives inside a dedicated namespace. — [Firecracker jailer.md](https://github.com/firecracker-microvm/firecracker/blob/main/docs/jailer.md)

### Inferences
- **Recommended default: give the VM a NIC, but put it in a sealed network namespace per VM.** No NIC gives no host-side evidence of attempts. For a scanner whose goal is to detect behaviour, a DNS query or a SYN that is never seen is a missed detection. The GQ default-deny plus reflect-to-sink model fits FILia's "nothing leaves" rule exactly, because FILia never needs the FORWARD verdict.
- **Reduce NIC attack surface:**
  - Use QEMU's userspace virtio-net backend without `vhost=on`. A device-model bug then lands in a seccomp- and namespace-confined QEMU process, not in the host kernel. The cost is throughput, which is irrelevant here.
  - Optionally blacklist `vhost_net` and `vhost_vsock` (see section 6) on the analysis host.
  - Firecracker's minimal Rust virtio-net is an alternative device model for Linux guests. It does not cover the later Windows guests.
- **Option to avoid a host-kernel TAP altogether:** QEMU's `-netdev stream`/`dgram` over a UNIX socket (QEMU 7.2+) delivers raw Ethernet frames to a userspace process, which can be the sink or a fake-services VM. Frames then never touch the host IP stack. QEMU `-object filter-dump` writes a pcap of the NIC directly. Both points come from my knowledge of QEMU, not from a fetched source; verify them against the QEMU docs for the version you use.
- **Two-tier policy as an option:** keep a "no NIC" profile for formats where network behaviour is not expected, and use the "isolated NIC + sink" profile by default. Even so, the isolated NIC is more secure in practice, because the evidence is collected where the guest cannot tamper with it.

### Gaps
- I found no published comparison of the escape rate of "no NIC" vs "virtio-net userspace" vs "vhost-net" configurations.
- The 2026 vhost IOTLB CVE is not verified against an authoritative source.

## 2. Fake internet services and how commercial and open-source sandboxes handle network modes

### Takeaway
The industry pattern is: (a) a DNS server that answers every name with the sink IP; (b) NAT-redirect of *all* TCP/UDP to catch-all listeners, with protocol-specific emulators for HTTP, SMTP and so on; (c) optional TLS termination (PolarProxy or mitmproxy) to see decrypted payloads; (d) a "drop" or "none" mode for strict cases. Everything runs off the guest, ideally in its own VM or namespace, because the fake services themselves parse attacker-controlled input.

### Cited Findings
- **CAPEv2 routing modes:**
  - `none`: no routing.
  - `drop`: "the only traffic possible is internal CAPE traffic", so DNS and outgoing TCP/IP are blocked.
  - `internet`: a "dirty line". CAPE warns that it allows all samples to connect to the internet through the same uplink.
  - `inetsim`: all VM traffic goes to an InetSim instance, "on the host machine (or in a separate VM)". CAPE suggests a separate VM to avoid leaks.
  - `tor`: "we **highly discourage** the use of Tor for malware analysis".
  - `tun`, `vpn`/WireGuard and `socks5` are also available.
  - The privileged `rooter` changes iptables and per-VM `ip rule` tables.
  - Host services are reachable from VMs unless blocked, so CAPE recommends `reject_segments`/`reject_hostports`, or ufw rules restricted to the management interface. It also warns that Docker can break the iptables rules.
  - Source: [CAPEv2 routing docs](https://capev2.readthedocs.io/en/latest/installation/host/routing.html), current docs, no date.
- **FakeNet-NG 3.5 (Mandiant, Apache-2.0):**
  - Linux supports MultiHost mode, using a python-netfilterqueue/iptables diverter.
  - Listeners: DNS (A records answered with a configured IP, with an optional NXDOMAIN count), HTTP/HTTPS, SMTP, FTP, TFTP, IRC, BITS and POP, plus a Raw catch-all.
  - A Proxy listener detects the protocol from content.
  - With `RedirectAllTraffic`, unknown ports go to the default TCP/UDP listeners. ICMP is logged.
  - Known limitation: packets larger than 4016 bytes are not handled correctly.
  - Source: [FakeNet-NG GitHub](https://github.com/mandiant/flare-fakenet-ng)
- **INetSim:**
  - Runs as root to bind sockets, then drops privileges to `nobody` in the `inetsim` group.
  - Latest copyright notice is 2007–2020, so the project looks inactive.
  - Source: [INetSim docs](https://www.inetsim.org/documentation.html)
- **INetSim + PolarProxy reference setup (Netresec, December 2019):**
  - `dns_default_ip` answers every lookup with the INetSim IP.
  - `iptables -t nat -A PREROUTING -i <if> -p tcp --dport 443 -j REDIRECT --to 10443` sends HTTPS to PolarProxy (same pattern for 465). A final `-A PREROUTING -i <if> -j REDIRECT` catches everything else for INetSim.
  - PolarProxy terminates TLS and forwards cleartext to INetSim's HTTP and SMTP services.
  - Source: [Netresec](https://netresec.com/?b=19Ce12f)
- **PolarProxy:**
  - A transparent TLS inspection proxy "primarily designed to intercept and decrypt TLS encrypted traffic from malware that is run in a controlled environment, such as a sandbox". It writes decrypted pcap and offers PCAP-over-IP on TCP 57012.
  - Release history: 2.0 (May 2026), with 2.0.1 and 2.0.2 after it.
  - Sources: [Netresec PolarProxy 2.0](https://netresec.com/?b=2658a26), [2.0.1](https://netresec.com/?b=266dc11), [2.0.2](https://netresec.com/?b=2692ad6), [Windows Sandbox post](https://netresec.com/?b=221d46b)
- **Hatching Triage:** network simulation announced August 2021, comparable to INetSim/FakeNet, offering "200 response", "404 response" and "DNS unavailable" simulations. — [Hatching blog tt-2021-08-19](https://hatching.io/blog/tt-2021-08-19/)
- **ANY.RUN:**
  - FakeNet (answers requests, for example with HTTP 404) and MITM proxy are Pro-mode options. Tor, residential proxy and custom VPN are also available.
  - Sources: [ANY.RUN blog](https://any.run/cybersecurity-blog/residential-proxy-for-your-traffic/), [SoftwareOne listing](https://platform.softwareone.com/product/anyrun-sandbox/PCP-9247-8653)
- **Joe Sandbox:**
  - Lab machines can use an anonymized line or "Internet simulation … to test very sensitive malware". Network shares are simulated with "Adaptive Internet Simulation Technology".
  - Sources: [Joe Lab](https://joesecurity.org/joe-lab), [Joe blog](https://joesecurity.org/blog/5955616535571897824)
- **FortiSandbox and Kaspersky:**
  - FortiSandbox starts a simulated network (SIMNET) when VMs cannot reach the internet.
  - Kaspersky Sandbox uses "Internet access emulation" when internet access is prohibited, to compensate for the lower detection rate.
  - Sources: [Fortinet doc](https://docs.fortinet.com/document/fortisandbox/3.2.3/administration-guide/862556), [Kaspersky](https://support.kaspersky.co.uk/sandbox/188104)
- **NotTheNet:** a newer MIT-licensed fake-internet simulator (DNS, HTTP/S, SMTP…). — [ecosyste.ms entry](https://awesome.ecosyste.ms/projects/github.com%2Fretr0verride%2Fnotthenet)

### Inferences
- Vendors that offer real egress (Tor, VPN, residential proxy) do so for intelligence value. FILia's "nothing leaves" rule matches the "simulation"/`drop` modes only. **Do not implement any forwarding route, even as an option.** The code path should not exist.
- **Fake services are attacker-reachable parsers.** INetSim (Perl, last updated around 2020) and FakeNet-NG (Python) are not hardened. Run them in a **separate small sink VM or a locked-down netns/container**, not in the host's root namespace and not as root. Give them no route and nothing worth stealing. Reset them per analysis, or at least periodically.
- **Simplest-to-secure design:** a custom Rust sink in FILia's own codebase. It would:
  - answer DNS with one sink IP (wildcard), logging every qname, qtype and the resolver that was used;
  - complete TCP handshakes on every port and log the first N bytes;
  - give minimal HTTP 200/404 answers;
  - log UDP payloads.
  It would be one small process in the per-VM netns, behind a catch-all nft `redirect`/`tproxy`. This follows GQ's "100-line catch-all sink" idea and avoids importing a large Perl or Python attack surface. INetSim/FakeNet-NG could serve as a richer optional profile in a sink VM.
- **TLS interception:** useful for reading C2 content, but it needs a CA cert installed in the guest image, which is a detectable artefact. It is optional for FILia. The SNI and the attempt itself are already captured in cleartext.

### Gaps
- Triage's current (2026) network options and Joe Sandbox's exact simulation behaviour are not documented publicly in detail. The sources are vendor marketing or older blog posts.
- I found no CVE history for INetSim or FakeNet-NG themselves. Their absence does not mean they are safe.

## 3. Detecting local network scanning (ARP/ICMP/SYN sweeps, mDNS/LLMNR/NetBIOS/SSDP)

### Takeaway
Capture full pcap on the VM-facing side, then run Zeek and/or Suricata over it offline. Zeek's `scan.zeek` policy catches address and port scans out of the box, with thresholds tunable down to sandbox scale. The best scan detector in a sandbox is simple, though: a freshly booted single-file analysis VM has an almost empty "normal" baseline, so any multicast or broadcast discovery, ARP for non-gateway addresses, or connection to more than one or two distinct destinations is already suspicious.

### Cited Findings
- **Zeek `policy/misc/scan.zeek`:**
  - Address scan: one source has failed connections to 25 unique hosts on one port (default).
  - Port scan: one source has failed connections to 15 unique ports on one victim (default).
  - Both thresholds can be changed with `&redef`. A longer interval catches slower scans but raises false positives.
  - Source: [Zeek docs (LTS)](https://docs.zeek.org/en/lts/scripts/policy/misc/scan.zeek.html)
- **Suricata:** community examples use `threshold`/`detection_filter` with `track by_src`, for example 20 SYNs in 3 seconds. These are forum posts, not official documentation. — [Suricata forum](https://forum.suricata.io/t/identifying-a-network-scan/5914)
- **Emerging Threats Open licence:**
  - The licence header varies by SID range. One copy of the header gives GPLv2 for SIDs 1–3464 and 100000000–100000908, and BSD-style terms for SIDs 2000000–2799999. — [docs-suricata repo](https://github.com/lcpdn/docs-suricata)
  - A community forum post gives different boundaries. — [ET community](https://community.emergingthreats.net/t/licensing-of-third-party-rules/2396)
  - The licence of third-party files such as ciarmy.rules and 3coresec.rules is unresolved. — [ET community](https://community.emergingthreats.net/t/licensing-of-third-party-rules/2396)
  - ETPro needs an OEM licence to ship in a product. — [ET FAQ](https://community.emergingthreats.net/t/frequently-asked-questions/56)
  - The ET Open download page itself states no licence. — [ET download instructions](https://rules.emergingthreats.net/OPEN_download_instructions.html)

### Inferences
- **Scan detection at sandbox scale:**
  - Lower Zeek's thresholds drastically, for example to 3–5 hosts or ports.
  - Add FILia-owned heuristics that read the pcap directly:
    - ARP who-has for more than one address other than the gateway or sink;
    - any ICMP echo to more than one address;
    - SYNs to more than N distinct (IP, port) pairs;
    - any traffic to 224.0.0.251:5353 (mDNS), 224.0.0.252/UDP 5355 (LLMNR), UDP 137/138 (NetBIOS), 239.255.255.250:1900 (SSDP), or UDP 67/68 beyond the boot DHCP;
    - DNS PTR sweeps of the local subnet;
    - SMB 445 or RDP 3389 to the local subnet.
  - The port and address numbers above come from my knowledge, not from a fetched source.
- **Make scans observable:** give the sink subnet a realistic size (for example a /24) and have the host side reply to ARP for *every* address (proxy-ARP or sink), so the guest proceeds from ARP to the TCP/ICMP stage and reveals its intent. Otherwise you see only an ARP sweep.
- **Licensing:** if FILia ships a rule bundle, either fetch ET Open on the customer machine (as suricata-update does) or check the LICENSE file inside the downloaded tarball per SID range. Do not assume plain BSD. For an offline appliance, bundling needs that verification. A FILia-authored rule and heuristic set, plus Zeek's BSD-licensed scripts, avoids the question.

### Gaps
- I found no authoritative Zeek or Suricata documentation on ARP-sweep detection. Suricata is generally understood not to inspect ARP, and Zeek has ARP events, but both points are unverified. A pcap-level custom heuristic is the safe choice.
- I did not verify the current ET Open licence text from a 2026 tarball.

## 4. Host-side enforcement so that a compromised VMM still cannot egress

### Takeaway
Defence in depth on the host:
1. Each VMM runs in its own network namespace that contains only its TAP (or a UNIX-socket netdev) and the sink. There is no veth to the root namespace, no default route, and no bridge to a physical NIC.
2. nftables in that namespace with policy drop on every hook, except the redirect to the sink.
3. Root-namespace nftables that drop forwarding from any analysis interface, with `ip_forward=0`.
4. Ideally an analysis host with no uplink, or an uplink only on a separate management NIC/VLAN with an allow-list.

### Cited Findings
- **CAPE:**
  - Needs IP forwarding plus MASQUERADE/FORWARD rules for its routing modes, and disables `bridge-nf-call-*`. — [CAPEv2 routing](https://capev2.readthedocs.io/en/latest/installation/host/routing.html)
  - Recommends netplan separation to "prevent network leaks" and keep administrative traffic separate. — [CAPEv2 routing](https://capev2.readthedocs.io/en/latest/installation/host/routing.html)
  - Warns that VMs can reach host services unless explicitly rejected. — [CAPEv2 routing](https://capev2.readthedocs.io/en/latest/installation/host/routing.html)
- **Firecracker jailer:** each VMM is placed into a pre-created netns via `--netns`, then confined with chroot and cgroups, and drops privileges before exec. — [Firecracker jailer.md](https://github.com/firecracker-microvm/firecracker/blob/main/docs/jailer.md)
- **GQ:** enforces per-inmate isolation at layer 2 (unique VLAN per inmate) and applies a safety rate-limit filter even on permitted traffic. — [GQ paper](https://cryptosec.ucsd.edu/miscpapers/IMCGQ.pdf)

### Inferences
- **CAPE's model is weaker than FILia needs.** It is designed around a host that routes, with `ip_forward=1` and NAT, so containment depends on correct iptables state, which CAPE notes does not persist across reboots and can be broken by Docker. FILia should invert this: no forwarding and no NAT anywhere. Containment then rests on topology (the namespace has no path out), with firewall rules as a second layer.
- **Concrete layering for FILia:**
  1. `ip netns add filia-vm-<id>`. Inside it: `lo` plus `tap0` (or no kernel interface at all with the `-netdev stream` UNIX socket). Do not create a veth.
  2. nftables in the netns:
     - `policy drop` on input, forward and output;
     - a prerouting `redirect` from tap0 to the sink ports;
     - an input rule accepting only tap0 to the sink ports;
     - log or counters on every drop.
  3. QEMU runs in that netns as an unprivileged user under seccomp (`-sandbox on,…`), confined by an AppArmor/SELinux profile (libvirt sVirt or a custom one) and cgroups.
  4. The sink runs in the same netns, or in a separate sink VM connected by a socket netdev, as a different unprivileged user.
  5. In the root namespace: `net.ipv4.ip_forward=0` and `net.ipv6.conf.all.forwarding=0`, plus a root-ns nftables `forward` chain with policy drop. Do not load br_netfilter unless it is needed.
  6. Physical layer: the analysis host has no route to the internet, or only a management NIC on a separate VLAN with a strict allow-list for updates. Ideally, updates are carried in on media (the GQ-style air gap).
  7. Self-test at each startup: try egress from inside a test netns and assert that it fails.
- **IPv6:** apply the same drop policy. Disable RA/SLAAC on the host side of the TAP and prevent the namespace from auto-configuring. Guests send IPv6 ND/MLD by default, so treat that traffic as a baseline, not as evidence.

### Gaps
- I found no public write-up of exactly this "netns-without-veth + userspace netdev" pattern for malware sandboxes. It is an engineering inference from the components.

## 5. Guest-side vs host-side evidence: which is authoritative

### Takeaway
Host-side capture is authoritative for *what was sent*, because it sits outside the trust boundary. Guest-side tracing (strace, eBPF, ETW on Windows) is supplementary and tells you *which process* sent it. Correlate the two. A mismatch, such as packets on the wire that the guest log does not explain, is itself a high-severity signal of tampering or a kernel-level actor.

### Cited Findings
- GQ records all containment activity at the gateway with Bro/Zeek, outside the inmates. — [GQ paper](https://cryptosec.ucsd.edu/miscpapers/IMCGQ.pdf)
- CAPE and the other sandboxes listed above produce the network pcap host-side from the routing layer. In-guest monitors are used for API and behaviour data. — [CAPEv2 routing](https://capev2.readthedocs.io/en/latest/installation/host/routing.html)

### Inferences
- FILia's current strace of `socket`/`connect` should stay, for process attribution and for attempts that fail before reaching the wire, such as `connect()` with no route or AF_UNIX/AF_NETLINK abuse. It is not proof of absence: raw sockets, `sendto` without `connect`, `io_uring`, or a guest-kernel exploit can bypass it.
- Add both of the following, and they will cross-check each other:
  - **Host pcap:** QEMU `filter-dump` or tcpdump in the netns, which records layer 2 including ARP.
  - **Sink logs:** DNS qnames, the payload of the first TCP and UDP packets, and TLS SNI.
- Make the capture file write-only from the guest's perspective. Hash the pcap at the end of the run.

### Gaps
- None specific. This section is design reasoning built on the sources above.

## 6. vsock: making sure the agent channel cannot become a network path

### Takeaway
vsock is a direct guest-to-host socket channel. It is not routable to the internet unless something on the host proxies it, but its kernel transport has a steady stream of CVEs. Keep it as a narrow, host-terminated, schema-validated control and result channel, with no generic forwarder. Consider virtio-serial or a single-shot virtio-blk result disk if you want to remove `vhost_vsock` from the host kernel.

### Cited Findings
- Recent vsock CVEs:
  - CVE-2026-53365: zerocopy completion flaw for large fragmented messages, reachable with virtio-vsock zerocopy on VMs using vhost-vsock. Red Hat scores it 7.8. The workaround of unloading `vhost_vsock` is only possible if VM-to-host vsock is not needed. — [Red Hat CVE-2026-53365](https://access.redhat.com/security/cve/CVE-2026-53365)
  - CVE-2026-23086: TX credit not capped to the local buffer size, in the common virtio-vsock and vhost-vsock code. — [NVD](https://nvd.nist.gov/vuln/detail/cve-2026-23086), [Red Hat](https://access.redhat.com/security/cve/CVE-2026-23086)
  - CVE-2025-38618: use-after-free in the vsock core when binding to `VMADDR_PORT_ANY`. — [Red Hat](https://access.redhat.com/security/cve/CVE-2025-38618)
  - CVE-2024-53117: memory-exhaustion denial of service in virtio vsock. — [Red Hat](https://access.redhat.com/security/cve/CVE-2024-53117)
  - CVE-2024-43873: uninitialised `seqpacket_allow` field in vhost/vsock. The page describing it is AI-generated by its own disclaimer. — [SentinelOne (AI-generated, verify)](https://www.sentinelone.com/vulnerability-database/cve-2024-43873/)
  - Older: CVE-2018-14625, an information leak from a connect/close race. — [NVD](https://nvd.nist.gov/vuln/detail/CVE-2018-14625)

### Inferences
- **Controls for the vsock channel:**
  - The host side listens on exactly one port, bound to the specific guest CID.
  - The host parser is Rust, length-limited and schema-strict, with an `accept()` budget and timeouts.
  - Never run `socat`, a VSOCK-to-TCP proxy, or a generic RPC framework on the host side.
  - The guest cannot initiate anything except the result stream.
  - In the VMM namespace, nothing listens on vsock ports other than the agent.
  - Count every vsock connect attempt from the guest to an unexpected port and treat it as a finding.
- **Alternative with less host-kernel surface:**
  - Inject the sample via a read-only virtio-blk image.
  - Return results via a second write-only virtio-blk image (or virtio-serial chardev to a file), which the host parses only after the VM is destroyed.
  - This removes the live bidirectional channel and the need for `vhost_vsock` on the host. For a warm VM pool it costs some flexibility.
- Track kernel updates on the analysis host closely: vhost-net, vhost-vsock and KVM fixes are the main escape surface. Blacklist the modules that are not used.

### Gaps
- I did not check the full CVE list or the current patch status per distribution. Consult NVD and the distribution's advisories for the specific host kernel.
