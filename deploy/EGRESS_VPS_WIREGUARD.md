# Home-Server Egress Isolation Runbook (Zero Home-IP Leak)

When hosting **ScopeScan Engine** on a home machine behind **Cloudflare Tunnel (`cloudflared`)**, inbound traffic never reveals your home IP — **but outbound scans do** unless scanner egress is routed away from your residential WAN.

## Option 1 (Recommended & Cleanest): Run ScopeScan Directly on a Dedicated €3.8/mo VPS

If you rent a minimal Linux VPS (e.g. Hetzner CX22 / Netcup / Oracle Free) to hide your home IP anyway, the simplest and safest architecture is to run `docker-compose.prod.yml` **directly on that VPS**:
- Zero residential IP exposure (inbound or outbound)
- Zero L2/L3 bridge into your home LAN
- 24/7 uptime independent of your desktop/home power
- Set VPS rDNS/PTR to `scanner.low-level-labs.org`

See [`deploy/DEPLOY_VPS_CLOUDFLARE.md`](./DEPLOY_VPS_CLOUDFLARE.md).

---

## Option 2: Dedicated WireGuard + Linux `ip netns` Hard Kill-Switch (Home Box)

If you want to keep `scopescan.service` on your home machine while guaranteeing **zero fallback to home WAN** if WireGuard disconnects, isolate `scopescan.service` inside a dedicated network namespace (`scopescan-egress`) whose **only** default route is WireGuard (`wg-scopescan`), bridged to local Nginx over a point-to-point `/30` `veth` pair (with `ip_forward=0` on the host!).

### 1. Create the isolated netns + WireGuard + veth startup unit
```bash
sudo tee /usr/local/sbin/scopescan-egress-up.sh >/dev/null <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

NS="scopescan-egress"
WG_CONF="/etc/wireguard/wg-scopescan.conf"

# Create isolated network namespace
ip netns add "${NS}" 2>/dev/null || true
ip -n "${NS}" link set lo up

# Point-to-point veth link ONLY for local Nginx -> ScopeScan (no host IP forwarding!)
ip link del veth-ss-host 2>/dev/null || true
ip link add veth-ss-host type veth peer name veth-ss-ns netns "${NS}"
ip addr add 10.200.200.1/30 dev veth-ss-host
ip link set veth-ss-host up
ip -n "${NS}" addr add 10.200.200.2/30 dev veth-ss-ns
ip -n "${NS}" link set veth-ss-ns up

# Create WireGuard interface in host netns (so WG encrypted UDP packets reach VPS),
# then move the WireGuard interface itself into the isolated netns!
ip link del wg-scopescan 2>/dev/null || true
ip link add wg-scopescan type wireguard
wg setconf wg-scopescan "${WG_CONF}"
ip link set wg-scopescan netns "${NS}"
ip -n "${NS}" addr add 10.66.66.2/32 dev wg-scopescan
ip -n "${NS}" link set wg-scopescan up

# Hard kill-switch: ONLY default route inside netns is wg-scopescan (no home WAN route exists!)
ip -n "${NS}" route replace default dev wg-scopescan

# Namespace-specific DNS via VPS/public resolver inside the WG tunnel
mkdir -p "/etc/netns/${NS}"
printf "nameserver 1.1.1.1\nnameserver 9.9.9.9\n" >"/etc/netns/${NS}/resolv.conf"
EOF
sudo chmod 700 /usr/local/sbin/scopescan-egress-up.sh
```

### 2. Bind `scopescan.service` into `NetworkNamespacePath=/var/run/netns/scopescan-egress`
- Change `ExecStart` host to `--host 10.200.200.2 --port 8088`
- Add `NetworkNamespacePath=/var/run/netns/scopescan-egress` and `After=scopescan-egress.service` / `Requires=scopescan-egress.service`
- Point Nginx `proxy_pass` in `/etc/nginx/conf.d/scopescan.conf` to `http://10.200.200.2:8088` (and allow `10.200.200.0/30` in `IPAddressAllow=`)

### 3. Kill-Switch Verification
```bash
# Confirm outbound IP is the VPS IP (NOT home ISP):
sudo ip netns exec scopescan-egress curl -s https://ifconfig.me; echo ""

# Confirm LAN is unreachable (hard network isolation):
sudo ip netns exec scopescan-egress curl -m 2 http://192.168.1.9 || echo "BLOCKED_OK"

# Confirm kill-switch works when WireGuard is down (must fail, never leak home IP):
sudo ip -n scopescan-egress link set wg-scopescan down
sudo ip netns exec scopescan-egress curl -m 3 https://ifconfig.me || echo "KILLSWITCH_OK"
sudo ip -n scopescan-egress link set wg-scopescan up
```

---

## Option 3 (Right Now, 5 Seconds — Temporary Shield Today)

Because `cloudflared.service` on your Fedora host already runs with `/usr/bin/mullvad-exclude`, turning **Mullvad VPN ON** (`mullvad connect`) immediately hides your residential IP on outbound `scopescan.service` probes while keeping `https://low-level-labs.org` inbound tunnel untouched.
*(Note: some strict WAFs challenge commercial VPN exit IPs, so treat Mullvad as an immediate shield until you move egress or the app onto a clean €3.8/mo VPS.)*
