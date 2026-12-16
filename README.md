# Waybridge

A small terminal manager for Xray VLESS proxies. No desktop, browser, root access, or Python packages required. It provides SOCKS5 and HTTP proxies; it does not automatically route all system traffic through them.

## Start

On Linux:

```sh
cd ~/git/waybridge
./start.sh
```

On Windows, install Python 3, open the Waybridge folder, and double-click `start.bat` (or run `start.bat` from a terminal). The launcher downloads Xray if necessary.

Choose **1** to connect in proxy mode, **2** to connect in system-wide TUN mode, **3** to select a server, **4** to add a subscription or VLESS share link, **5** to refresh subscriptions, and **8** to check all servers. Settings (option 6) let you change one item at a time and choose proxy or TUN autoconnect when the app starts. Each subscription has its own category; choose a name when adding it. Servers within a category are sorted by their last check, with unavailable or untested entries last. Press Ctrl+C to disconnect and return to the menu. On a new installation, add your subscription using option 4. Subscriptions are stored separately from this repository.

The default listeners are `0.0.0.0:2080` (SOCKS5) and `0.0.0.0:2081` (HTTP); change the address or ports in option 6. **These proxies have no password and are reachable from the network.** Use a firewall or set the listen address to `127.0.0.1` if you do not want others to use them.

Example from this machine while connected:

```sh
curl --proxy socks5h://127.0.0.1:2080 https://www.cloudflare.com/cdn-cgi/trace
curl --proxy http://127.0.0.1:2081 https://www.cloudflare.com/cdn-cgi/trace
```

Run `./start.sh menu` to open the menu even when connect on startup is enabled, `./start.sh connect` to connect without the menu, `./start.sh list` to list servers, `./start.sh ping` to check and list all servers, `./start.sh refresh` to refresh subscriptions, and `./start.sh check` to ask Xray to validate the selected configuration.

## System-wide TUN

Choose **2** in the main menu to route system TCP and UDP traffic through Xray. On Linux and macOS, Waybridge asks for your administrator password using `sudo`; on Windows, start `start.bat` as administrator before choosing 2. Windows downloads the official Wintun driver on first use and verifies its SHA-256 digest. TUN requires Xray 26.11.9 or newer; use `./start.sh update-xray` (or `start.bat update-xray`) if needed.

As a direct command, use `sudo ./start.sh tun` on Linux or macOS, or `start.bat tun` from an administrator terminal on Windows. The program uses the invoking user's subscriptions when started with sudo. `./start.sh check-tun` validates the configuration without starting a tunnel. Ctrl+C stops the connection. Option 1 uses proxy mode. In Settings, enable either proxy or TUN on startup; enabling one disables the other. TUN startup still requires administrator privileges.

TUN adds IPv4 and IPv6 routes while connected. More-specific local network routes remain direct. Existing LAN DNS servers may also be contacted directly; TUN does not change system DNS or provide a kill switch. During automatic failover, TUN pauses while alternatives are tested, then restarts; system connections can be interrupted. The included systemd service runs proxy mode as `equa`; starting TUN automatically requires a separately configured privileged service.

## Local network and systemd

Traffic sent through Waybridge to private IPv4 addresses, loopback, link-local, carrier-grade NAT, IPv6 unique-local or IPv6 link-local addresses goes directly, as do `localhost` and `.local` names. For other hostnames, Xray may resolve the name to check whether the destination is local. LANs using other public address ranges need an additional routing rule. The proxy does not change traffic from programs that do not use it.

The included `waybridge.service` is configured for user `equa`, `/home/equa/git/waybridge`, and `/home/equa/.local/share/waybridge`. To install and enable it on this machine:

```sh
sudo cp ~/git/waybridge/waybridge.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now waybridge.service
systemctl status waybridge.service
```

The service connects at boot independently of the connect-on-startup menu setting. It waits for `network-online.target` and restarts after failures. To see logs use `journalctl -u waybridge.service -f`; to stop and disable it use `sudo systemctl disable --now waybridge.service`. Stop the service before starting a second instance on the same ports.

## Latency and automatic switching

A check measures the time to receive an HTTPS response from Cloudflare through the VPN, including connection and TLS setup. It is not ICMP ping or download throughput. `-1` means the request failed or timed out; it can also mean the test site itself is unreachable. The list shows the most recent results, which can become stale; use option 8 to refresh them. Checking all servers runs several short-lived Xray processes and may take a while.

While connected, Waybridge checks the current proxy every 60 seconds by default. If the check fails or reaches 500 ms, it checks all servers and switches to the fastest working alternative when it is faster than the current check. If none is better, it keeps the current server and retries at the next interval. Change the threshold, interval, or disable automatic switching in **Settings** (option 6). Restarting Xray to switch interrupts active connections, which applications must reconnect. Any server in any subscription may be selected. Monitoring works only while Waybridge is running.

## Requirements and portability

Windows, macOS or Linux with Python 3 and internet access. Waybridge uses its own downloaded Xray if present, or an installed `xray` on PATH; if neither exists, it downloads an official Xray release and verifies its SHA-256 digest. Run `./start.sh update-xray` (or `start.bat update-xray` on Windows) to install or update Waybridge’s private copy. Restart a running Waybridge instance to use it. For an existing unencrypted VLESS profile rejected by the private Xray, Waybridge uses the system Xray if it accepts that profile and prints a notice; such a profile still provides no VPN-layer encryption. The downloader supports Linux x86-64, aarch64 and armv7, and Windows and macOS x86-64 and ARM64. Set `XRAY_BIN` to use a specific Xray binary. On Arch or NixOS you may also install Xray through your package manager and run `./start.sh` as usual. The downloader and binaries for those systems have not been tested on those distributions.

The subscription currently supplies VLESS XHTTP/REALITY and WebSocket/TLS nodes. VLESS links using RAW/TCP, gRPC, XHTTP, WebSocket, and HTTP Upgrade can be imported; unknown link parameters are rejected instead of silently discarded, except provider-specific `x-durev-*` metadata. The provider's standalone `concurrency` parameter is not applied unless multiplexing is explicitly enabled; its intended meaning is not documented by Xray's share-link specification. Advanced settings and other proxy protocols are not supported.

Subscription URLs and credentials are stored in `~/.local/share/waybridge/state.json` with owner-only permissions on Linux (or `$XDG_DATA_HOME/waybridge`; override with `WAYBRIDGE_HOME`). On Windows, the same relative path is under your user profile and access depends on its Windows folder permissions. They are separate from this project directory; keep that file private. Refresh needs access to all saved subscription URLs and preserves the existing list on failure. Xray runs in the foreground and stops with the app.
