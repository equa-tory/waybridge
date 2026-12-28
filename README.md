# Waybridge

A small terminal manager for Xray VLESS proxies. No desktop, browser, root access, or Python packages required. It provides SOCKS5 and HTTP proxies; it does not automatically route all system traffic through them.

## Start

On Linux:

```sh
cd ~/git/waybridge
./start.sh
```

On Windows, install Python 3, open the Waybridge folder, and double-click `start.bat` (or run `start.bat` from a terminal). The launcher downloads Xray if necessary.

The interactive dashboard opens on a normal launch. Keep `terminal_ui.py`, `background.py` and `autostart.py` next to `waybridge.py`. With no servers, press **A** to add a subscription or VLESS share link and optionally name it. Press **Enter** to connect now or **Q** to exit. New profiles automatically connect to the selected server in proxy mode on subsequent launches. Existing profiles keep their saved settings.

## Dashboard

The list combines all subscriptions. Failed and untested servers come first. Working servers run from slowest to fastest, so **End** jumps to the fastest result. The highlighted row follows the cursor. A green **●** immediately after a name marks the running connection. The dot indicates that Xray started locally. Latency checks report whether the upstream worked.

| Key | Action |
| --- | --- |
| ↑ / ↓, Home / End, PgUp / PgDn | Move without changing the connection. |
| Enter | Connect to the highlighted server, switch to it, or disconnect if it is already active. |
| R | Rescan in the background. Each result updates the order immediately. The cursor stays on the same server. |
| Esc | Stop the current scan. Keep completed results and the previous values for unfinished servers. |
| A / U / M | Add a link, update subscriptions, or manage subscriptions. |
| S | Open settings. Listener changes take effect on reconnect. |
| T | Start TUN on the highlighted server while disconnected. Press Enter on the active row to stop. |
| B | Leave the proxy running in the background and close the dashboard. |
| Q | Stop the proxy and exit. In TUN, return to the dashboard. |

Run `./start.sh menu` or `start.bat menu` for the numbered menu without autoconnect. It is also the fallback for redirected input or output and unsupported terminals.

The default listeners are `0.0.0.0:10808` (SOCKS5) and `0.0.0.0:10809` (HTTP); change the address or ports under **S** (Settings). **These proxies have no password and are reachable from the network.** Use a firewall or set the listen address to `127.0.0.1` if you do not want others to use them.

Example from this machine while connected:

```sh
curl --proxy socks5h://127.0.0.1:10808 https://www.cloudflare.com/cdn-cgi/trace
curl --proxy http://127.0.0.1:10809 https://www.cloudflare.com/cdn-cgi/trace
```

Run `./start.sh connect` to connect without the menu, `./start.sh list` to list servers, `./start.sh ping` to check and list all servers, `./start.sh refresh` to refresh subscriptions, and `./start.sh check` to ask Xray to validate the selected configuration.

## Background mode

Press **B** before closing your terminal or SSH session. If disconnected, Waybridge connects to the highlighted server first. Existing proxy connections and scheduled scans keep running. Open `./start.sh` or `start.bat` again with the same profile to resume control. Only one dashboard can control the proxy at a time. Press **B** again to leave it running, **Enter** on the active server to disconnect, or **Q** to stop and exit. TUN remains foreground-only.

Run `./start.sh background` or `start.bat background` to start the saved proxy directly. The worker uses a local control socket. Keep the profile directory private, including `.waybridge-session`. Use the dashboard for edits and scans while the worker is running. Stop it before moving the folder or replacing the program files.

**Optional OS startup** is separate from connecting when you open the dashboard. Under **S → 9**, choose **1** to enable or **2** to disable automatic background startup. Disabling startup leaves any running proxy alone.

- Linux uses the current user's `crontab` with `@reboot`. It needs a running cron daemon. Host policies that terminate user processes on logout may also affect manually started workers.
- Windows uses the current user's Run registry entry at sign-in.
- macOS uses a login item at sign-in. Allow System Events access if prompted.

No systemd unit is required. Avoid running two startup mechanisms on the same ports. Disable OS startup before moving the folder and enable it again in the new location. These hooks start the proxy once and do not restart it after a crash.

## System-wide TUN

Press **T** in the dashboard or choose **2** in the numbered menu to route system TCP and UDP traffic through Xray. On Linux and macOS, Waybridge asks for your administrator password using `sudo`; on Windows, start `start.bat` as administrator before starting TUN. Windows downloads the official Wintun driver on first use and verifies its SHA-256 digest. TUN requires Xray 26.11.9 or newer; use `./start.sh update-xray` (or `start.bat update-xray`) if needed.

As a direct command, use `sudo ./start.sh tun` on Linux or macOS, or `start.bat tun` from an administrator terminal on Windows. The program uses the invoking user's subscriptions when started with sudo. `./start.sh check-tun` validates the configuration without starting a tunnel. Ctrl+C stops the direct command. In Settings, enable either proxy or TUN on startup; enabling one disables the other. TUN startup still requires administrator privileges.

TUN adds IPv4 and IPv6 routes while connected. More-specific local network routes remain direct. Existing LAN DNS servers may also be contacted directly; TUN does not change system DNS or provide a kill switch. Waybridge skips scans and automatic switching while TUN is active. Disconnect before pressing **R** to check servers. The included systemd service runs proxy mode as `equa`; starting TUN automatically requires a separately configured privileged service.

## Local network and optional systemd service

Traffic sent through Waybridge to private IPv4 addresses, loopback, link-local, carrier-grade NAT, IPv6 unique-local or IPv6 link-local addresses goes directly, as do `localhost` and `.local` names. For other hostnames, Xray may resolve the name to check whether the destination is local. LANs using other public address ranges need an additional routing rule. The proxy does not change traffic from programs that do not use it.

The older systemd method uses the separate `connect` command. The dashboard cannot attach to it. The included `waybridge.service` is configured for user `equa` in `/home/equa/git/waybridge`. It shares the application directory and settings with the launcher. To install and enable it on this machine:

```sh
sudo cp ~/git/waybridge/waybridge.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now waybridge.service
systemctl status waybridge.service
```

The service connects at boot independently of the connect-on-startup menu setting. It waits for `network-online.target` and restarts after failures. To see logs use `journalctl -u waybridge.service -f`; to stop and disable it use `sudo systemctl disable --now waybridge.service`. Stop the service before starting a second instance on the same ports.

## Latency checks

In proxy mode, Waybridge checks all saved servers every 10 minutes. The dashboard also starts an initial scan when connecting with no previous measurements. It measures the current server through the running HTTP proxy and tests other servers with temporary Xray processes, up to six checks at once. Faster servers move toward the bottom as results arrive. Press **Esc** to save partial results and leave the connection alone. The next scheduled full scan is due 10 minutes later.

Latency measures time to an HTTPS response from Cloudflare, including connection and TLS setup. A failed check can also mean the test site is unreachable. The list shows the last results, which can become stale. Press **R**, use option **8** in the numbered menu, or run `./start.sh ping` for a manual scan.

**Experimental auto-switch** is off for new profiles. In proxy mode, enabling it in Settings adds checks of the active proxy between scans (every 60 seconds by default). A failed or slow check (default threshold 500 ms) triggers an early scan. If the current server still fails or exceeds the threshold and a faster working server exists, Waybridge restarts Xray on that server. This interrupts active connections.

## Requirements and portability

Windows, macOS or Linux with Python 3 and internet access. Waybridge uses its own downloaded Xray if present, or an installed `xray` on PATH; if neither exists, it downloads an official Xray release and verifies its SHA-256 digest. Run `./start.sh update-xray` (or `start.bat update-xray` on Windows) to install or update Waybridge’s private copy. Restart a running Waybridge instance to use it. For an existing unencrypted VLESS profile rejected by the private Xray, Waybridge uses the system Xray if it accepts that profile and prints a notice; such a profile still provides no VPN-layer encryption. The downloader supports Linux x86-64, aarch64 and armv7, and Windows and macOS x86-64 and ARM64. Set `XRAY_BIN` to use a specific Xray binary. On Arch or NixOS you may also install Xray through your package manager and run `./start.sh` as usual. The downloader and binaries for those systems have not been tested on those distributions.

The subscription currently supplies VLESS XHTTP/REALITY and WebSocket/TLS nodes. VLESS links using RAW/TCP, gRPC, XHTTP, WebSocket, and HTTP Upgrade can be imported; unknown link parameters are rejected instead of silently discarded, except provider-specific `x-durev-*` metadata. The provider's standalone `concurrency` parameter is not applied unless multiplexing is explicitly enabled; its intended meaning is not documented by Xray's share-link specification. Advanced settings and other proxy protocols are not supported.

## Portable data

Waybridge saves subscriptions, credentials and settings in `state.json` beside `waybridge.py` on all platforms. Downloaded Xray files go in `bin/` there. Use a private, writable folder. Git ignores these files, but copying or sharing the folder can expose credentials. On Windows, access depends on folder permissions. On POSIX, the state file is owner-only.

To keep data elsewhere, set `WAYBRIDGE_HOME` to a dedicated directory. This overrides both local and legacy locations. Otherwise, when local files are missing, Waybridge can still read the previous profile and Xray binary from `$XDG_DATA_HOME/waybridge` (default `~/.local/share/waybridge`). The next save writes the local profile and leaves the old file untouched. Deleting the local file can therefore bring back the old profile.
