# NoVPN

[Русский](README.md) · **English** · [Telegram channel](https://t.me/novpnappli) · [Search AUR for novpn-desktop](https://aur.archlinux.org/packages?K=novpn-desktop)

**Choose which Linux apps go online directly and which use your VPN.** Keep a browser in the tunnel while a game connects over your regular network. You can also keep Steam sign-in and the store on the VPN while downloading game files directly from recognized SteamPipe servers.

- [Application rules](#application-rules) can follow a supported executable, whether you open it from the menu, a desktop icon or a terminal.
- [Steam traffic splitting](#steam-traffic-splitting) separates the client, downloads and game routes.
- [Encrypted DNS](#encrypted-dns) in Auto mode protects standard DNS queries on the direct connection. Your VPN handles queries inside its tunnel.

NoVPN works with your existing VPN. It does not provide a tunnel or a VPN subscription. The main target is **Arch Linux and derivatives, x86_64** with native Steam. Check the [requirements](#requirements) first.

[Contribute](CONTRIBUTING.md) · [Report a bug or propose a feature](https://github.com/240n/NoVPN/issues/new/choose) · [Changelog](CHANGELOG.md) · [License](#license)

## Download and install

**[Download NoVPN 2.6.3 for Linux x86_64 (ZIP)](https://github.com/240n/NoVPN/releases/download/v2.6.3/NoVPN-v2.6.3-linux-x86_64.zip)**

The ZIP contains the installer, its signature, the desktop manager, the Rust check tool, checksums and the license. No GitHub account is required. The AUR link above opens a search. **The `novpn-desktop` package has not been published in AUR.**

Choose English or Russian in [Settings → Interface language](#language-and-project-links). The window, tray menu and notifications follow your choice.

1. Extract the **entire** ZIP. Open a terminal in the folder containing `NoVPN-Linux.sh`. In KDE Dolphin, right-click an empty area in the folder and choose **Open Terminal Here**.
2. Close your games. Fully quit Steam, torrent clients and other apps with routing rules, including their tray icons. Installing or updating restarts networking and DNS services and may interrupt connections.
3. Run the following command as your normal user.

```bash
bash NoVPN-Linux.sh --with-desktop
```

Check the proposed adapter and any missing packages, then confirm installation and authorize the system prompt. If an older manager is still in your tray, choose **Quit** (`Выйти`). Open **NoVPN** from the application menu.

**Upgrading from 2.5.1 or earlier?** If your old manager asks for GitHub sign-in, install 2.6.3 from this ZIP over your current version. Keep your rules and settings. Subsequent [updates](#updates-and-backups) work without signing in.

<details>
<summary>Before you install</summary>

In the extracted folder, check all three files, the installer version and the system prerequisites.

```bash
sha256sum -c SHA256SUMS &&
  bash NoVPN-Linux.sh --version &&
  bash NoVPN-Linux.sh --check --with-desktop
```

Expect three successful checksum checks and the version on the download. Stop if any check fails. Checksums detect damage. To verify the publisher, use the [signature check](#verifying-release-files). If an old link returns 404, see the [latest stable release](https://github.com/240n/NoVPN/releases/latest).

The installer can use `pacman` to fetch missing packages after your approval. It needs a network connection for that step. If the version is current, a normal run stops before asking for a password. Use **Maintenance** to [repair](#integrity-and-repair) a damaged installation.

</details>

> [!WARNING]
> Direct connections expose your normal public IP to the destination. Some DNS queries may also leave the VPN. Your VPN's kill switch may block direct traffic. Check the VPN policy before changing any protection.

## How to launch apps

When the installed manager shows an executable rule, start the app as usual. The app service, cgroup v2 and BPF LSM support must be available. **Fully restart an app after changing its route.** An existing connection keeps its original routing context.

After installation or an upgrade, NoVPN offers to restore eligible shortcuts. If the installer cannot show the prompt, the installed manager can offer it when you open its window.

- **Restore** moves routes to executable rules. NoVPN checks the kernel rules before restoring original launch commands in the menu, startup entries and matching desktop copies.
- **Keep as is** preserves the old commands and dismisses the prompt for your account and this version. You can return through **Applications → By executable → Restore shortcuts**.

If only `Exec=novpn` remains, NoVPN needs a verified original from a backup or system shortcut. It cannot infer the executable from a display name. Edited or ambiguous copies stay unchanged. Review separate manual rules, including ViaVPN, before migrating.

## Why NoVPN exists

We originally excluded games in the VPN client's own split tunneling settings. In our setup the client still checked which app owned each connection. We noticed additional CPU activity. NoVPN lets the Linux kernel choose routes using process groups and socket marks. Actual CPU cost depends on the machine, client and workload. This makes no promise about FPS or game latency.

## Contents

- [Requirements](#requirements) and [installer options](#installer-options)
- [Desktop manager](#desktop-manager), [Steam traffic splitting](#steam-traffic-splitting) and [encrypted DNS](#encrypted-dns)
- [Application rules](#application-rules), [torrent clients](#torrent-clients-and-separate-dns) and [Steam game overrides](#steam-game-overrides)
- [Network selection](#network-selection), [routing and DNS](#routing-and-dns) and [zapret compatibility](#zapret-compatibility)
- [Configuration](#configuration) and [system changes](#system-changes)
- [Updates and backups](#updates-and-backups), [diagnostics](#diagnostics), [troubleshooting](#troubleshooting) and [uninstalling](#uninstalling)
- [Build from source](#build-from-source) and [tests](#tests-and-release-builds)

## Requirements

The Linux ZIP includes eight Rust executables. You do not need a compiler on the gaming PC. The native Steam client is the tested configuration. Flatpak Steam has not been verified.

| Component | Purpose |
| --- | --- |
| Linux with cgroup v2, systemd and a systemd user session | Process groups, services and user sockets |
| Active NetworkManager and systemd-resolved | Gateway changes and system name resolution |
| Physical Ethernet or Wi-Fi with an IPv4 gateway | Direct route |
| iproute2, nftables, dnsmasq | Policy routing, marking and DNS |
| jansson and libidn2 | `libjansson.so.4` for JSON and `libidn2.so.0` for domain names |
| Bash, Python 3, util-linux, standard Linux utilities, tar and gzip | Installation, management and shortcut handling |
| PySide6, Qt Quick, QML and SVG | Desktop manager. On Arch, install `pyside6`, `qt6-declarative` and `qt6-svg` |
| bubblewrap, user namespaces, cgroup BPF and `NOVPN_BPF=1` | Direct only and encrypted DNS. Protected launch stops if isolation is unavailable |
| HTTPS trust store and OpenSSH | Updates and signature verification using `ssh-keygen`. No GitHub CLI required |
| curl and ping | External tests. Arch packages are `curl` and `iputils` |
| KDialog or Zenity, Polkit with a graphical agent | Graphical prompts. Use a terminal if the dialog tools are missing |

The installer leaves the choice of network manager and activation of system DNS to you. NoVPN runs its own DNS instance. Leave the global `dnsmasq.service` alone.

## Installer options

Run `bash NoVPN-Linux.sh` in the extracted directory. With no arguments, it installs or updates NoVPN.

| Option | Effect |
| --- | --- |
| `--check` | Inspect the installation, dependencies, adapter, services and configuration without applying changes |
| `--with-desktop` | Include desktop dependencies and OpenSSH. Works with `--check` |
| `--with-github` | Check HTTPS and OpenSSH for updates. Kept for compatibility |
| `--iface NAME` | Pin a physical interface from `ip -br link`. Use `--check --iface NAME` to preview |
| `--version` | Print the downloaded installer's version |
| `--help` or `-h` | Show help |
| `--reinstall` | Reinstall the same version |
| `--uninstall` | Remove system components. [Restore your shortcuts first](#uninstalling) |
| `--uninstall --purge` | Also remove system settings and backups after confirmation |

### Measure the Rust observer without installing

Leave existing services running. Run the tool as a regular user.

```bash
bash NoVPN-Rust-Check.sh --seconds 120
```

The default duration is 30 seconds. Add `--json` for machine-readable results. It runs a temporary copy of the installer’s Rust observer, collects a report with Python and removes the copy on exit. It needs no administrative privileges and installs no routing rules.

Results include CPU as a share of **one logical core**, median PSS memory and the number of recognized games. If a service is running, its CPU time comes from `cpu.stat` over the same interval. The temporary observer skips route changes, so this is an approximate comparison. See [tests](#tests-and-release-builds) for repeatable synthetic inputs.

## Desktop manager

### Language and project links

Open **Settings → Interface language** (`Настройки → Язык интерфейса`). Select **System default**, **Русский** or **English**. The window, tray menu and new notifications switch for your user account. You can keep editing a network draft. There is no need to apply network settings or restart services.

System default uses Russian for Russian locales, `C` and `POSIX`, and English otherwise. Your own profile names, paths, raw system logs and original GitHub release notes stay as written. When deleting all data, type `DELETE` in English or `УДАЛИТЬ` in Russian.

Open **Updates** for the [Telegram channel](https://t.me/novpnappli) and [AUR search](https://aur.archlinux.org/packages?K=novpn-desktop).

### Steam traffic splitting

Use the **installed** manager and native Steam. You need cgroup v2, eBPF and BPF LSM. The portable preview shows an installation hint instead of enabling this feature.

1. Connect a VPN in tunnel mode. Open **Advanced → Split Steam traffic** and turn it on.
2. If Steam is already running, choose **Steam → Exit**. Closing a game or a Steam window can leave the client in the tray.
3. When NoVPN is ready, launch Steam normally. If it is waiting for the network, check the VPN and the physical adapter. Restart Steam after switching splitting off as well.

The switch preserves `Exec=`. Restoring old shortcuts is a separate decision. Once splitting is off, regular NoVPN rules apply again.

| Traffic | Route while splitting is active |
| --- | --- |
| Steam sign-in, store and other client connections | VPN |
| Recognized SteamPipe download servers | Direct. Those servers see your normal external IP |
| Game with Auto selected | External high-port UDP usually goes directly. Other traffic depends on the game and launcher |
| Recognized external launcher | Its rules can include direct TCP. Downloads handled by another launcher may use different servers |

To override one game, open **Configure → Game routes** and select **Direct** or **Via VPN**. **Default** removes the individual choice. A mandatory ViaVPN rule takes precedence. NoVPN keeps a running game's route until the game and launcher exit.

Use **Refresh** under **Protection statistics**. SSDP discovery has its own counter. The reasons under **Other blocks** break down packets already included in the totals.

- mDNS or Steam local discovery may start before you download anything.
- Steam traffic splitting uses IPv4. NoVPN stops external IPv6 packets before transmission, including packets routed to a VPN.
- Counters include retries. A count alone cannot tell you whether the store, a download or a game failed.

See the [implementation notes](lab/README.md) for process tracking, filters and address reuse.

#### Check download servers

Go to **Advanced → Split Steam traffic → Configure → Check directly**. You can run the check before enabling splitting, or enable splitting without a check. NoVPN checks these servers only on request.

1. NoVPN reads up to four distinct, supported SteamCache or SteamPipe names from recent Steam content log entries with nonzero transfers. The log stays on the computer.
2. With no useful history and an active VPN, NoVPN requests Valve’s directory through the VPN without signing in to Steam. It tests up to four suitable names from that response. A failed directory request stays on the VPN. If you start with no VPN and no history, the test uses two built-in examples without requesting the directory.
3. With a tunnel active, NoVPN resolves names through the tunnel. It then tests up to three public IPv4 addresses per name **directly** over HTTPS. Each server sees your ordinary public IP. The check verifies its certificate and requests headers for the site root. It does not download game files.
4. **Details** shows individual addresses. A 2xx response confirms availability at that moment. The time includes setup and the response. It does not measure game download throughput. A server can reject a request for the root and still serve game content.
5. For each hostname, the first working address in DNS order becomes preferred for new connections. If it disappears from a fresh DNS answer, NoVPN tries the next verified address for that same name. When none qualify, normal DNS order applies. The Steam client still decides which hostnames to use.

Preferences expire after at most ten minutes or a network change. **Restore DNS order** clears them immediately. **Check again** runs another test. Existing downloads keep their connections. Without a VPN, the test uses direct DNS over TLS and saves no preference. Run it again with the VPN active to apply the result.

### Closing apps before updates

Under **Advanced**, enable **Close apps before updating**. NoVPN shows the list of running apps with active rules. Save your work and approve the list. The update stops if an app needs manual intervention, the list changes or an app does not exit within 30 seconds. NoVPN never force-kills a game to finish the update.

## Encrypted DNS

Encryption is off by default. Updates preserve existing settings. DNS lookup and the connection to a site are separate operations. A VPN can handle a lookup and still send the resulting connection directly.

NoVPN first tries Cloudflare `1.1.1.1` and `1.0.0.1`. If a server times out or fails TLS verification, NoVPN tries the other. Since 2.4.1, if both are unavailable it can use `1.1.1.2` and `1.0.0.2`. These [backup addresses](https://developers.cloudflare.com/1.1.1.1/ip-addresses/) use [malware and phishing filtering](https://developers.cloudflare.com/1.1.1.1/setup/), so some names may resolve differently. A valid filtered or negative answer is a DNS response, not a connection failure.

Failure information expires after up to a minute, independently on each route. The next query retries the regular pair even if a filtered connection is still open. There are no background availability probes. When all four addresses fail, protected queries fail without falling back to cleartext.

### Auto

In **Settings → Encrypted DNS**, choose **Auto**, then **Apply to network**. Turning on the main switch also selects Auto. This setting applies to the computer, independently of individual application profiles.

| Ordinary DNS request | Behavior in Auto |
| --- | --- |
| Outgoing on the selected Ethernet or Wi-Fi interface, even with a VPN connected | NoVPN sends the query to Cloudflare over TLS |
| Inside the VPN | The VPN controls the resolver and transport. NoVPN cannot verify encryption inside that tunnel |
| Tunnel stopped responding but still owns the route | NoVPN leaves the query on the VPN route |
| VPN disconnected and the system returned DNS to the physical adapter | Direct DNS is encrypted from the first query on that adapter |
| Direct TLS connection failed | The protected request fails. No automatic downgrade to plain DNS |

For example, if Happ takes a VK lookup into its tunnel and later connects to the site directly, Happ still handles the lookup. For domain-specific routing use the next option.

### Split DNS for Happ, sing-box and AmneziaWG

Choose **Settings → Encrypted DNS → Split by domain**. This also enables adapter protection. Enter domains, choose **Add VK** or **Import from Happ**, review the list and select **Apply to network**.

| Situation | DNS path |
| --- | --- |
| Marked direct NoVPN app, including Direct only | Direct, encrypted |
| One supported tunnel and a name on the direct list | Direct, encrypted |
| One supported tunnel, other names and exact system-route exceptions | Encrypted through the selected tunnel |
| No active tunnel | Ordinary DNS goes directly over TLS |
| Multiple candidate tunnels, unknown TUN or unverified exit | VPN-bound queries stop. Direct rules continue to work |

NoVPN recognizes Happ’s dedicated `happ-xray` interface, sing-box in TUN mode, AmneziaWG-Go and kernel `amneziawg` interfaces. It checks interface type, state and identity. A recognized client label alone does not verify the external exit. If the status says **Check network**, leave a single supported tunnel active and check DNS over TLS reachability.

- `vk.ru` includes subdomains. `full:vk.ru` matches only that name. The limit is 4,096 distinct entries and 64 KiB. Exact domain exclusions take precedence over the direct list for ordinary queries. With an empty list, marked direct apps retain their direct DNS.
- **Import from Happ** reads the current user's local profile on request. It copies supported domain rules, including the supported `geosite:category-ru` category. IP-only rules cannot reliably determine the name before resolution and are skipped. Ambiguous profiles, incompatible rules or read errors cancel the import. Review the draft before applying it.
- UDP and TCP DNS on port 53 are handled on the selected adapter and recognized tunnel. For a new tunneled TLS connection, the resolver compares `whoami.cloudflare` replies against the direct exit. If a connection closes while idle, the resolver reconnects over the same route and verifies it again. Later queries can reuse the verified connection.
- Network events invalidate stale sessions, even when a reconnected interface reuses its name and index. An in-flight query may get a temporary DNS error. NoVPN does not replay it on a different route. The next request uses current policy. An app may need a fresh socket.
- The `novpn-dns.service` journal may show `novpn split DNS tunnel failure`. `Reuse` refers to a previous session. `TunnelTls` and `DirectTls` refer to establishing the corresponding protected connections.

Manual configuration uses `NOVPN_ADAPTER_DNS_TLS=1`, `NOVPN_HAPP_DNS=1` and, for example, `NOVPN_HAPP_DIRECT_DNS="vk.ru vk.com userapi.com"`. Disabling domain splitting keeps the list and adapter protection. Turning off adapter encryption also disables splitting.

### Compare DNS routes

With the tunnel connected, open **Diagnostics → DNS and conflicts → DNS splitting → Compare routes**. You can cancel the comparison. The command below starts the test immediately as your normal user.

```bash
novpn --diagnose auto dns-split
```

NoVPN makes two IPv4 control lookups using Cloudflare DNS over TLS on port 853. It checks `vk.ru` directly and `example.com` through the VPN. If an address fails, retries stay on the same route. The comparison requires the same Cloudflare resolver address on both paths.

The tool requests the `whoami.cloudflare` CH-class TXT record on each connection. Cloudflare sees both source addresses. NoVPN compares them in memory and omits them from the report. Equal addresses, missing responses, a network change or an unavailable tunnel leave separate exits unverified.

Separate exits prove the paths of these **two test queries**. Read the system and NoVPN policy lines separately to see how ordinary queries would be handled. The check changes no DNS or application rules and only runs on request.

### Privacy and limits

Under **Diagnostics → Connection test → What can my ISP see?**, select **Check** and confirm the one-time direct test. If the DNS mode changes between confirmation and execution, NoVPN cancels before the first request.

- Auto protects ordinary UDP and TCP DNS on port 53 leaving the selected adapter. Direct and Direct only groups retain their separate protected path. NoVPN's marked local resolver address `127.0.0.57` is specific to that path.
- Requests to a home router on port 53 may also be intercepted. Local names and corporate zones may stop resolving. The resolver rejects single-label names and several local suffixes, but cannot identify every internal domain. A client bound to a specific device may reject a response from a local address.
- Browser caches, applications with their own DoH or DoT, other VPN software and nonstandard resolver ports can behave differently. This setting changes DNS handling, not the website route.
- DNS encryption protects queries between your computer and the resolver. The resolver still receives the name. On a direct connection, the network can still see destination IPs, timing, volume and potentially the name in the TLS handshake. DNS encryption alone does not hide that information.

## Application rules

### Preview without installing

Keep `NoVPN-Desktop.sh`, `NoVPN-Linux.sh` and `NoVPN-Linux.sh.sig` together in the extracted folder. Run these commands as your desktop user.

```bash
bash NoVPN-Linux.sh --check --with-desktop
bash NoVPN-Desktop.sh
```

Opening the window leaves services untouched. You can inspect applications, Steam libraries and the current network. **Updates** offers **Install services** or **Update services** when the adjacent installer matches the checksum embedded in the manager and the services are missing or older. It checks the installer signature before launching it. Quit games and Steam first.

After installation, start **NoVPN** from the menu or run `novpn-manager` as a normal user. **Minimize to tray** keeps one tray icon. Opening another copy raises the existing window. The close button and **Quit** remove the icon and prompt about unsaved changes. The services continue running.

### Choose a route

**Quit the application first, including any tray icon.** Opening a second window can reuse the original process.

1. Open **Applications**. Search by name or file with `Ctrl+F`. Press `F5` to refresh.
2. Choose **Direct** for a direct connection with NoVPN DNS, **Direct · system DNS** to keep system name resolution, or **System default** to use Linux routing. The system route depends on your VPN settings.
3. Click **Apply** (`Ctrl+S`). Review the list. You can still go back or discard all changes. Click **Save**.
4. Start the application again. Check its launch method. **By executable** lets you start it normally. **Via shortcut** requires its configured shortcut. Restart Steam itself after changing game rules.

| Page | What you can do |
| --- | --- |
| **Steam games** | Set an AppID override or choose **Default** to clear it. The manager reads local artwork and manifests, including additional Steam libraries. |
| **Activity** | Select a process group for the last 60 speed samples. Select it again for the combined graph. |
| **Diagnostics** | Compare kernel routes to an IP, inspect a fresh socket mark, test DNS and check services, tunnels and zapret. |
| **Settings** | Choose your UI language. Network adapter and domain exceptions apply to the whole computer and need separate Polkit approval. |
| **Profiles** | Review a preset, save your selection, export JSON or restore a backup. |
| **Log** | Inspect up to 150 local events and 60 available service entries. NoVPN does not post them to GitHub. |
| **Updates** | Check the public release, verify its signature, download a ZIP and choose notifications. |
| **Maintenance** | Check files, repair the installed version or [remove NoVPN](#uninstalling). |

**Activity** shows download ↓ and upload ↑ rates calculated from byte counter differences over the sample interval. A KiB/s is 1,024 bytes per second. The axis starts at 1 KiB/s even at zero. **All processes** only sums monitored groups. The graph subscribes to nftables counters while visible and unsubscribes when minimized or when you leave the page.

**Steam launches** shows the last observed outgoing interface for up to 30 seconds. A rule, the observed interface and your external IP tell you different things. Without matching packets the interface may be unknown. Open TCP sockets can supply an estimate if counters are unavailable. On 2.0 services, measurements could precede redirection.

In 2.6.2, a launcher helper such as GOverlay’s `bgmod` stays in the game’s process chain. When NoVPN matches the AppID, process chain and start times, it shows one card for that launch. The chart uses the game group’s counters. Two independent launches of the same game still have separate cards.

External tests ask for confirmation. The ping comparison sends six ICMP requests each with `novpn` and `viavpn`. Filtering can cause loss. Latency to the control IP may differ from game latency. The IPv4 comparison makes two HTTPS requests to `ifconfig.me/ip`, which sees both addresses. A local `ip route get` lookup sends no packets to the destination.

### Categories and profiles

Use **Applications → All categories**. NoVPN looks at the shortcut name and command, file associations, `Categories` and `MimeType`. Pinokio and LM Studio are under **AI and models**. Game clients appear under **Games**. VPN clients have a separate category to protect their own connections.

Applying a category changes the draft for **all its current entries**, including search results hidden by your filter. Adjust individual entries before saving. Repeat the category action for new apps.

```bash
novpn-desktop categories
novpn-desktop category ai --mode=direct
novpn-desktop category ai --mode=direct --apply
```

The second line previews changes. Only the third writes them. Ordinary modes are `system`, `direct` and `system-dns`. Torrent modes are `system` and `torrent`. For VPN clients you can restore system routing.

**Gaming** routes Steam directly, preserves game overrides and resets other ordinary apps to system routing. **Work** clears regular app and game rules. Both keep existing **Direct only** rules for torrent clients. A new profile includes your current draft. The manager keeps the last 20 rule backups.

JSON exports include active modes, profiles, adapter selection and domains. Shortcut commands, keys and GitHub credentials are excluded. Review skipped apps and games before restoring. Network settings load into a draft for separate confirmation. The installer also makes [system backups](#updates-and-backups).

### Electron and Chromium

These apps can move to a [different systemd group](https://chromium.googlesource.com/chromium/src/+/HEAD/components/dbus/xdg/systemd.cc) after opening a window. A later downloader or network process might then follow a different route. After a fresh launch, open **Activity → Electron and Chromium** while transferring data. Inspect the PID, available versions, group membership and observed interface.

The manager checks periodically while monitoring apps and on **Check**. It rechecks before warning about a process that left its direct group. **Direct only** checks the specific protected group. An unknown version or lack of packets alone does not trigger a warning. **Updates → Notifications** controls alerts. The card stays visible if you disable alerts. This check never closes the app or changes its route.

`novpn --browsers` reports JSON for your tracked launches. `escaped` is a PID outside the group, or `0`. Empty session markers under `novpn-browsers` identify the PID, start time and group. They store no command lines or site addresses.

<details>
<summary>Launch compatibility for unusual builds</summary>

The [Rust launcher](native/src/sys/chromium.rs) inspects the package layout, symlinks, simple `env` wrappers and up to two small scripts with `exec`. It can pass an empty `FLATPAK_SANDBOX_DIR` to compatible Electron builds, preserving existing values. It also recognizes the `.AppImage` extension before the image is mounted. ViaVPN removes the empty hint when NoVPN supplied it.

For standard Chrome and Chromium, NoVPN prepares a scope using the [browser identifier](https://chromium.googlesource.com/chromium/src/+/HEAD/base/version_info/nix/version_extra_utils.cc) and PID. `UnitExists` can simply mean the scope is ready. Separate DNS accounts for the PID after bubblewrap starts.

```bash
NOVPN_ELECTRON_SCOPE=1 novpn /path/to/app
NOVPN_CHROMIUM_APP_ID=org.example.Browser novpn /path/to/browser
NOVPN_ELECTRON_SCOPE=0 novpn /path/to/app
```

These commands opt in, specify a browser identifier or disable the workaround for one launch. Use the actual identifier between `app-` and `-PID.scope`, with dot-separated letters, digits and underscores. The wrapper must preserve the PID with `exec`. Flatpak, Snap, external services, wrappers that change the PID or clear the environment, and future browser versions need separate verification.

</details>

### Torrent clients and separate DNS

> [!WARNING]
> Peers and trackers see your ISP address. A direct route does not make torrent traffic anonymous.

1. Install the current services. Quit the torrent client and check for separate daemons.
2. Open **Applications → Torrents → Check binding**. For active executable rules, NoVPN checks the adapter and kernel DNS filters. The shortcut check uses empty TCP and UDP sockets without sending packets.
3. Select **Direct only** and keep the clients you want. Choose **Apply → Save**. NoVPN repeats the check before saving.
4. Start the client again using the indicated launch method. Check the outgoing interface in **Activity** during a transfer. To undo, select **System default**, save and restart the client.

Supported native clients include qBittorrent, Transmission GTK/Qt, KTorrent and Hydra Launcher. Hydra child processes, including games, inherit the policy while in the same group. Containers, separately started daemons, other instances, remote clients, internal resolvers and proxies need separate checks. A running instance may handle a magnet link on behalf of the new process.

[Cloudflare](https://developers.cloudflare.com/1.1.1.1/ip-addresses/) receives direct DNS queries. The default is plain UDP or TCP on port 53 to `1.1.1.1` and `1.0.0.1`. Enable [encrypted DNS](#encrypted-dns) for DNS over TLS with filtered fallback. The [torrent launcher](native/src/sys/torrent.rs) uses bubblewrap to give the process tree its own resolver view of `resolv.conf` and `nsswitch.conf`. It uses local files and direct DNS, restricts access to the system resolver and ignores system DNS domain exceptions. System files stay intact.

Starting with 2.6.1, `novpn --torrent` supports clients that always query `127.0.0.53:53`. NoVPN routes these UDP and TCP queries directly to `1.1.1.1` or to its own encrypted resolver when encryption is on. Replies retain the original server address, including `::ffff:127.0.0.53` on dual-stack sockets. The system resolver never receives these queries.

Starting with 2.6.3, **Direct only** checks TCP and UDP binds with eBPF. If a client tries every interface, the kernel rejects attempts to bind to a VPN address or any other unselected adapter. It also checks the IPv6 scope ID. Network events refresh the allowed addresses. Executable rules use the new uplink for new sockets. With `novpn --torrent`, restart the client after changing adapters. On kernels that cannot verify a link-local IPv6 scope, this legacy mode rejects binds to `fe80::/10`. After updating, quit the client completely, including its tray process, and reopen it. The check cannot change existing binds.

The service checks the kernel-provided process identity, user and group. Commands and arguments stay on the user side. [Socket binding](https://docs.ebpf.io/linux/program-type/BPF_PROG_TYPE_CGROUP_SOCK/) and [cgroup packet filters](https://docs.ebpf.io/linux/program-type/BPF_PROG_TYPE_CGROUP_SKB/) keep working after the setup service exits. Losing the adapter blocks transfers via another device. Restart the client after moving between Ethernet and Wi-Fi. Loopback proxies and a local web UI may be unreachable.

```bash
# Test without starting a transfer
novpn --torrent --check
# Launch a native client once
novpn --torrent qbittorrent
# Preview the category
novpn-desktop category torrents --mode=torrent
```

### Shortcuts and autostart

As of 2.5.0, `novpn-desktop` uses the manager's launch method selection. These commands run as your normal user.

| Command | Action |
| --- | --- |
| `novpn-desktop add steam` | Direct Steam and its games by default, with splitting off |
| `novpn-desktop add firefox --dns=system` | Direct Firefox with system DNS |
| `novpn-desktop add firefox` | Direct Firefox with NoVPN DNS |
| `novpn-desktop add steam.desktop` | Specify an exact shortcut name |
| `novpn-desktop add /usr/share/applications/steam.desktop` | Use an existing absolute path |
| `novpn-desktop list` | Show rules and changed shortcuts |
| `novpn-desktop restore-shortcuts` | Restore verified shortcuts and migrate their rules **without a prompt** |
| `novpn --apps verify` | Compare executable rules with kernel filters without writing |
| `novpn-desktop remove steam` | Restore the original Steam launch |
| `novpn-desktop remove firefox` | Restore the original Firefox launch |

The regular `add` command leaves VPN clients and torrent binding alone. Use the torrent category with `--apply` for a checked binding. User shortcuts take precedence over system shortcuts. If a name is ambiguous, repeat the command with an exact filename.

**By executable** stores the app association in `$XDG_STATE_HOME/novpn/executable-bindings.tsv`, normally under `~/.local/state/novpn/`. Removing a rule releases the associated paths.

**Via shortcut** creates a user copy for a system entry. Existing user entries get a `.novpn-bak` backup. NoVPN adjusts `Exec=` and D-Bus activation and updates an existing matching autostart entry. It does not enable autostart for a new app. Repeating `add` recognizes earlier edits. Check `list` before using `remove`, which restores a saved file or removes the generated copy. Restart the application.

### One-time launch

Pass the usual program command and its arguments after `novpn` or `viavpn`.

```bash
novpn steam
novpn --dns=system firefox
novpn firefox
novpn firefox --private-window
viavpn firefox
novpn --games
novpn --list
```

`viavpn` clears a direct override for this launch, even from a direct parent. It depends on the system's active VPN policy. `--games` shows Steam AppIDs, process chains and route reasons. `--list` or `-l` shows marking and active groups. Each launcher and `novpn-desktop` accepts `--help`.

## Steam game overrides

For ordinary direct Steam with [traffic splitting](#steam-traffic-splitting) off, use `novpn-desktop add steam` and restart the native client. These instructions assume Steam starts through NoVPN.

### Send one game through your system VPN

Open **Steam → Library → game → Properties → General → Launch Options**. Save any existing line first. If the field is empty, enter exactly this text.

```text
viavpn %command%
```

Steam replaces `%command%` at launch. Remove the prefix to undo. For a complex existing launch line, set the AppID in **Steam games** instead.

| Order | What controls the route |
| --- | --- |
| 1 | Explicit `viavpn %command%` for system routing or `novpn %command%` for direct routing |
| 2 | An individual manager rule in `~/.local/share/novpn/steam/<AppID>`. **Default** removes it. |
| 3 | `NOVPN_STEAM_GAMES` and `NOVPN_STEAM_VIA_VPN` in `/etc/novpn.conf` |

For several exceptions, edit the existing line in the configuration file. AppIDs are the numbers after `/app/` in Steam store URLs.

```bash
NOVPN_STEAM_VIA_VPN="570 730"
```

An empty string clears the list. `NOVPN_STEAM_GAMES=0` makes the system route the general game default. Restart Steam. Check **Steam games → Steam launches**, **Activity → Steam launches** or `novpn --games`. A system route uses the VPN only if your VPN handles that connection.

### Before the game's first socket

The Rust launcher `novpn-first` tests a new socket before handing over to recognized game commands. It checks the actual `SO_MARK`.

- **Direct** proceeds immediately if the mark is already `NOVPN_MARK` (normally `0x2024`). After a group change the launcher can wait up to 1.5 seconds for BPF. Events trigger an earlier recheck.
- **ViaVPN** requires a zero mark outside `novpn.slice` and releases the direct DNS interface binding. If still in a direct group, the launcher tries a separate `systemd-run --user` group once. The parent keeps its route.
- If it cannot confirm the requested mode, the launcher stops and explains why on standard error. Check `novpn --games` and marking services. `NOVPN_STEAM_FIRST_SOCKET=0` restores the older launch behavior. With `NOVPN_BPF=0` there is only packet marking for the direct route, so the early direct socket check is skipped.

For a recognized `steam-launch-wrapper … --` command this check runs after the wrapper picks a group and before `reaper`, Proton or the game. It understands quotes, environment assignments, `env`, `gamemoderun`, `mangohud` and `bgmod`. For the VPN route it can switch the wrapper's `--no-scope` to `--scope` while leaving game arguments intact.

Unknown launch commands are checked before the original shell line. A custom wrapper can still change groups or open sockets later. The launcher avoids repeated variable expansion for arguments containing `$`.

<details>
<summary>Steam Runtime and process groups</summary>

For `steam`, `steam.sh`, `steam-runtime` and `steam-native`, the launcher uses `~/.local/bin/novpn-steam-shell` via `STEAM_GAME_LAUNCH_SHELL`. Existing custom launch scripts stay in place and may behave differently. The standard handler selects `STEAM_LAUNCH_WRAPPER_SCOPE=0` to keep a direct game in its group, or `1` to let the system route take over.

With `NOVPN_STEAM_GAMES=1`, `novpn-steam-watch` starts the [Rust observer](native/src/main.rs) for the selected user's session. It follows cgroup v2 events, nested scopes and services, launch markers, `SteamAppId`, `SteamGameId`, `STEAM_COMPAT_APP_ID` and process relationships. It checks group identity and task start time before reusing a decision. Children may outlive their launcher. During a group move the old rule is removed and a live process can be recognized again for two seconds by UID, PID and start time.

A user-level helper listens to new `gameprocess_log.txt` events. NoVPN does not save full environment variables or log lines. The observer batches group events for 0.45 ms, allows a short launcher transition and uses `cgroup.events` for an empty group. It rechecks `/proc` if the executable changes while reading. These waits can overlap with the first socket test. Groups that already have a launch decision avoid another configuration read.

The observer manages BPF bindings for separate game groups. It retries if BPF is unavailable. nftables may still mark packets, but this cannot guarantee a mark at socket creation. Periodic checks supplement events every 10 seconds without Steam, 2 seconds with the client, 350 ms during startup and 1.1 seconds in a steady game. A timer takes over if inotify is unavailable.

The manager shows new launches immediately. If information is missing, it waits 20 seconds before considering an alert and rechecks on an event or the next 30-second refresh. A persistent issue for one AppID does not keep retriggering alerts when the group changes.

Conflicting evidence or unrelated processes prevent a direct rule for the whole group. A future Steam launch path that hides all identifying signals can go undetected. An unrecognized game may inherit the client route or use system routing. Check the launch options and restart after resolving the problem. Existing sockets may keep their original route.

</details>

## Network selection

NoVPN looks for an active physical Ethernet or Wi-Fi adapter with an IPv4 default gateway in the main table. It ignores VPN tunnels, bridges, virtual devices and disconnected links. The lowest route metric wins. A tie during installation requires an explicit choice.

```bash
ip -br link
ip -4 route show table main default
```

Replace `NAME` with the device after `dev` on the desired physical route.

```bash
bash NoVPN-Linux.sh --check --iface NAME
bash NoVPN-Linux.sh --iface NAME
```

- `NOVPN_AUTO_IFACE=1` follows a change between Wi-Fi and Ethernet. On a tie it keeps a working current adapter. `--iface` pins a device with `NOVPN_AUTO_IFACE=0`. Updates preserve a manual choice. Restore automatic selection in **Settings**.
- A gateway change, VPN reconnect or resume triggers synchronization. See `/run/novpn/iface` for the current adapter.
- Without a suitable IPv4 gateway, the direct table gets `unreachable default`. A gateway returning restores routing. An existing game may need to reconnect.
- IPv6 gets a direct route when an IPv6 gateway is present and `unreachable default` otherwise.

### Network events and recovery

`novpn-core` handles routing, DNS and bindings. `novpn-first` handles early Steam and ViaVPN checks. `novpn-steam-rs` follows game groups. `novpn-net-watch` receives network events. These system components are written in Rust. The desktop manager and shortcut tools still use Python.

One `novpn-network.service` process per computer listens to kernel link, address, route and policy changes over Netlink. NetworkManager reports DHCP, DNS and VPN changes. Resume triggers another check. The network service batches events within 250 ms, starts within 1.5 seconds of a continuous burst when idle, queues changes during work and leaves at least a second between passes. This does not delay game launches.

Failures get up to three retries after 1, 3 and 10 seconds. The main loop signals the systemd watchdog every three seconds without rereading route tables. Six seconds of silence triggers recovery. After a crash it restarts after one second. An intentional stop stays stopped. A `pidfd` monitors long-running child tasks. They have a 50-second startup limit and a hung command is interrupted at 60 seconds.

Domain refresh is scheduled only for a nonempty list. Unchanged addresses avoid route and firewall work. Steam observation runs independently. If your VPN changes state internally without a network event, inspect the logs and request synchronization when appropriate.

```bash
systemctl is-active novpn-network.service
journalctl -b -u novpn-network.service -u novpn-maintain.service -u novpn-domains.service
sudo systemctl reload novpn-route.service
```

## Routing and DNS

### Packet path

The `novpn` launcher starts an application through `systemd-run` inside `novpn.slice`. A new child normally inherits the group. An already running browser or a separate service can retain an earlier route. BPF can set `SO_MARK` as the socket is created.

The Rust service applies the `inet novpn` nftables rules in one transaction. The `output` chain at `mangle - 10` identifies the process group, marks packets and connections and restores marks on later packets. On the selected interface it applies masquerading and adjusts TCP MSS to the path MTU.

| Default priority | Linux policy for NoVPN-marked traffic |
| --- | --- |
| `999` | For network and domain exceptions, allow the complete `main` table |
| `1000` | Keep routes in `main` with prefixes of `/2` or longer, including local routes. Skip `/0` and the two `/1` routes sometimes installed by VPNs |
| `1001` | Try table `100` with the physical gateway |
| `1002` | Return `unreachable` if no route matched |

The last rule applies to IPv4 and IPv6 even if the event handler hangs. If the table lookup and final rule both disappear, `direct_guard` checks the actual egress. It allows the chosen device, loopback, local and private bridge destinations and explicit exceptions. Adapter changes and both exception sets update atomically. ViaVPN uses unmarked system routing. It can be direct when the VPN is off.

If BPF is unavailable, nftables can mark packets later. This explains why some traffic may still work after a BPF warning. Existing UDP sessions may break when changing VPN state.

### AmneziaWG, WireGuard and sing-box

A VPN kill switch can intentionally prevent direct access. Inspect your client's policy, including **Settings → Connection → KillSwitch** in AmneziaVPN for Linux. Disabling it can expose other apps when the tunnel drops. NoVPN leaves your VPN profile untouched. Check more specific routes, earlier policy rules and any firewall restrictions for the destination.

With sing-box `auto_redirect`, compare `auto_redirect_output_mark` with `NOVPN_MARK` (default `0x2024`). If your VPN returns a synthetic FakeIP, inspect the DNS path as well.

### Network and domain exceptions

The shipped `NOVPN_VIA_VPN` includes an Akamai network once needed for Steam trailers. It enables ordinary `main` lookup for **every NoVPN app and the entire subnet**. It cannot recognize a particular video. Use `NOVPN_VIA_VPN=""` to clear it.

In **Settings**, separate up to 32 exact domain names with spaces or commas. International names are supported. Omit schemes, ports, IPs and wildcards. List subdomains individually.

```bash
NOVPN_VIA_VPN_DOMAINS="video.example.org cdn.example.org"
```

The service gets up to 24 public IPs per name through system `getent ahosts` after startup, roughly every five minutes and on adapter changes. Failed lookups reuse results for at most 30 minutes after the last success. Removing a name removes unshared exceptions at the next sync. Inspect **Settings** or `/run/novpn/domains.json`.

An exception is IP-based. Other sites on the same IP share it. A different resolver or CDN change can produce different addresses. A system route may be direct with the VPN off.

### Standard DNS behavior

The following applies with [encrypted DNS](#encrypted-dns) off. `novpn --dns=system` uses `novpn-systemdns.slice`, removes the `nss-resolve` binding and keeps TCP and UDP requests to `127.0.0.53:53` on the system resolver. Other connections still get direct marks.

| Query | Default handling |
| --- | --- |
| `nss-resolve` | `SYSTEMD_NSS_RESOLVE_INTERFACE` requests the chosen device. systemd-resolved selects a server. |
| Local systemd-resolved IPv4 stub on port 53 | `ip novpn_dns` redirects UDP and TCP to a dedicated dnsmasq when packet and connection marks match. |
| External names via NoVPN dnsmasq | Direct to Cloudflare through the selected device, with a 512-entry cache. |
| Single-label names, `local`, `localhost`, `lan`, `home.arpa`, `ts.net` and reverse lookups | Return to the system resolver. |
| Custom application DNS, DoH or DoT | A stub redirect alone does not cover these paths. |

The dedicated DNS service runs as a dynamic user. Rules verify the listeners, restrict access and block it from contacting `1.1.1.1` or `1.0.0.1` via the wrong adapter. The system `resolv.conf` stays intact. ViaVPN removes the interface binding for its own launch.

## zapret compatibility

NoVPN selects the route. Your running zapret configuration determines which packets reach `nfqws` or `nfqws2`. NoVPN leaves zapret services, profiles and lists alone. It manages its own `inet novpn` and `ip novpn_dns` tables and, with encrypted DNS enabled, `inet novpn_dns` and `inet novpn_dot`. Cleanup targets NoVPN policy rules and tables.

1. Check that zapret is running, for example with `pgrep -x -l 'nfqws2?'`. If configured, verify `IFACE_WAN` and `IFACE_WAN6` include the actual outgoing adapter.
2. Check the protocol, port, IP, domain and exclusions in the active profile. A local proxy opens its own upstream socket, so inspect its route as well.
3. Launch the application, inspect `novpn --list`, start a fresh connection and compare any zapret counters before and after. Compare marks too. Typical zapret2 bits `0x40000000` and `0x20000000` do not overlap with `0x2024`, but some NoVPN rules match the entire mark.

<details>
<summary>Interpreting an existing profile</summary>

The firewall first selects packets for the queue. Profiles separated by `--new` may further match `--filter-tcp`, `--filter-udp`, `--filter-l7`, host lists and IP sets. For example, a UDP game server on port 27015 is within 1024–65535. That alone does not establish whether a particular strategy processes it.

In Zapret GUI versions with this layout, inspect `~/.config/zapret-gui/data/linux-active-strategy.txt` and the `tcpPorts`, `udpPorts` and `nfqwsArgs` fields in `linux-service.json`. Other installations may use `NFQWS2_PORTS_TCP`, `NFQWS2_PORTS_UDP` and `NFQWS2_OPT` in `config`.

The example in the [Russian guide](README.md#профили-порты-и-файлы-zapret) lists nine profiles in general (ALT11). It shows how `list-general.txt`, `list-google.txt`, `ipset-all.txt` and their user and exclusion files affect matching. A zapret exclusion changes processing in that profile. A NoVPN exception changes routing.

</details>

## Configuration

Use **Settings** for common changes. For advanced options use `sudoedit /etc/novpn.conf`. Back up the file first and edit the existing assignments. See the [template](novpn.conf).

| Setting | Default | Purpose |
| --- | --- | --- |
| `NOVPN_IFACE` | `auto` | Physical adapter chosen at installation or setup. See `/run/novpn/iface` for the active device |
| `NOVPN_AUTO_IFACE` | `1` | Automatic switching. Set to `0` to pin the configured device |
| `NOVPN_ADAPTER_DNS_TLS` | `0` | Encrypt standard DNS on the physical adapter and in direct groups |
| `NOVPN_HAPP_DNS` | `0` | Optional DNS splitting, requires adapter DNS encryption |
| `NOVPN_HAPP_DIRECT_DNS` | Empty | Direct DNS names for split mode. A suffix includes its subdomains. `full:` matches exactly |
| `NOVPN_VIA_VPN_DOMAINS` | Empty | Names whose resolved IPs may use the whole `main` table |
| `NOVPN_MARK` | `0x2024` | Mark shared by sockets, routing, nftables and DNS |
| `NOVPN_TABLE` | `100` | Direct route table from 1 to 251 |
| `NOVPN_PRIO` | `1000` | Base priority from 2 to 32763. Requires four positions from one below to two above |
| `NOVPN_SLICE` | `novpn.slice` | Application group, also referenced by services and launch commands |
| `NOVPN_WAIT` | `60` | Seconds the marking service waits for the group at login |
| `NOVPN_BPF` | `1` | Early socket marking. With `0` only packet rules remain |
| `NOVPN_VIA_VPN` | `2.21.0.0/16` | Destination networks eligible for ordinary routing |
| `NOVPN_STEAM_GAMES` | `1` | Follow games with Steam. With `0` the observer exits and the standard launcher defaults to system routing for games |
| `NOVPN_STEAM_FIRST_SOCKET` | `1` | Check a fresh socket before executing a game |
| `NOVPN_STEAM_VIA_VPN` | Empty | Space-separated AppID exceptions |

For Steam-only changes, quit games and Steam, run `sudo systemctl restart "novpn-steam@$UID.service"` from Bash and start Steam again. For domain, subnet or adapter changes, run `sudo systemctl reload novpn-route.service`.

Changes to BPF, the mark, table or priorities require `sudo systemctl restart novpn-route.service`. Check for conflicts and close your games first. Validate syntax with `sh -n /etc/novpn.conf` and inspect the proposed settings with `bash NoVPN-Linux.sh --check`. The service records active parameters in `/run/novpn/policy.json` for cleanup. NoVPN routes and rules use protocol `242`.

The manager saves the previous network configuration in `/etc/novpn.conf.previous`. If applying new settings fails it attempts to restore the file and routes.

## System changes

Network settings and global services affect the whole computer. An instance containing a UID serves that user. Paths below refer to the **ZIP installation**. XDG environment variables can change user paths.

| Service | Role |
| --- | --- |
| `novpn-route.service` | Install and remove nftables, route rules and the direct table |
| `novpn-dns.service` | Dedicated dnsmasq and DNS rules |
| `novpn-mark@UID.service` | Bind rules and BPF to a user group |
| `novpn-steam@UID.service` | Observe separate game groups and remove stale rules |
| `novpn-anchor.service` | Keep the user slice present between launches |
| `novpn-network.service` and `novpn-maintain.service` | Listen to changes and check gateway, policy, firewall and DNS |
| `novpn-domains.service` and `novpn-resume.service` | Refresh domain addresses and request sync after sleep |
| `novpn-torrent@UID.socket` and matching service | Set up interface restrictions for protected torrent launches |
| `novpn-traffic@UID.socket` and matching service | Collect activity counters while subscribed, using `inet novpn_meter_UID` |

| Path | Contents |
| --- | --- |
| `/usr/local/bin/` | `novpn`, `viavpn`, `novpn-desktop` and `novpn-manager` |
| `/usr/local/lib/novpn/` | Rust components, launch helpers, rules, diagnostics, `integrity.json` and the signed installer for offline repair when available |
| `/etc/novpn.conf` and `/etc/novpn-dns.conf` | Routing and DNS configuration |
| `/etc/systemd/system/` and `/etc/systemd/user/` | Service definitions, sockets and slices |
| `/etc/NetworkManager/dispatcher.d/50-novpn` | NetworkManager event hook |
| `~/.local/bin/novpn-steam-shell` | Steam bridge that can find the host script via `/run/host` |
| `~/.local/share/applications/` and `~/.config/autostart/` | User shortcut copies and existing autostart entries marked `X-Novpn=true` |
| `~/.local/share/novpn/steam/` | AppID overrides |
| `~/.local/state/novpn/` | Preferences, profiles, backup files, shortcut checksums and manager log |
| `/usr/local/share/applications/` and `/usr/local/share/icons/` | Manager launcher and icon |
| `/run/novpn/` | Runtime route and DNS data, domain IPs, `traffic-UID.sock` and temporary Steam state |
| `/sys/fs/bpf/novpn-UID` and `/sys/fs/bpf/nvsteam/` | Pinned BPF objects |
| `/var/backups/novpn/` | Copies of replaced system files |

NoVPN leaves game files, Steam libraries, Steam's own launch options and VPN client profiles untouched.

## Updates and backups

### Update without signing in to GitHub

1. Open **Updates → Check**. The manager requests the latest stable release from [240n/NoVPN](https://github.com/240n/NoVPN/releases/latest) over HTTPS.
2. **Verify signature** checks the remote installer without running it, even if the version is already installed. It downloads the installer, signature and checksums temporarily. For local files use [Check integrity](#integrity-and-repair).
3. For a newer release choose **Download ZIP** or **Check and install**. Each artifact has its own signature. The manager rechecks the repository identity, release contents, sizes, SHA-256 and publisher signature. If assets changed during download, check again.
4. Enable update notifications if desired. The installed manager checks on startup and every six hours while running, including in the tray. This is off by default. The portable window checks only on request. On GitHub use **Watch → Custom → Releases**.

The manager offers a stable version only if it is newer than both the current window and installed services. Installing requires your confirmation and system authorization. If GitHub is unavailable or rate-limits you, open the releases page in a browser. Previously saved ZIPs stay in your downloads folder.

From 2.5.1 use **Open releases** and upgrade with the complete ZIP. The update removes the old bundled GitHub CLI, preserving your system `gh`, login data and user settings. If the update rolls back, the old bundled copy returns with the previous files.

### What happens during an update

You can repeat the installation from a new ZIP without uninstalling first. Use the new installer even if you still have the original 1.0.0 file. Run `bash NoVPN-Linux.sh --check` for a preview.

- Recognized system files trigger an update, even if a service has been disabled. With only `/etc/novpn.conf` left, the installer offers to reuse settings. A clean system gets a new installation.
- The installer checks the embedded archive, dependencies, cgroup v2, NetworkManager, systemd-resolved, the adapter and IPv4 gateway. It validates configuration syntax, DNS listeners, file paths, policy priorities and route table conflicts. Check mode does not install packages or start services and may stop at the first problem.
- After confirmation it backs up files, stops active NoVPN services, replaces components and starts services again. It reuses the same UID instances and may re-enable services previously disabled.
- Existing settings are kept with the selected `NOVPN_IFACE`. Missing fields get template defaults. The DNS configuration preserves custom settings and updates standard server bindings. The runtime copy is `/run/novpn/dns.conf`.
- After a successful manager update from 2.3.1 or later the manager verifies the installed executable against the signed list and reopens the previous tab. It retains minimized or tray state when available. A failed or cancelled update or pending edits leave the current window open.
- If upgrading from 2.3.0 or earlier, quit the old tray icon once and start NoVPN from the menu. A terminal install also leaves the existing window running.

### Verifying release files

The manager checks signatures locally using OpenSSH. The publisher's Ed25519 fingerprint is `SHA256:p8VAkuymi1jmoAvuXHWwI47dSLQNM9qxGJ/rWmGXWqg`. Confirm it independently with the publisher before trusting it for the first time. The manager does not trust new keys supplied in a download.

Since 2.2.4, the manager includes the publisher key. If an administrator sets `/etc/novpn-release-signers`, **only that list** is trusted. An invalid signature, missing signature or permission problem blocks the action. Signing in again cannot repair a signature error. Stop and contact the publisher if verification fails.

For a system with an independently verified signer list, run this in the extracted 2.6.3 folder. Match the namespace to the exact version when checking a different release.

```bash
ssh-keygen -Y verify -f /etc/novpn-release-signers -I novpn \
  -n novpn-linux-v2.6.3 -s NoVPN-Linux.sh.sig < NoVPN-Linux.sh
```

An administrator-supplied signer entry uses the form `novpn namespaces="novpn-linux-v*" ssh-ed25519 PUBLIC_KEY_DATA`. Use the public key from the verified `.pub` file. The ZIP uses its own `-zip` namespace and detached `.zip.sig`.

### Backups and rollback

Before replacing system files the installer creates a unique `/var/backups/novpn/before-…/` directory with the original path structure.

```bash
sudo ls -lt /var/backups/novpn/
sudo find /var/backups/novpn/ -type f
```

Inspect the dates and contents. The most recent copy may be incomplete. There is no general `--restore` switch. If installation fails while changing files, the installer attempts rollback. For a user shortcut use `novpn-desktop remove` with the exact name. The backup has the `.novpn-bak` suffix. An old standard Steam bridge may have a `~/.local/bin/novpn-steam-shell.novpn-bak` copy.

## Diagnostics

### Test a connection

Open **Diagnostics → Applications**. Select a saved rule or a route, choose a service and click **Check**. You can test Steam, Battle.net, Rockstar Social Club, Hugging Face or a public domain without a path or port. A shortcut beside an application rule opens the same test.

The manager previews the destinations and route. A temporary Rust process sends requests via the installed launcher. The selected servers see your exit IP. You can stop the test. It leaves other app rules unchanged and exits when finished.

- **Steam** checks IPv4 resolution, a secure WebSocket to a connection manager, HTTPS to the store and a download server. A transient error may trigger one attempt on another eligible server via the same route. Locally validated names and ports come from recent client logs or built-in examples. Log contents and account details stay local.
- **Websites** show resolution, HTTPS and the HEAD response separately. After HEAD status 405, 418 or 501, you can approve a GET comparison. It repeats HEAD and, for a qualifying result, uses a new connection to the same IP with the same rule and fresh certificate verification. It reads headers, sends no cookies and follows no redirects.
- **Interpretation** depends on the stage. A 418 after TLS does not by itself indicate a DNS error. A 302 is a redirect. WebSocket 101 precedes account sign-in. Success cannot confirm a login, a specific game file or a live match. Timings include retries and several tests run in parallel. A route observation describes the test connection.

The following examples return JSON and **send requests immediately**. Use only the ones you intend to run.

```bash
novpn --diagnose direct steam
novpn --diagnose vpn steam
novpn --diagnose system battle
novpn --diagnose system-dns rockstar
novpn --diagnose strict models
novpn --diagnose direct host example.org
novpn --diagnose system host vk.ru --compare-get
```

`system` follows current system policy. The diagnostic `vpn` mode binds to a recognized tunnel and stops if none is available. Ordinary `viavpn` retains its usual system-route semantics.

### Check local state

Use Bash for `$UID` or substitute the number from `id -u`.

```bash
novpn-desktop list
novpn --list
systemctl is-active novpn-route novpn-dns "novpn-mark@$UID" "novpn-steam@$UID"
systemctl --user is-active novpn-anchor
```

The first command shows rules for future launches. The second shows running groups. `direct` means a direct route was selected, `via VPN` means system policy and `?` means a game group is awaiting a decision. `x` introduces a process count. After login, expect five active services with default settings. `active (exited)` can be normal for one-shot setup. The Steam observer exits if `NOVPN_STEAM_GAMES=0`.

### Check socket marking and the route to a server

```bash
sudo /usr/local/lib/novpn/novpn-route status
```

Look at `ip rule`, the direct table, `socket mark (BPF)`, game groups and `inet novpn`. Look for `attached`. A loaded program alone is insufficient. Check a new UDP socket without sending a packet.

```bash
novpn python3 - <<'PY'
import socket
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    print(hex(sock.getsockopt(socket.SOL_SOCKET, socket.SO_MARK)))
PY
```

The default is `0x2024`. For `0x0`, check `NOVPN_BPF` and the marking service log. This tests a fresh NoVPN socket. Use `novpn --games` for a separate game group.

Substitute a numeric IPv4 address for `ADDRESS` and your actual mark if different. These commands ask the kernel without sending packets.

```bash
ip -4 route get ADDRESS
ip -4 route get ADDRESS mark 0x2024
```

Compare `dev` and `via`. The second should use the physical interface for an external destination with no exceptions.

### Compare external IPs and DNS

Optional IPv4 test with the VPN connected. Only proceed if you want to share both addresses with the external service.

```bash
curl -4 -fsS https://ifconfig.me/ip
echo
novpn curl -4 -fsS https://ifconfig.me/ip
echo
```

For a resolver check, run the following commands.

```bash
systemctl status novpn-dns.service --no-pager
novpn getent ahostsv4 example.org
sudo nft list table ip novpn_dns
```

Returning an address demonstrates name resolution. Compare `intercept` and `guard` counters around a fresh query. A cache, `nss-resolve` or a browser's internal DNS may explain unchanged counters. A rising `guard` reject counter points to a configured resolver being contacted via another interface.

### Logs

```bash
journalctl -b -u novpn-route.service -u novpn-dns.service -n 60 --no-pager
journalctl -b -u "novpn-mark@$UID.service" -u "novpn-steam@$UID.service" -n 60 --no-pager
journalctl --user -b -u novpn-anchor.service -n 30 --no-pager
```

`-b` selects the current boot. System logs may require administrator access. Use `journalctl -f -u "novpn-steam@$UID.service"` to watch new entries. **Before sharing a report**, redact addresses, adapter and user names, local paths, account details and secrets.

## Troubleshooting

| Symptom | First checks |
| --- | --- |
| Installer cannot select an adapter | Check the physical link and IPv4 default gateway in `main`. Try `--check --iface NAME`. |
| A table or priority is busy | Inspect `ip -4 rule` and `ip -4 route show table all`. Repeat with `-6`. Choose free values. |
| An app keeps its previous route | Quit the tray icon and background instance. Compare `novpn-desktop list` with `novpn --list` and check the indicated launch method. |
| Broken shortcut after an app update | Compare the user copy to the updated system original. Back up manual edits. Restore the old rule with `remove` before configuring it again with `add`. |
| A game uses an unexpected route | Check AppID, launch prefixes, `STEAM_GAME_LAUNCH_SHELL`, the process group and `novpn --games`. |
| Services are active but a NoVPN table is missing | Another program may have cleared nftables. Check `novpn-maintain.service` logs and run `sudo systemctl reload novpn-route.service`. |
| A site works only via VPN | Check resolution and route separately. Compare HTTPS responses before drawing conclusions about availability. |
| A game hangs while checking latency | Inspect the actual destination and outgoing interface. A successful web check does not establish UDP reachability. |

## Integrity and repair

**Maintenance → Check integrity** compares the local file list, size, ownership, permissions and SHA-256. [Integrity checks](gui/integrity.py) use a manifest included in the signed installer. The two network configuration files are checked separately. This step leaves system files unchanged.

1. Quit active games and managed apps. Restarting services can break connections.
2. If the installed manager fails to start, quit any old tray instance. Extract a signed ZIP of the **same version** and run `bash NoVPN-Desktop.sh`. Keep the installer, signature and any legacy `support` folder alongside it.
3. Click **Check integrity**. For changed or missing program files, choose **Restore** and confirm. The manager checks the signature and version. The installer checks again after authorization and acquiring the installation lock. Network settings are preserved byte for byte. The manager rechecks files afterward.

A complete signed installation can be repaired offline. With only a local file list, repair remains unavailable until a trusted matching bundle is present. Investigate unexpected symlinks or network configuration errors first. Versions before 2.3 did not ship a manifest.

## Uninstalling

Quit games, Steam, torrent clients and apps with rules. Remove any `novpn` or `viavpn` prefixes you manually added to game launch options. **System services, sockets and routes affect all users.** The manager restores shortcuts and autostart entries for the current user. Restore entries for other accounts first.

Open **Maintenance → Uninstall NoVPN** and review the list.

- **Keep settings and backups** is the default. Network settings, profiles, game rules and backups remain. Active application rules get a fresh backup. After reinstalling, review and apply it in **Profiles**.
- **Delete all NoVPN data** also removes system settings, installer backups, your rules, profiles, manager log and automatic copies. Review the list and type `DELETE` in English or `УДАЛИТЬ` in Russian. Unknown files, other users' profiles, manual exports, downloaded archives, the system journal, administrator trust policy and shared dependencies remain.

If a shortcut has manual edits, the manager stops before removing services. Cancelling authorization restores changed shortcuts and autostart entries.

### Terminal removal

Run `novpn-desktop list` as your desktop user and restore each changed entry, for example `novpn-desktop remove steam`. Then run this in the extracted installer directory and confirm.

```bash
bash NoVPN-Linux.sh --uninstall
```

The [uninstaller](uninstall.sh) removes services and rules for all users, commands, system helpers, units, the NetworkManager hook, temporary state and pinned BPF programs. It keeps `/etc/novpn.conf`, `/etc/novpn-dns.conf`, user rules, profiles, backups, `~/.local/bin/novpn-steam-shell` and dependencies.

`bash NoVPN-Linux.sh --uninstall --purge` also removes system settings and backups. Use the manager for shortcut restoration and choices about personal data.

## License

NoVPN source is licensed under the [GNU General Public License version 3 only](LICENSE) (`GPL-3.0-only`). Older bundles that included the GitHub CLI provided its own license in `support/GitHub-CLI-LICENSE.txt`.

## Build from source

Build as a regular user on x86_64 Linux. You need Rust with edition 2024 and `std::fs::File::try_lock`, Cargo, a C compiler, a linker, static libc, CMake and development libraries for jansson and libidn2. Some isolated tests also need `nftables/libnftables.h`.

```bash
cargo fetch --manifest-path native/diagnose/Cargo.toml --locked --target x86_64-unknown-linux-gnu
cargo fetch --manifest-path native/split/Cargo.toml --locked --target x86_64-unknown-linux-gnu
sh build.sh
python3 packaging/build.py "$(cat VERSION)"
bash dist/NoVPN-Linux.sh --check --with-desktop
```

`sh build.sh` writes checksums to `results/SHA256SUMS`. A local build is unsigned unless the publisher explicitly signs it. Review it before installing anything.

## Tests and release builds

From the repository root, after building, use the isolated desktop wrapper to keep tests away from the real home directory, running services and external network.

```bash
sh tests/offline_desktop.sh -m unittest discover -s tests -v
cargo test --manifest-path native/split/Cargo.toml --offline --locked
cargo test --manifest-path native/diagnose/Cargo.toml --release --offline --locked
cargo test --manifest-path native/Cargo.toml --offline --locked
(cd dist && sha256sum -c SHA256SUMS)
for test in desktop_ui language_ui maintenance_ui github_ui browser_ui tray_ui restart_ui
do
  sh tests/offline_desktop.sh "tests/$test.py" dist/NoVPN-Desktop.sh
done
```

### Integration and fault tests

Check test prerequisites first. Kernel tests target Arch x86_64 with QEMU, matching kernel modules and, for `--kvm` tests, hardware virtualization. The installer and event tests need bubblewrap. Use disposable environments for privileged integration checks.

```bash
observer=native/target/release/novpn-steam-watch
python3 -I tests/steam_integration.py "$observer"
python3 -I tests/real_session.py "$observer"
python3 -I tests/benchmark_steam.py "$observer" --seconds 120 --rounds 3 --launches 24 --extra-case 11 3
python3 -I tests/isolated_network.py --observer "$observer"
python3 -I tests/isolated_events.py native/target/release/novpn-net-watch --idle 140
python3 -I tests/observer_cost.py "$observer"
python3 -I tests/isolated_kernel.py "$observer"
python3 -I tests/isolated_kernel.py --systemd "$observer"
python3 -I tests/isolated_kernel.py --systemd --failures --kvm "$observer"
python3 -I tests/isolated_install.py dist/NoVPN-Linux.sh
python3 -I tests/isolated_install.py dist/NoVPN-Linux.sh --maintenance
```

- Observer tests use synthetic cgroup and `/proc` trees. The `helpers` case represents **one game**, 16 Steam web helpers and 32 game or Wine children. CPU is a share of one logical core. The benchmark counts child CPU and PSS. The synthetic run simulates external route and BPF changes.
- Encrypted DNS tests use an isolated guest with local endpoints. See [the DNS harness](tests/isolated_dot.py) for adapter, reconnect, tunnel, failure and idle CPU scenarios.
- Kernel and network tests cover group movement, first socket marks, switching adapters, service failure and recovery. See [the full test matrix in Russian](README.md#проверки-и-сборка-релиза) for comparative scripts and older release fixtures.
- Installer tests use a temporary filesystem. For upgrade tests, supply independently verified older installers with the relevant flags, for example `--stable-251 /path/to/v2.5.1/NoVPN-Linux.sh`.
- UI tests use temporary state and offscreen Qt. The language test covers live switching, tray actions, safe removal prompts, the project links and saved preferences. Signature and HTTPS tests include rejected or changed assets.

### Packaging

`python3 packaging/build.py "$(cat VERSION)"` creates `NoVPN-Linux.sh`, `NoVPN-Desktop.sh`, `NoVPN-Rust-Check.sh` and `SHA256SUMS` under `dist/`. Run `python3 packaging/bundle.py` for a local ZIP including the license.

For a publisher build, verify the sources and artifacts first. Only the publisher needs a private signing key.

```bash
python3 packaging/sign_release.py dist/NoVPN-Linux.sh --key "$SIGNING_KEY"
python3 packaging/bundle.py --require-signature
python3 packaging/sign_release.py "dist/NoVPN-$(cat VERSION)-linux-x86_64.zip" --key "$SIGNING_KEY"
```

[OpenSSH](https://man.openbsd.org/ssh-keygen.1) verifies the installer and ZIP in different versioned namespaces, such as `novpn-linux-v2.6.3` and `novpn-linux-v2.6.3-zip`. A release contains the ZIP, its detached signature, the three shell files, `SHA256SUMS` and `NoVPN-Linux.sh.sig`. Packaging and testing do not upload a release.
