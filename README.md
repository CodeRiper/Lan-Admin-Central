# LAN Admin Central

### A clearer way to discover, inspect, and administer authorized LAN devices.

**By Akash J. · Windows-first desktop application · Rust**

[Visit the product website](https://coderiper.github.io/Lan-Admin-Central/) · [Download the latest Windows build](https://github.com/CodeRiper/Lan-Admin-Central/releases/latest) · [Browse all features](https://coderiper.github.io/Lan-Admin-Central/features.html)

Website gallery updated with the latest supplied application captures. Private details are masked.

![Real LAN Admin Central inventory screen with fictionalized device identifiers](docs/assets/lan-admin-ui-activity.png)

These are application captures with private values masked. Network addresses, hostnames, usernames, MAC addresses, local profile paths, and target labels were replaced with fictional demo values before publication. See the [full screenshot gallery](https://coderiper.github.io/Lan-Admin-Central/screenshots.html).

LAN Admin Central brings network discovery, device inventory, and selected remote support actions into one Windows desktop workspace. It is designed for IT administrators working on networks they own or are explicitly authorized to manage.

## Product pages

- [Overview and download](https://coderiper.github.io/Lan-Admin-Central/)
- [Features and platform requirements](https://coderiper.github.io/Lan-Admin-Central/features.html)
- [Application screenshots](https://coderiper.github.io/Lan-Admin-Central/screenshots.html)
- [How the workflow works](https://coderiper.github.io/Lan-Admin-Central/workflow.html)
- [Security and privacy notes](https://coderiper.github.io/Lan-Admin-Central/security.html)

## What it can do

### Discover and inventory

- Scan IPv4 subnets, address ranges, and individual hosts.
- Detect online hosts using reachability checks, common TCP ports, and same-LAN ARP probing where supported.
- Display discovered hostnames, IP addresses, MAC/vendor details when available, and network service signals.
- Review route-conflict warnings, including overlapping VPN routes.
- Export device inventory to CSV.

### Inspect target computers

- Collect system details and logged-in user/session information where permitted.
- Inventory installed programs and review running processes.
- Live Monitor refreshes selected endpoint process snapshots every five seconds while the page is open when the remote query works. Failed queries back off to 30 seconds to avoid flooding the execution log; refresh can retry immediately. Working-set memory bars and end-task controls are available when process data is available.
- Crash Reports checks selected endpoints every 30 seconds while open and keeps event history in a local SQLite database under `%LOCALAPPDATA%\LanAdminCentral`.
- Inspect services and event logs, or open Windows management consoles.
- Run a Remote PowerShell command after confirmation when the account and target policy allow it.
- Diagnose connectivity and management access.
- Endpoint Monitoring explains which PC, user, application, and event occurred, with Activity, Applications, Users, and Collection health views.

### What changed in v0.5.11

- Live Monitor classifies recent endpoint activity as Measuring, Idle, Working, or Under strain and shows signed-in, locked, or unknown presence separately.
- Event classification now checks the Windows provider as well as the event ID, avoiding misleading Security-SPP, Kernel-Processor-Power, and routine NTFS incidents.
- Repeated events are grouped, inferred users are labelled, routine error reports are hidden by default, and CSV export contains only the filtered rows.

### Run authorized support actions

- Send an attributed message; restart, shut down, or cancel a pending operation.
- Lock or disconnect a session, inspect active users, and manage processes.
- Apply Quick Command app open/close, browser URL/search, and text workflows to multiple selected endpoints; review per-host results.
- Open a URL or search in a supported browser; request fullscreen/kiosk mode or YouTube autoplay.
- Install MSI or vendor EXE packages on selected endpoints, with package options and per-host results.
- Scan selected PCs for installed software, then request MSI uninstall for a chosen application across selected endpoints.
- Browse authorized Windows administrative shares in File Explorer and send Wake-on-LAN packets.

### What changed from v0.5.8 to v0.5.9

- Quick Command app actions now use the selected endpoint set, confirm the target count, and return results for each device.
- Installed application rows include **Open all** and **Close all** actions for the selected endpoints.
- Software Management scans the selected PCs, supports MSI and vendor EXE deployment, and can uninstall a chosen MSI application across the selected hosts.
- The website and README show the updated application captures with private details masked.

Installed software inventory is collected from one selected host at a time in Quick Command. Software Management scans the selected endpoint set for uninstall inventory. Remote success still depends on target permissions, management services, and an interactive user for visible app windows.

The application does **not** provide remote desktop, screen viewing, or unattended remote control of a user's desktop.

Quick Command supports multi-device app launch, close, browser, URL/search, and text workflows for selected endpoints. Visible windows require an interactive signed-in user on each target. Browser settings, website behavior, and policy can block autoplay; the application can request autoplay but cannot guarantee video playback.

<details>
<summary>More application screenshots</summary>

![Quick Command with private values hidden](docs/assets/lan-admin-ui-quick-command.png)

![Audit timeline with private values hidden](docs/assets/lan-admin-ui-audit.png)

![Event details with private values hidden](docs/assets/lan-admin-ui-events.png)

![Workspace windows with private values hidden](docs/assets/lan-admin-ui-windows.png)

</details>

## How the workflow works

1. Choose an authorized IPv4 network, range, or host.
2. Scan and review device status and detected management signals.
3. Select the exact host or hosts for a task.
4. Run an inventory or support action that your account is permitted to perform.
5. Review per-host results and the local audit log.

### Choose credentials for each host

By default, remote actions use the Windows account currently signed in to this PC. To use another account, select the target host(s), open **Credentials** in the top bar, enter the target computer name (for a workgroup local account), username, and password, then select **Apply this account only to selected hosts** and click **Apply**. Repeat for each host that uses a different password, even if its username is the same. Hosts without an override use the default account. Profiles are held in memory only and are cleared when the app closes. Use **Test** to check SMB authentication; a successful SMB test does not prove the account has permission for every action, such as querying Remote Desktop sessions.

If the credential test reports Windows error 1311, Windows could not find a domain controller for that domain account. Cached domain sign-in can permit local desktop access while network logons still need the domain controller. Connect the administrator PC and target to the organization's domain network/VPN and DNS, or use the target PC's own local account for a workgroup system. `gpupdate` refreshes policy; it does not make a domain controller reachable or copy an account password to an offline PC.

An online scan result means the device responded to discovery. It does not prove SMB, RPC, Task Scheduler, WinRM, or any other remote management path is enabled or permitted.

## Requirements

- 64-bit Windows 11 is recommended. The app is also built for 64-bit Windows 10, but standard Windows 10 support ended on October 14, 2025 for most editions. Use Windows 10 only if your exact edition remains covered by your organization's lifecycle plan or an applicable security-update program; see [Microsoft's support notice](https://support.microsoft.com/en-us/windows/deployment/updates-lifecycle/windows-10-support-has-ended-on-october-14-2025).
- Network reachability to the devices being managed.
- Target-side accounts, firewall rules, services, and permissions appropriate to each operation. Some actions require administrator rights and Windows features such as SMB, RPC, Task Scheduler, or WinRM.
- Rust 1.75 or newer and the MSVC toolchain to build from source.

Some discovery and SSH functionality can also work with Linux/macOS devices, but the product is Windows-first and many remote actions are Windows-specific.

## Download and run

1. Download the current Windows EXE from [GitHub Releases](https://github.com/CodeRiper/Lan-Admin-Central/releases/latest).
2. Review your organization's software approval requirements before running it.

The current release binary is unsigned, so Windows may display a publisher warning. You can build it yourself from the source below.

## Build from source

```powershell
cargo build --release
```

The executable is created at `target\release\lan-admin.exe`.

## Privacy and security

- Inventory and task output are handled by the administrator's computer and the selected target systems.
- The local audit log is stored at `%LOCALAPPDATA%\LanAdminCentral\audit.log`.
- Credentials and rights are provided by Windows and the target environment. The app does not bypass access controls.
- Endpoint protection or organization policy may block administrative behavior. Work with your security administrator to authorize the tool; do not disable protections to force an operation.
- Remote actions can interrupt users or change system state. Administrative shares expose real files and may allow deletion or overwrite.
- Redact private IPs, hostnames, usernames, credentials, and organization details from logs before sharing them publicly.

## Support

For bugs and usage questions, open an [issue on GitHub](https://github.com/CodeRiper/Lan-Admin-Central/issues). Do not post credentials or sensitive incident details in a public issue.

## License

No license is currently included. Public visibility of this repository does not grant permission to reuse, modify, or redistribute the source.
