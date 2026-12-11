# LAN Admin Central

**Discover, inspect, and administer authorized Windows LAN devices from one desktop app.**

LAN Admin Central is a Windows-first network inventory and administration utility written in Rust. It helps an IT administrator find devices on a local network, review their status, and run selected remote support and maintenance actions.

> Use this software only on systems and networks you own or are explicitly authorized to administer. Remote actions can change or interrupt a computer. Review each action and target before running it.

## Download

Download the latest Windows x64 build from [GitHub Releases](https://github.com/CodeRiper/Lan-Admin-Central/releases/latest). Extract the ZIP and run `lan-admin-central.exe`.

## Features

- Scan IPv4 subnets, ranges, or individual hosts; report confirmed online devices, hostnames, MAC/vendor details when available, and common open ports.
- Review system information, installed programs, running processes, services, and event logs where the target permits access.
- Run supported remote administration actions such as sending a message, restart/shutdown/cancel, lock, session inspection, and process management.
- Open or close applications, run approved commands, browse authorized administrative shares, and deploy software.
- Wake supported devices over LAN, diagnose connectivity, and export inventory to CSV.
- Record actions and results in a local audit log. The application does not include a remote desktop or screen-viewing feature.

Availability depends on target operating system, credentials, firewall policy, network routing, and enabled Windows management services. A host appearing online does not mean every remote action is available.

## Requirements

- Windows 10 or Windows 11, 64-bit.
- Network connectivity to the devices being managed.
- For remote actions, an account and target configuration that permit the specific operation. Some actions require administrator rights and services or firewall rules such as SMB, RPC, Task Scheduler, or WinRM.
- Rust 1.75 or newer with the MSVC toolchain to build from source.

## Build from source

```powershell
cargo build --release
```

The executable is written to `target\release\lan-admin-central.exe`.

## Privacy and security

- Inventory and action data are processed by the application on the administrator's computer and the selected target machines.
- The local audit log is written under `%LOCALAPPDATA%\LanAdminCentral\audit.log`.
- Credentials and access rights are governed by Windows and the target environment. Do not use the tool to bypass endpoint protection or organizational policy.
- Some endpoint security products may block administrative behavior. Work with your security administrator to assess and authorize the software; do not disable protections to make an action succeed.

## Support

Report reproducible bugs through [GitHub Issues](https://github.com/CodeRiper/Lan-Admin-Central/issues). Remove private IPs, hostnames, usernames, credentials, and company details from logs before posting.

## License

No license is currently included. Public visibility of this repository does not grant permission to reuse, modify, or redistribute the source. A license may be added by the author later.
