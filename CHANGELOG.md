# Changelog

## v0.5.11 — Live Monitor and Log Analysis

- Added Working, Idle, Under strain, Measuring, Old data, and Cannot connect endpoint states to the read-only Live Monitor.
- Added signed-in, screen-locked, and no-user presence details, endpoint facts, volume usage, adapter data, charts, and process controls.
- Rebuilt Endpoint Monitoring around Activity, Applications, Users, and Collection health views with filters, grouping, a resizable details panel, inferred-user labels, and filtered CSV export.
- Corrected provider-sensitive Windows event classification and excluded successful network logons from interactive sign-in counts.

## v0.5.10 — LAN Admin identity and documentation

- Renamed the visible product from LAN Admin Central to **LAN Admin** across the Windows app, website, screenshots, and documentation.
- Replaced the old logo with one shared four-port network hub mark in the app and website.
- Added four sanitized captures supplied by Akash: activity log, network map, Live Monitor, and Remote Action Center. Private endpoint and operator values are hidden or replaced with documentation-only demo values.
- Added a version comparison explaining the application changes introduced in v0.5.9.

## v0.5.9 — Apps and software management

- Quick Command applies supported app open/close, browser URL/search, and text actions to the selected endpoints in parallel. It confirms the target count and reports results per host.
- Installed app entries include **Open all** and **Close all** for the selected endpoint set.
- Software Management scans selected Windows PCs, deploys MSI or vendor EXE packages, and requests uninstall of a selected MSI application across selected PCs.
- Existing confirmation prompts and per-host action reporting remain.

### Operational notes

- Quick Command's installed-app inventory is still collected from one host at a time. Software Management scans selected hosts for uninstall inventory.
- A discovered host or successful SMB credential check does not establish permission for every operation.
- Visible app launches require an interactive user session on the target. MSI and EXE operations require the target-side rights and management path needed by the package.
- Releases are unsigned. Review the source and published SHA-256 before deployment.
