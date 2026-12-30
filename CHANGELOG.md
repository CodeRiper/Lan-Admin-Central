# Changelog

## v0.5.9 — Bulk app and software controls

- Quick Command can apply supported app open/close, browser URL/search, and text actions to the selected endpoints in parallel. A target-count confirmation appears before bulk actions, and results remain per host.
- Installed app entries add **Open all** and **Close all** controls for the selected endpoint set.
- Software Management can scan installed software on selected Windows PCs, deploy an MSI or vendor EXE to selected PCs, and request uninstall of a selected MSI application across selected PCs.
- Existing confirmation prompts and action reporting remain in place.

### Operational notes

- Installed application inventory in Quick Command is still collected from one host at a time. Software Management has the selected-host inventory flow for uninstall.
- A discovered host or successful SMB credential check does not establish permission for every operation.
- Visible app launches require an interactive user session on the target. MSI and EXE operations require the target-side rights and management path needed by the package.
- This release remains unsigned. Review the source and published SHA-256 before deployment.
