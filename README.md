# ontap-ps-scripts
Powershell scripts for managing NetApp ONTAP systems

## SnapCenterHostMaintenance.ps1

Puts SnapCenter plug-in hosts (e.g. SQL Servers) in/out of maintenance mode via the SnapCenter REST API
(PowerShell 7, API 6.1), and waits for running backup jobs before maintenance work/reboots.
See `Get-Help .\SnapCenterHostMaintenance.ps1 -Full`.

### Typical flow

```powershell
# Once per SQL server, as local administrator: store the service account (DPAPI LocalMachine)
.\SnapCenterHostMaintenance.ps1 -Action SaveCredential

# Before work (SCCM pre-step or manually). Exit code 0 = safe to reboot, 2 = jobs still running.
.\SnapCenterHostMaintenance.ps1 -Action Enable -SnapCenterServer sc01.domain.local -Reason CHG12345 -AutoResumeHours 8

# After work
.\SnapCenterHostMaintenance.ps1 -Action Disable -SnapCenterServer sc01.domain.local
```

SCCM command line: `pwsh.exe -NoProfile -ExecutionPolicy Bypass -File SnapCenterHostMaintenance.ps1 -Action Enable -SnapCenterServer sc01.domain.local`

### Service account (least privilege)

1. AD: dedicated account, e.g. `DOMAIN\svc-scmaint`. No interactive/RDP logon, not member of any admin groups,
   password managed per your policy (the password is stored DPAPI-encrypted on each SQL server, readable by
   SYSTEM and local administrators).
2. SnapCenter: custom role `SQL Maintenance Operator` (Settings > Roles), copied from *App Backup and Clone Admin*
   and reduced to:
   - Host: Read, Update (maintenance mode)
   - Resource Group: Read
   - Backup: Read (job visibility)
   - Dashboard / Monitor: Read
   - "All members of this role can see each other's objects": enabled
3. Assign the role to the account (Settings > Users and Access) and assign **only the SQL hosts** (and their
   resource groups) as assets.
4. Verify in test that the account (a) can change maintenance status and (b) sees *scheduled* backup jobs with
   `-Action Status` while a backup runs. If (b) fails, the job wait cannot protect you: widen read permissions or
   run with `-JobScope All`. If (a) fails, fall back to the *Infrastructure Admin* role, still scoped to the SQL hosts.
