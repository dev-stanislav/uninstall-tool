<p align="center">
  <img src="assets/readme/uninstall-tool.svg" width="100%" alt="uninstall-tool 1.3.0 for Windows 10 and 11 x64">
</p>

<p align="center">
  <a href="README.md"><img src="assets/readme/lang-en-active.svg" alt="English" width="86"></a>
  <a href="README.uk.md"><img src="assets/readme/lang-uk.svg" alt="Українська" width="108"></a>
  <a href="README.ru.md"><img src="assets/readme/lang-ru.svg" alt="Русский" width="90"></a>
</p>

<p align="center">
  <strong>Uninstall apps, review leftovers, and roll back changes from tracked installations.</strong>
</p>

<p align="center">
  <a href="https://github.com/dev-stanislav/uninstall-tool/releases/download/v1.3.0/uninstall-tool-Setup-x64.msi"><img src="assets/readme/installer-en.svg" width="248" alt="Download the MSI installer for Windows x64"></a>
  &nbsp;
  <a href="https://github.com/dev-stanislav/uninstall-tool/releases/download/v1.3.0/uninstall-tool-Portable-x64.zip"><img src="assets/readme/portable-en.svg" width="248" alt="Download the portable ZIP for Windows x64"></a>
</p>

<p align="center">
  <a href="https://github.com/dev-stanislav/uninstall-tool/releases/tag/v1.3.0">Release and SHA-256</a> &nbsp;·&nbsp;
  <a href="#quick-start">Quick start</a> &nbsp;·&nbsp;
  <a href="#tracking-and-rollback">Tracking and rollback</a> &nbsp;·&nbsp;
  <a href="#cli">CLI</a> &nbsp;·&nbsp;
  <a href="#build">Build</a>
</p>

![The Applications tab in dark mode, showing publishers, versions, and sizes](assets/readme/programs-en.png)

**uninstall-tool** runs on Windows 10 and 11 x64 and supports English, Ukrainian, and Russian. All features are free. The app requires no activation and collects no telemetry. The screenshots show version 1.3.0 with sample data.

## Quick start

| Download | How to get started |
| --- | --- |
| [**MSI installer**](https://github.com/dev-stanislav/uninstall-tool/releases/download/v1.3.0/uninstall-tool-Setup-x64.msi) | Run the installer, then open **uninstall-tool** from the Start menu. It installs for your Windows account only. |
| [**Portable ZIP**](https://github.com/dev-stanislav/uninstall-tool/releases/download/v1.3.0/uninstall-tool-Portable-x64.zip) | Extract the entire archive to a folder you can write to. Run `uninstall-tool.exe` and keep `portable.ini` beside it. |

Both downloads include the desktop app and the command-line interface (CLI). The 1.3.0 packages are unsigned. You can check your download against the SHA-256 checksums on the [release page](https://github.com/dev-stanislav/uninstall-tool/releases/tag/v1.3.0).

<details>
<summary><strong>Where settings and backups are stored</strong></summary>

The installer uses `%LOCALAPPDATA%\Programs\uninstall-tool`. The optional *Track with uninstall-tool* command appears in the File Explorer context menu for EXE and MSI files. On Windows 11, select **Show more options** to find it. The portable version keeps `settings.ini` next to the executable.

New profiles store logs, the uninstall queue, and backups in `%LOCALAPPDATA%\uninstall-tool`. If `%LOCALAPPDATA%\Purge` contains earlier settings, a queue, logs, component data, or backups, the app keeps using that folder. When both profiles exist, the older one takes precedence. The app keeps their data separate. It can read settings from the legacy `[Purge]` section and writes changes to `[uninstall-tool]`. Select **Tools → Open data folder** to view your files. Windows ties protected backups to your user profile.

Run uninstall-tool as a standard user for everyday tasks. Windows may require administrator rights for some operations on protected folders and services. When elevated, uninstall-tool blocks per-user uninstallers and prevents restoration of user snapshots.

</details>

## Uninstalling apps

1. Open **Applications** and search by name, publisher, or version. Filter by **Desktop**, **Microsoft Store**, **System**, **Hidden**, or **All**.
2. Select one app or use <kbd>Ctrl</kbd> or <kbd>Shift</kbd> to select several. Click **Uninstall** and review the items the app identified. Once you confirm, each app’s own uninstaller runs in turn.
3. Review the combined list of leftovers. Double-click a row to see why it received its confidence score. Check only the items you want to remove.

> [!IMPORTANT]
> **Regular cleanup permanently deletes files.** Before removing a registry entry, uninstall-tool creates a protected backup. If the backup fails, the entry stays in place. To restore a saved entry, open **Backups → Restore**.

<details>
<summary><strong>Queue, confidence scores, and forced removal</strong></summary>

- An app’s own uninstaller can change files outside the preview. If the app is running, uninstall-tool may ask you to close it.
- Canceling an uninstall, encountering an error, or needing a restart pauses the queue. Select **File → Resume queue** to recheck the remaining items and continue. A new queue replaces the previous one.
- Confidence scores reflect the installation folder, registration records, and tracking log. **Check ≥85%** leaves services, drivers, COM registrations, and ProgIDs for manual selection.
- **Force** opens cleanup without running the app’s uninstaller. **More → Remove entry only** keeps the app’s files. If Windows allows it, you can schedule locked files for deletion on the next restart. You decide when to restart your PC.

</details>

<details>
<summary><strong>Services, drivers, and COM</strong></summary>

Select an app and open **More → Services, drivers and COM**. Each result shows a path, a confidence score, and the reason for any restriction.

- Only stopped, standalone services with manual startup and stopped, on-demand drivers with no device bindings qualify for removal. The component must belong to the selected app. System, shared, active, and protected components are locked.
- An OEM driver package must be an unused `SoftwareComponent` package with no services. The app’s folder must contain a verified copy of the INF. uninstall-tool rechecks ownership, state, and dependencies. Windows may deny or defer removal. Rescan after a component changes state before cleaning up files.
- uninstall-tool saves service and driver metadata in `Components`. To reinstall a component, use the vendor’s installer.
- For COM, uninstall-tool checks 32-bit and 64-bit CLSIDs and private ProgIDs. It verifies ownership and backs up the key without calling third-party libraries to unregister it. Shared handlers, default file associations, and `UserChoice` remain intact.

</details>

## Tracking and rollback

**Before installing an app**, open **Install tracker → Track installer** and select an EXE or MSI file. For an update, select the installed app and choose **More → Track launch or update**. If uninstall-tool knows the app’s folder, it can capture the folder’s contents before the installer starts.

| Installation log | Tracking settings |
| :---: | :---: |
| [![Tracking sessions with event sources and change counts](assets/readme/monitor-en.png)](assets/readme/monitor-en.png) | [![Dark mode, language, automatic detection, and restore options](assets/readme/settings-en.png)](assets/readme/settings-en.png) |

Enable **Auto detection** in **Settings** to track installers automatically. Tracking continues while the window is minimized to the system tray. Automatic detection may miss the first changes an installer makes.

**To roll back changes**, select a completed session and choose **View changes → Review rollback**. Select the actions you want and confirm. If a file or registry value has changed since the session ended, uninstall-tool blocks restoration of that item. **History** records the outcome of each operation.

> [!NOTE]
> Rollback covers verified changes only. Restoring previous contents requires a snapshot. To restore files and HKEY_CURRENT_USER (HKCU) values, run uninstall-tool without elevation under the same Windows account that recorded the session.

<details>
<summary><strong>Event sources, snapshots, and tracking limits</strong></summary>

The tracker works without a custom kernel driver. It recognizes installers by process names such as `setup`, `install`, and `msiexec` and follows child processes.

- **Standard tracking** combines folder notifications for Program Files, ProgramData, and local and roaming AppData with process checks and registry comparisons before and after a run. It checks app, service, driver, COM, and ProgID registrations. For manual sessions, the tracker encrypts copies of eligible files and HKCU values before opening the installer.
- **Event Tracing for Windows (ETW)** helps associate process, file, and registry events with the installer. The tracker checks paths against the existing **NTFS USN journal** without creating or modifying the journal. A USN record alone cannot identify which app made a change.
- **Volume Shadow Copy Service (VSS)** can provide a temporary snapshot of supported volumes during a manual session. This can recover earlier file contents even when the installation folder becomes known only after setup. The tracker uses verified paths in the app’s own directory and releases the snapshot when the session ends. It never rolls back an entire drive.
- This version checks for elevation and system support before using ETW, USN, or VSS. Standard tracking remains available if those sources are unavailable. The session list shows which sources were active. Avoid elevating an unfamiliar installer just to capture more events. To restore personal files or HKCU values, reopen the session as the same user without elevation.
- The `dropped` and `skipped` counters show known event losses and items skipped during copying or validation. A count of zero does not guarantee complete coverage. Tracking can miss changes outside watched folders, short-lived processes, work by separate MSI services, concurrent installations, and changes after a restart. Stopping a recording leaves the installer running.

### What you can restore

- Snapshot limits are 32 MiB per file, 1 MiB per HKCU value, 128 MiB and 8,192 items per session, and 1 GiB for all snapshots. The initial scan has 6 seconds for manual sessions and 0.9 seconds for automatic ones. It excludes some system and private folders. After a crash, temporary `.before` files cannot be used for rollback.
- The original parent folder or registry key must still exist. If a check detects later changes to an item, uninstall-tool blocks rollback for that item.
- Windows Data Protection API (DPAPI) protects PTR3 logs and snapshots. uninstall-tool verifies ownership and compares the current state against SHA-256 data recorded at the end of the session. It removes an item only if the log confirms that the installation created it. This rule also applies to older PTR2 logs. PTR1 logs and unfinished sessions are read-only.
- During rollback, uninstall-tool backs up verified new files and empty folders before removing them. The limits are 16 MiB per regular file and 256 MiB per operation, including metadata. If a backup fails, the item stays in place. To recover removed items, choose **Backups → Restore**. Restore any missing parent folder first.
- **Tools → Require a restore point before removal** asks Windows for a restore point before the desktop app starts a queue, applies cleanup, or runs a rollback. If Windows denies the request, the operation stops before any changes. Windows may reuse an existing point under its [System Restore rules](https://learn.microsoft.com/en-us/windows/win32/sr/calling-srsetrestorepoint). The Tools menu also opens System Protection and the Windows System Restore wizard. This option is off by default.

</details>

<details>
<summary><strong>SQLite archive and optional background service</strong></summary>

Version 1.3.0 also saves completed sessions to `Sessions\history.sqlite3`. DPAPI protects names, paths, and log contents in the database. Session IDs and end times remain readable for sorting. The archive holds up to 256 sessions and 64 MiB of encrypted records. Open **History → Installation archive** or run `history` to browse it. The `sessions` command reads session logs and service records. The original `.trace` and `.undo` files remain separate even if the database is locked or damaged. An archive entry alone cannot authorize a rollback.

The **background service** is available when you [build from source](#build). Both public downloads for 1.3.0 work without the service. Neither includes the service installer.

The separate **uninstall-tool-Service-x64.msi** package installs **UninstallToolMonitor** in Program Files. The service starts automatically under the LocalService account. Removing its package through Windows **Installed apps** stops and removes the service.

The service monitors HKLM registrations for 32-bit and 64-bit machine-wide apps and services even when the window is closed. Read-only events in the Windows **Application** log and the **Install tracker** tab show names, versions, and registry keys. To capture previous file contents and registry values for rollback, start the installer from uninstall-tool. Check the service status in **Settings** or run `monitor-status`.

</details>

## Startup and appearance

The **Startup** tab lists startup folders, Run and RunOnce entries, and sign-in tasks. You can add a shortcut, enable or disable several entries at once, remove entries, or open Windows settings. The app backs up modified startup entries separately and lists the backup path in the report.

Press <kbd>Ctrl</kbd> + <kbd>,</kbd> and open **Appearance** to switch themes. The app remembers your choice. In dark mode, the **…** menu in the upper-right corner holds additional commands.

<details>
<summary><strong>Windows Classic theme and keyboard shortcuts</strong></summary>

![Windows Classic layout with tabs, search, and an applications table](assets/readme/classic-en.png)

| Keys | Action |
| --- | --- |
| `Ctrl+F` / `Ctrl+A` | Focus search / select all rows |
| `Space` / `Enter` | Toggle a check mark / open details |
| `Ctrl+S` / `F5` | Export XML / refresh the list |
| `Esc` | Clear search or go back |

At 100% scaling, the initial window size is 780 × 510 for Windows Classic and 918 × 638 for Dark. In high contrast mode, the app uses the Windows theme.

Both themes use [Inter 4.1](https://github.com/rsms/inter/releases/tag/v4.1). The app loads the font from embedded resources only while it runs. Both packages include `Inter-OFL.txt` with the [SIL Open Font License 1.1](assets/fonts/OFL.txt). The repository includes [24 SVG icons](assets/icons) and [design notes](DESIGN.md).

</details>

## CLI

Open PowerShell in the app folder. These commands show help, list desktop apps, and display installation history.

```powershell
.\uninstall-tool-cli.exe --help
.\uninstall-tool-cli.exe list --classic
.\uninstall-tool-cli.exe history
```

<details>
<summary><strong>Scan for leftovers, review changes, and preview a selective rollback</strong></summary>

```powershell
.\uninstall-tool-cli.exe startup
.\uninstall-tool-cli.exe backups
.\uninstall-tool-cli.exe monitor-status
.\uninstall-tool-cli.exe history
.\uninstall-tool-cli.exe history --search "7-Zip"
$one = .\uninstall-tool-cli.exe list --classic --search "7-Zip" | ConvertFrom-Json | Select-Object -First 1
if ($one) {
    .\uninstall-tool-cli.exe scan $one.id --classic
    .\uninstall-tool-cli.exe components $one.id --classic
}
$session = .\uninstall-tool-cli.exe sessions | ConvertFrom-Json | Where-Object reviewable | Select-Object -First 1
if ($session) {
    .\uninstall-tool-cli.exe changes $session.id
    .\uninstall-tool-cli.exe rollback $session.id
}
```

The CLI returns UTF-8 JSON Lines. Use `--xml` with a new filename to export results. Changes require `--yes`. For `clean` and `rollback`, also provide the exact `--pick` value from the preview for each item.

To track an installation, pass the installer path to `trace`. For an update, also provide `--app` with the application ID. The `uninstall` command runs the queue in sequence and reports leftovers. The `forget` command removes only the list entry. Use `--reboot` to allow deletion of a locked file on the next restart. See `--help` for exit codes.

</details>

## Build

Install Visual Studio 2022 Build Tools with MSVC x64, the Windows SDK, and C++/WinRT. Run `build.cmd` from the repository root. The output goes to `dist`.

<details>
<summary><strong>Full build, tests, and packaging</strong></summary>

If Visual Studio is installed in a custom location, use the x64 Native Tools Command Prompt.

```powershell
.\build.cmd
.\test.cmd
pwsh -NoProfile -File .\tests\desktop_smoke.ps1
.\package.cmd
pwsh -NoProfile -File .\release.ps1
```

`build.cmd` builds the desktop app, CLI, and service with the Windows SDK. The app uses the Windows `winsqlite3` library for SQLite. `package.cmd` creates two independent installers. Neither the build nor the tests install or start the service.

Run the tests without elevation. They require PowerShell 7 and the .NET Framework compiler. They create temporary apps, shortcuts, files, and HKCU entries. Tests for services, drivers, and restore points use sample data without applying those changes to Windows.

The MSI build downloads WiX 3.14.1 from NuGet and verifies its SHA-256 checksum. The MSI and portable package checks require Python 3 and `expand.exe`. The release script writes the packages, source archive, and checksums to `dist`.

</details>
