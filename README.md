<table border="0">
  <tr>
    <td>
      <!-- VERSION -->v6.11.26<br>
      <!-- DATE -->30-Nov-2026<br>
      macOS &nbsp;|&nbsp; Windows &nbsp;|&nbsp; Linux<br>
      <a href="https://landenlabs.com">Home</a>
    </td>
    <td>
      <a href="https://landenlabs.com">
        <img src="screens/landenlabs_400.webp" width="300" alt="LanDen Labs">
      </a>
    </td>
  </tr>
</table>

# Browser inspection tool

<img src="icon.png" width="72" align="left" alt="browser-tool icon">

A cross-platform browser inspection tool built with Python. Reports installed
Chrome extensions, the profiles they belong to, and flags extensions whose
`manifest_version` falls below what the current Chrome browser will load.

**By [LanDen Labs](https://github.com/landenlabs) (2026)**

---

## Screenshots

_(coming soon)_

---

## Features

- **Cross-platform default-location discovery.** Omit `--chrome` (or pass it
  with no value) and the tool scans the standard Chrome User Data directory for
  the current OS (Windows / macOS / Linux), including Beta / Canary / Chromium
  variants. Only if none is found does it prompt for a path.
- **Per-profile summary** (`--profiles`): table showing the on-disk profile dir
  (`Default`, `Profile 1`, ...), the human-readable display name from
  `Local State` / `Preferences`, installed / enabled / unsupported
  extension counts, and the disk space `--clean` would reclaim.
- **Extension listing** (`--summary`): per-profile table of size, install
  date, version and name. Add `--verbose` for the full per-extension block
  (manifest_version, description, install time, profile, on-disk path).
- **Localized name resolution.** Extensions whose manifest declares
  `"name": "__MSG_extName__"` are resolved against their
  `_locales/<locale>/messages.json` so the report shows the real human name,
  not the message key.
- **Chrome version header.** Both reports lead with the Chrome version (read
  from `<User Data>/Last Version`) and the minimum extension
  `manifest_version` that version will load.
- **Unsupported-extension flagging.** Extensions with `manifest_version` below
  the browser's minimum are counted in the profile table and shown in RED in
  both summary views (`Manifest V2 removed` in Chrome 138+).
- **Trace cleaning** (`--clean`, `--clean-deep`): remove cache, history,
  cookie and session data per profile (including the macOS cache in
  `~/Library/Caches` and Windows' `Network/` sub-directory). `--clean-deep`
  adds site storage, temp files, OS-level traces and DNS / ARP cache flushes,
  and lists recent downloads. `--dry-run` shows the plan without changing
  anything.
- **Permission-tolerant.** Component extensions and other ACL-protected paths
  on Windows are skipped with a notice instead of crashing the scan.
- **Standard CLI conventions.** `--version`, `--help` with examples, clean
  Ctrl-C handling, and a full traceback on unexpected errors.

---

## Requirements

- Python 3.10 or later
- No third-party packages — uses only the standard library

---

## Installation

### Run from source

```bash
git clone https://github.com/landenlabs/py-browser-tool.git
cd py-browser-tool
python browser-tool.py --help
```

### Build a standalone binary

**macOS**

```bash
pyinstaller --onefile --name browser-tool --icon icon.icns browser-tool.py
```

**Windows**

```powershell
pyinstaller --onefile --name browser-tool --icon icon.ico browser-tool.py
```

Both scripts use [PyInstaller](https://pyinstaller.org) and embed the correct icon and version metadata automatically.

---

## Usage

### List profiles and extension counts

```bash
# Auto-detect Chrome at the OS default location
browser-tool.py --profiles --chrome

# Or point at a specific Chrome User Data directory
browser-tool.py --profiles --chrome "%LOCALAPPDATA%\Google\Chrome\User Data"
```

Sample output:

```
[*] Chrome version: 138.0.7204.97  (minimum extension manifest_version: 3 — Manifest V2 removed)
[*] Profiles in: C:\Users\You\AppData\Local\Google\Chrome\User Data

  Profile     Display Name   Installed   Enabled   Unsupported   Cleanable
  ---------   ------------   ---------   -------   -----------   ---------
  Default     Personal              12        10             2     68.5 MB
  Profile 1   Work                   5         5             0      2.8 MB

  Total reclaimable by --clean: 71.3 MB
```

`Cleanable` is the disk space `--clean` would free from that profile.

### Extension listing

```bash
browser-tool.py --summary --chrome
```

Sample output (one table per profile):

```
=== Profile: Default  ("Personal") ===
      Size   Installed    Version   Name
  --------   ----------   -------   ----
   43.1 MB   2024-04-05   8.12.46   1Password – Password Manager
    2.7 MB   2024-04-05   1.17.1    Git Master  (UNSUPPORTED MV2)
    3.2 MB   2025-01-12   1.56.0    uBlock Origin
```

A `*` after the date means Chrome recorded no install time, so the
manifest file's date is shown instead.

### Detailed per-extension listing

```bash
browser-tool.py --summary --verbose --chrome
```

Sample output (one extension per block):

```
=== Profile: Default  ("Personal") ===
  Name             : uBlock Origin
  Version          : 1.56.0
  Manifest Version : 3
  Description      : Finally, an efficient blocker.
  Disk Space       : 3.2 MB
  Install Date     : 2025-01-12 09:41:07
  Profile          : Default  ("Personal") (Enabled/Installed)
  Path             : C:\Users\You\...\Extensions\cjpalhdlnbpafiamejdnhcphjbkeiagm\1.56.0_0\manifest.json
```

Extensions whose `manifest_version` is below the browser's minimum are tagged
in red:

```
  Manifest Version : 2  (UNSUPPORTED — below browser minimum 3)
```

### Combine both

```bash
browser-tool.py --profiles --summary --chrome
```

### Clean browsing traces

```bash
# Preview what would be removed (nothing is changed):
browser-tool.py --clean=all --dry-run --chrome
browser-tool.py --clean-deep="Work" --no --chrome

# Remove cache / history / cookies / sessions from every profile (asks first):
browser-tool.py --clean=all --chrome

# Everything --clean does, plus the deep items below:
browser-tool.py --clean-deep=all --chrome
sudo browser-tool.py --clean-deep=all --chrome     # also run admin-only actions
```

`--clean` removes `Cache`, `Cookies`, `History`, `Sessions`, `Favicons`,
`Visited Links`, `Service Worker`, GPU caches and similar items from each
selected profile. It also checks the profile's `Network/` sub-directory
(Windows, Chrome 96+), deletes the `-journal` / `-wal` / `-shm` files next to
each database, and on macOS removes the profile's HTTP cache in
`~/Library/Caches/Google/Chrome/<Profile>`.

`--clean-deep` does everything `--clean` does, plus:

| Scope | What |
| ----- | ---- |
| Profile | Top Sites, Shortcuts, DIPS, TransportSecurity (HSTS host list), Local / Session Storage, IndexedDB, File System, Code Cache, and other site storage. This signs you out of web apps. |
| User Data root | Crashpad, GrShaderCache, ShaderCache, GraphiteDawnCache, GPUPersistentCache, Local Traces |
| macOS | Chrome temp files in `$TMPDIR`, saved window state, recent-documents list, Chrome rows in the download quarantine database, DNS flush\*, ARP cache\* |
| Windows | Chrome temp files in `%TEMP%`, taskbar jump list, DNS flush, ARP cache\*, NetBIOS cache\*, Prefetch `CHROME.EXE-*.pf`\* |
| Linux | Chrome temp files, DNS flush\* (`resolvectl`), ARP cache\* (`ip neigh`) |

\* Requires admin (`sudo` / Run as administrator). Without admin these are
skipped and a warning is printed.

`--clean-deep` also **lists** (never deletes) files created in `~/Downloads`
and each profile's configured download folder during the last 6 hours, with
their name, age and size.

Quit Chrome before cleaning, or files may be locked or re-created. Neither
option can remove data held elsewhere: Google account sync / My Activity,
router, ISP or DNS-provider logs, backups (Time Machine, shadow copies), or
deleted-but-not-overwritten data on disk.

### Find (and delete) dead bookmarks

```bash
# Check every http(s) bookmark; report those that fail to load
browser-tool.py --bookmarks --chrome
browser-tool.py --bookmarks="Work" --chrome

# Also delete the failed ones (asks first; close Chrome; Bookmarks file is backed up)
browser-tool.py --bookmarks --delete-failed --chrome
```

Connection errors, 404s and 5xx responses count as failed. 401/403/429 are
reported as *blocked* (the site likely exists but rejects scripts) and are never
deleted. Use `--timeout SECONDS` to adjust the per-request timeout (default 10).
With Chrome sync enabled, deleted bookmarks may be restored from the sync server.

### Default scan locations

When `--chrome` is omitted or given without a path, these are searched in order
(the first that exists is used; if none exists you are prompted for a path when
running in an interactive terminal):

| Platform | Path |
| -------- | ---- |
| Windows  | `%LOCALAPPDATA%\Google\Chrome\User Data` (+ Beta, SxS / Canary, Chromium) |
| macOS    | `~/Library/Application Support/Google/Chrome` (+ Beta, Canary, Chromium) |
| Linux    | `~/.config/google-chrome` (+ beta, unstable, chromium) |

### Other flags

| Flag | Purpose |
| ---- | ------- |
| `--dry-run`, `--no` | With `--clean` / `--clean-deep`, show what would be done without changing anything |
| `-y`, `--yes` | Skip the confirmation prompt for `--clean`, `--clean-deep` and `--delete-failed` |
| `--no-color` | Disable ANSI color output (also honors `NO_COLOR` env var) |
| `--version`  | Print version and exit |
| `--help`     | Show full usage and examples |

---

## Project structure

```
py-browser-tool/
├── browser-tool.py        # Main script (single-file CLI)
├── icon.png            # App icon: baked into the release binaries, shown in README
├── icon.icns           # App icon baked into the macOS release build
├── icon.ico            # App icon baked into the Windows release build
├── make-icons.py       # Regenerate icon.icns/icon.ico from icon.png
├── .github/workflows/build.yml  # Build + GitHub Release on v* tag push
├── README.md
├── LICENSE
└── screens/            # Images used in this README
```

---

## License

Apache 2.0 © [LanDen Labs](https://github.com/landenlabs) 2026
