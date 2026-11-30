#!/usr/bin/env python3
# ----------------------------------------------------------------------
# Copyright (c) 2026 LanDen Labs - Dennis Lang
# https://landenlabs.com
# ----------------------------------------------------------------------
"""browser-tool - Browser directory analysis and forensics tool"""

import argparse
import json
import os
import platform
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import traceback
from contextlib import closing
from datetime import datetime, timedelta
from pathlib import Path

VERSION = "v6.05.23"


# ---------------------------------------------------------------------------
# Color support
# ---------------------------------------------------------------------------

_RED    = '\033[31m'
_RESET  = '\033[0m'
_YELLOW = '\033[33m'
_USE_COLOR = False


def _init_colors():
    """Enable ANSI color output if the terminal supports it."""
    global _USE_COLOR
    if os.environ.get('NO_COLOR'):
        return
    if not sys.stdout.isatty():
        return
    if sys.platform == 'win32':
        try:
            import ctypes
            kernel32 = ctypes.windll.kernel32
            handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
            mode = ctypes.c_ulong(0)
            if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                kernel32.SetConsoleMode(handle, mode.value | 0x0004)  # ENABLE_VIRTUAL_TERMINAL_PROCESSING
        except Exception:
            return
    _USE_COLOR = True


def _c(text, color):
    """Wrap text in an ANSI color if colors are enabled."""
    return f"{color}{text}{_RESET}" if _USE_COLOR else text


# ---------------------------------------------------------------------------
# Default browser locations per OS
# ---------------------------------------------------------------------------

def get_default_chrome_paths():
    """Return existing default Chrome User Data locations for the current OS."""
    system = platform.system()
    candidates = []

    if system == 'Windows':
        local = os.environ.get('LOCALAPPDATA')
        if local:
            base = Path(local)
            candidates += [
                base / 'Google' / 'Chrome'      / 'User Data',
                base / 'Google' / 'Chrome Beta' / 'User Data',
                base / 'Google' / 'Chrome SxS'  / 'User Data',   # Canary
                base / 'Chromium'               / 'User Data',
            ]
    elif system == 'Darwin':
        home = _user_home()
        support = home / 'Library' / 'Application Support'
        candidates += [
            support / 'Google' / 'Chrome',
            support / 'Google' / 'Chrome Beta',
            support / 'Google' / 'Chrome Canary',
            support / 'Chromium',
        ]
    else:  # Linux / *BSD
        home = _user_home()
        cfg  = home / '.config'
        candidates += [
            cfg / 'google-chrome',
            cfg / 'google-chrome-beta',
            cfg / 'google-chrome-unstable',
            cfg / 'chromium',
        ]

    return [p for p in candidates if p.exists()]


def get_default_chrome_path():
    """Return the first existing default Chrome User Data location for the current OS, or None."""
    paths = get_default_chrome_paths()
    return paths[0] if paths else None


# ---------------------------------------------------------------------------
# Manifest parsing
# ---------------------------------------------------------------------------

def _resolve_message(ext_root, value, default_locale):
    """
    Resolve a Chrome '__MSG_key__' string by reading the extension's
    _locales/<locale>/messages.json. Returns the resolved string, or the
    original value if it isn't a message reference or can't be resolved.

    Chrome's lookup order: current UI locale → language family → default_locale.
    Without access to the running browser's UI locale we try, in order:
    default_locale, its language family, and a handful of common fallbacks.
    """
    if not isinstance(value, str):
        return value
    if not (value.startswith('__MSG_') and value.endswith('__')):
        return value

    key = value[6:-2]  # strip '__MSG_' and '__'
    if not key:
        return value

    locales_dir = ext_root / '_locales'
    if not _safe_exists(locales_dir):
        return value

    candidates = []
    if default_locale:
        candidates.append(default_locale)
        candidates.append(default_locale.replace('-', '_'))
        family = default_locale.split('-')[0].split('_')[0]
        if family and family not in candidates:
            candidates.append(family)
    # Common fallbacks for extensions that misdeclare or omit default_locale
    for loc in ('en', 'en_US', 'en_GB'):
        if loc not in candidates:
            candidates.append(loc)

    for loc in candidates:
        messages = locales_dir / loc / 'messages.json'
        if not _safe_exists(messages):
            continue
        try:
            with open(messages, 'r', encoding='utf-8-sig', errors='ignore') as f:
                data = json.load(f)
        except (OSError, ValueError):
            continue
        # Chrome message-key lookup is case-insensitive
        target = key.lower()
        for k, entry in data.items():
            if k.lower() == target and isinstance(entry, dict):
                msg = entry.get('message')
                if msg:
                    return msg
    return value  # leave the __MSG_...__ form so the caller can flag it


def get_extension_details(manifest_path):
    """Parse manifest.json and return (name, version, description, manifest_version)."""
    try:
        with open(manifest_path, 'r', encoding='utf-8-sig', errors='ignore') as f:
            data = json.load(f)

        name = data.get('name', 'Unknown')
        version = data.get('version', 'Unknown')
        description = data.get('description', 'No description provided.')
        manifest_version = data.get('manifest_version')  # int (typically 2 or 3); may be missing
        default_locale = data.get('default_locale')

        ext_root = Path(manifest_path).parent
        resolved_name = _resolve_message(ext_root, name, default_locale)
        resolved_desc = _resolve_message(ext_root, description, default_locale)

        # If resolution failed, mark the raw key so it's still readable
        if resolved_name is name and isinstance(name, str) \
                and name.startswith('__MSG_') and name.endswith('__'):
            resolved_name = f"{name} (unresolved)"
        if resolved_desc is description and isinstance(description, str) \
                and description.startswith('__MSG_') and description.endswith('__'):
            resolved_desc = f"{description} (unresolved)"

        return resolved_name, version, resolved_desc, manifest_version
    except Exception:
        return "Unreadable Manifest", "Unknown", "Could not parse JSON.", None


def read_manifest_version(manifest_path):
    """Return just the manifest_version field from a manifest.json, or None."""
    try:
        with open(manifest_path, 'r', encoding='utf-8', errors='ignore') as f:
            data = json.load(f)
        return data.get('manifest_version')
    except (OSError, ValueError):
        return None


def load_extension_settings(profile_dir):
    """
    Return the merged 'extensions.settings' dict (ext_id -> info) for a profile.

    Chrome historically stored per-extension settings (state, install_time, ...)
    in 'Preferences'; newer versions moved them to 'Secure Preferences'. Merge
    both so callers see settings regardless of which file the running Chrome
    version uses.
    """
    settings = {}
    for fname in ('Preferences', 'Secure Preferences'):
        path = profile_dir / fname
        if not _safe_exists(path):
            continue
        try:
            with open(path, 'r', encoding='utf-8', errors='ignore') as f:
                data = json.load(f)
            settings.update(data.get('extensions', {}).get('settings', {}) or {})
        except (OSError, ValueError):
            continue
    return settings


_CHROME_EPOCH = datetime(1601, 1, 1)


def chrome_time_to_datetime(value):
    """Convert a Chrome/WebKit timestamp (microseconds since 1601-01-01 UTC) to a datetime, or None."""
    try:
        micros = int(value)
    except (TypeError, ValueError):
        return None
    if micros <= 0:
        return None
    try:
        return _CHROME_EPOCH + timedelta(microseconds=micros)
    except OverflowError:
        return None


def get_extension_install_datetime(ext_id, settings, manifest_path):
    """
    Return (datetime or None, from_manifest_file) for when an extension was installed.

    Prefers the 'first_install_time' Chrome recorded for this extension in
    Preferences / Secure Preferences; falls back to the manifest.json file's
    creation time (birth time where the OS tracks it, else last metadata
    change time) when Chrome has no install-time record.
    """
    info = settings.get(ext_id) or {}
    installed = chrome_time_to_datetime(info.get('first_install_time'))
    if installed:
        return installed, False
    try:
        stat = os.stat(manifest_path)
        ts = getattr(stat, 'st_birthtime', None) or stat.st_ctime
        return datetime.fromtimestamp(ts), True
    except OSError:
        return None, False


# ---------------------------------------------------------------------------
# Chrome scanning
# ---------------------------------------------------------------------------

def _safe_iterdir(path):
    """Iterate a directory, returning [] on permission / OS errors."""
    try:
        return list(path.iterdir())
    except (PermissionError, OSError) as err:
        print(f"  [!] Skipping (cannot list): {path}  ({err.strerror or err})", file=sys.stderr)
        return []


def _safe_exists(path):
    """Test path existence, treating permission errors as 'inaccessible' rather than crashing."""
    try:
        return path.exists()
    except (PermissionError, OSError):
        return False


def compute_dir_size(path):
    """Recursively sum file sizes under path, skipping inaccessible entries and symlinks."""
    total = 0
    try:
        entries = list(os.scandir(path))
    except (PermissionError, OSError):
        return 0
    for entry in entries:
        try:
            if entry.is_symlink():
                continue
            if entry.is_dir(follow_symlinks=False):
                total += compute_dir_size(entry.path)
            else:
                total += entry.stat(follow_symlinks=False).st_size
        except (PermissionError, OSError):
            continue
    return total


def format_size(num_bytes):
    """Human-readable size string, e.g. '512 B', '4.3 MB', '1.2 GB'."""
    size = float(num_bytes)
    for unit in ('B', 'KB', 'MB', 'GB'):
        if size < 1024:
            return f"{size:.0f} {unit}" if unit == 'B' else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TB"


def get_chrome_version(root_path):
    """
    Return the Chrome version string recorded in this User Data directory, or None.

    Reads '<User Data>/Last Version' — a single-line text file Chrome writes after
    a successful launch (e.g. '131.0.6778.85'). This reflects the version that
    last ran with this profile set, which is what these extensions were validated
    against.
    """
    last_version = root_path / 'Last Version'
    if not _safe_exists(last_version):
        return None
    try:
        with open(last_version, 'r', encoding='utf-8', errors='ignore') as f:
            return f.read().strip() or None
    except OSError:
        return None


def get_min_manifest_version(chrome_version):
    """
    Given a Chrome version string, return the minimum extension manifest_version
    that Chrome will load, plus a short note string.

    Returns (min_mv, note) or (None, None) if the version can't be parsed.

    Timeline:
      Chrome 127 (Jun 2024): Manifest V2 disabled by default for users
      Chrome 138 (Jun 2025): Manifest V2 fully removed
    """
    if not chrome_version:
        return None, None
    try:
        major = int(chrome_version.split('.')[0])
    except (ValueError, IndexError):
        return None, None
    if major >= 138:
        return 3, "Manifest V2 removed"
    if major >= 127:
        return 3, "Manifest V2 disabled by default"
    return 2, "Manifest V2 and V3 supported"


def print_chrome_header(root_path):
    """Print the Chrome version + minimum supported manifest_version line."""
    version = get_chrome_version(root_path)
    if version is None:
        print(f"[*] Chrome version: (unknown — no 'Last Version' file in {root_path})")
        return
    min_mv, note = get_min_manifest_version(version)
    if min_mv is None:
        print(f"[*] Chrome version: {version}  (minimum extension manifest_version: unknown)")
    else:
        print(f"[*] Chrome version: {version}  "
              f"(minimum extension manifest_version: {min_mv} — {note})")


def load_chrome_profile_names(root_path):
    """
    Return a {profile_dir_name: display_name} mapping for a Chrome User Data root.

    Tries 'Local State' first (one read covers all profiles); falls back to each
    profile's own 'Preferences' file. Returns {} on any failure.
    """
    mapping = {}

    local_state = root_path / 'Local State'
    if _safe_exists(local_state):
        try:
            with open(local_state, 'r', encoding='utf-8', errors='ignore') as f:
                data = json.load(f)
            info_cache = data.get('profile', {}).get('info_cache', {}) or {}
            for dir_name, info in info_cache.items():
                display = info.get('name') or info.get('shortcut_name') or info.get('gaia_name')
                if display:
                    mapping[dir_name] = display
        except (OSError, ValueError):
            pass

    # Fallback: per-profile Preferences for anything still missing
    for profile_item in _safe_iterdir(root_path):
        if profile_item.name in mapping:
            continue
        try:
            if not profile_item.is_dir():
                continue
        except (PermissionError, OSError):
            continue
        if not (profile_item.name == 'Default' or profile_item.name.startswith('Profile')):
            continue
        prefs = profile_item / 'Preferences'
        if not _safe_exists(prefs):
            continue
        try:
            with open(prefs, 'r', encoding='utf-8', errors='ignore') as f:
                data = json.load(f)
            display = data.get('profile', {}).get('name')
            if display:
                mapping[profile_item.name] = display
        except (OSError, ValueError):
            continue

    return mapping


def print_extension_table(exts):
    """Print one profile's extensions as a table: Size, Install Date, Version, Name."""
    size_w = max(len("Size"), max(len(format_size(e['size'])) for e in exts))
    date_w = max(len("Installed"), max(len(e['date_short']) for e in exts))
    ver_w  = max(len("Version"), max(len(str(e['version'])) for e in exts))
    print(f"  {'Size'.rjust(size_w)}   {'Installed'.ljust(date_w)}   {'Version'.ljust(ver_w)}   Name")
    print(f"  {'-' * size_w}   {'-' * date_w}   {'-' * ver_w}   {'-' * 4}")
    for e in sorted(exts, key=lambda e: str(e['name']).lower()):
        name = _c(f"{e['name']}  (UNSUPPORTED MV{e['mv']})", _RED) if e['unsupported'] else e['name']
        print(f"  {format_size(e['size']).rjust(size_w)}   {e['date_short'].ljust(date_w)}   "
              f"{str(e['version']).ljust(ver_w)}   {name}")


def print_extension_detail(e, profile_field, min_mv):
    """Print one extension as a multi-line block (--summary --verbose)."""
    mv = e['mv']
    if mv is None:
        mv_display = "(none)"
    elif e['unsupported']:
        mv_display = _c(f"{mv}  (UNSUPPORTED — below browser minimum {min_mv})", _RED)
    else:
        mv_display = str(mv)
    print(f"  Name             : {e['name']}")
    print(f"  Version          : {e['version']}")
    print(f"  Manifest Version : {mv_display}")
    print(f"  Description      : {e['desc']}")
    print(f"  Disk Space       : {format_size(e['size'])}")
    print(f"  Install Date     : {e['date_long']}")
    print(f"  Profile          : {profile_field} (Enabled/Installed)")
    print(f"  Path             : {e['path']}")
    print("-" * 50)


def scan_chrome_directory(chrome_dir, profile_filter=None, verbose=False):
    """Scan a Chrome user-data folder for profiles and their extensions.

    By default each profile's extensions are shown as a compact table
    (size, install date, version, name); verbose=True shows the full
    per-extension block (manifest version, description, path, ...).

    profile_filter, if given, limits the scan to the one profile whose internal
    name (e.g. 'Profile 10') or display name (e.g. 'Work') matches (case-insensitive).
    """
    root_path = Path(chrome_dir)
    if not _safe_exists(root_path):
        print(f"[-] Error: The path '{chrome_dir}' does not exist.", file=sys.stderr)
        return 0

    print_chrome_header(root_path)
    print(f"[*] Scanning for extensions in: {root_path}\n")

    profile_names = load_chrome_profile_names(root_path)
    chrome_version = get_chrome_version(root_path)
    min_mv, _ = get_min_manifest_version(chrome_version)

    extensions_found = 0
    skipped = 0
    total_size = 0
    profiles_matched = 0

    for profile_item in sorted(_safe_iterdir(root_path), key=lambda p: p.name.lower()):
        # Standard profiles are named 'Default' or 'Profile X'
        try:
            if not (profile_item.is_dir() and
                    (profile_item.name == 'Default' or profile_item.name.startswith('Profile'))):
                continue
        except (PermissionError, OSError):
            continue

        display = profile_names.get(profile_item.name, '')
        if not _profile_matches(profile_item.name, display, profile_filter):
            continue

        extensions_dir = profile_item / "Extensions"
        if not (_safe_exists(extensions_dir) and extensions_dir.is_dir()):
            continue

        profiles_matched += 1
        header_label = f'{profile_item.name}  ("{display}")' if display else profile_item.name
        profile_field = f'{profile_item.name}  ("{display}")' if display else profile_item.name
        print(f"=== Profile: {header_label} ===")
        ext_settings = load_extension_settings(profile_item)
        exts = []
        any_manifest_date = False

        for ext_id_dir in _safe_iterdir(extensions_dir):
            try:
                if not ext_id_dir.is_dir():
                    continue
            except (PermissionError, OSError):
                skipped += 1
                continue

            # Extensions have version subfolders which house the manifest.json
            for version_dir in _safe_iterdir(ext_id_dir):
                manifest_file = version_dir / "manifest.json"
                if not _safe_exists(manifest_file):
                    continue

                name, version, desc, mv = get_extension_details(manifest_file)
                size = compute_dir_size(version_dir)
                total_size += size
                installed, from_manifest = get_extension_install_datetime(
                    ext_id_dir.name, ext_settings, manifest_file)
                if installed is None:
                    date_short = date_long = "Unknown"
                else:
                    date_short = installed.strftime('%Y-%m-%d') + ('*' if from_manifest else '')
                    date_long = installed.strftime('%Y-%m-%d %H:%M:%S') + \
                        ('  (manifest file date)' if from_manifest else '')
                    any_manifest_date |= from_manifest
                exts.append({
                    'name': name, 'version': version, 'desc': desc, 'mv': mv,
                    'unsupported': mv is not None and min_mv is not None and mv < min_mv,
                    'size': size, 'date_short': date_short, 'date_long': date_long,
                    'path': manifest_file,
                })

        extensions_found += len(exts)
        if not exts:
            print("  (No user extensions found in this profile)")
            if verbose:
                print("-" * 50)
        elif verbose:
            for e in exts:
                print_extension_detail(e, profile_field, min_mv)
        else:
            print_extension_table(exts)
            if any_manifest_date:
                print("\n  * No install time recorded by Chrome; manifest file date shown.")
        print()

    if profile_filter and profiles_matched == 0:
        print(f"  (no profile matching '{profile_filter}' found)\n")
        return 0

    if extensions_found == 0:
        print("[-] No active profile extensions detected. (Component updates ignored)\n")
    else:
        print(f"[*] Total disk space used by {extensions_found} "
              f"extension{'s' if extensions_found != 1 else ''}: {format_size(total_size)}\n")

    if skipped:
        print(f"[!] {skipped} extension entr{'y' if skipped == 1 else 'ies'} "
              f"could not be accessed (permission denied).\n", file=sys.stderr)

    return extensions_found




# ---------------------------------------------------------------------------
# Per-profile extension counts
# ---------------------------------------------------------------------------

def count_profile_extensions(profile_dir, min_mv=None):
    """
    Return (installed, enabled, unsupported) for a profile dir.

    'installed'   = extension IDs under Extensions/ that have at least one
                    version subfolder containing manifest.json.
    'enabled'     = installed IDs whose Preferences 'extensions.settings.<id>.state'
                    is 1. If state is missing the extension is treated as enabled.
    'unsupported' = installed IDs whose manifest_version is below min_mv (the
                    minimum the running Chrome will load). 0 if min_mv is None.
    """
    extensions_dir = profile_dir / "Extensions"
    # Map ext_id -> manifest_version (int or None) for the chosen version dir
    installed = {}
    if _safe_exists(extensions_dir) and extensions_dir.is_dir():
        for ext_id_dir in _safe_iterdir(extensions_dir):
            try:
                if not ext_id_dir.is_dir():
                    continue
            except (PermissionError, OSError):
                continue
            # Prefer the highest-named version dir (Chrome's selection rule)
            version_dirs = sorted(
                (d for d in _safe_iterdir(ext_id_dir) if _safe_exists(d / "manifest.json")),
                key=lambda d: d.name,
                reverse=True,
            )
            if not version_dirs:
                continue
            mv = read_manifest_version(version_dirs[0] / "manifest.json")
            installed[ext_id_dir.name] = mv

    settings = load_extension_settings(profile_dir)

    enabled = 0
    for ext_id in installed:
        info = settings.get(ext_id) or {}
        # state: 0=disabled, 1=enabled, missing → treat as enabled
        if info.get('state', 1) == 1:
            enabled += 1

    unsupported = 0
    if min_mv is not None:
        for mv in installed.values():
            if mv is not None and mv < min_mv:
                unsupported += 1

    return len(installed), enabled, unsupported


def list_profile_subdirs(profile_path):
    """Return [(entry_name, size)] for each direct child of profile_path, sorted by size desc."""
    rows = []
    for entry in _safe_iterdir(profile_path):
        try:
            if entry.is_symlink():
                continue
            size = compute_dir_size(entry) if entry.is_dir() else entry.stat().st_size
        except (PermissionError, OSError):
            continue
        rows.append((entry.name, size))
    rows.sort(key=lambda r: r[1], reverse=True)
    return rows


def print_profile_space_detail(profile_item, display, size):
    """Print the path and per-sub-directory size breakdown for one profile (--verbose --space)."""
    header_label = f'{profile_item.name}  ("{display}")' if display else profile_item.name
    print(f"=== Profile: {header_label} ===")
    print(f"  Path: {profile_item}\n")

    subdirs = list_profile_subdirs(profile_item)
    if subdirs:
        sub_name_w = max(len("Sub-directory"), max(len(n) for n, _ in subdirs))
        sub_size_w = max(len("Size"), max(len(format_size(s)) for _, s in subdirs))
        print(f"  {'Sub-directory'.ljust(sub_name_w)}   {'Size'.rjust(sub_size_w)}")
        print(f"  {'-' * sub_name_w}   {'-' * sub_size_w}")
        for name, s in subdirs:
            print(f"  {name.ljust(sub_name_w)}   {format_size(s).rjust(sub_size_w)}")
    else:
        print("  (empty)")
    print(f"\n  Profile total: {format_size(size)}\n")


def _profile_matches(dir_name, display_name, filter_name):
    """True if filter_name (case-insensitive) equals the profile's internal or display name."""
    if not filter_name:
        return True
    target = filter_name.lower()
    return dir_name.lower() == target or (display_name and display_name.lower() == target)


def list_chrome_profiles_directory(chrome_dir, show_extensions=True, show_space=False, verbose=False,
                                    profile_filter=None):
    """List profiles in a Chrome user-data folder with extension counts and/or disk space.

    With show_extensions (--profiles) a 'Cleanable' column shows how much disk
    space --clean would reclaim from each profile.

    profile_filter, if given, limits the listing to the one profile whose internal
    name (e.g. 'Profile 10') or display name (e.g. 'Work') matches (case-insensitive).
    """
    root_path = Path(chrome_dir)
    if not _safe_exists(root_path):
        print(f"[-] Error: The path '{chrome_dir}' does not exist.", file=sys.stderr)
        return 0

    print_chrome_header(root_path)
    print(f"[*] Profiles in: {root_path}\n")

    profile_names  = load_chrome_profile_names(root_path)
    chrome_version = get_chrome_version(root_path)
    min_mv, _      = get_min_manifest_version(chrome_version)

    rows = []
    for profile_item in sorted(_safe_iterdir(root_path), key=lambda p: p.name.lower()):
        try:
            if not profile_item.is_dir():
                continue
        except (PermissionError, OSError):
            continue
        if not (profile_item.name == 'Default' or profile_item.name.startswith('Profile')):
            continue

        display = profile_names.get(profile_item.name, '')
        if not _profile_matches(profile_item.name, display, profile_filter):
            continue
        installed = enabled = unsupported = 0
        if show_extensions:
            installed, enabled, unsupported = count_profile_extensions(profile_item, min_mv)
        clean = clean_targets_size(root_path, profile_item.name, profile_item) if show_extensions else 0
        size = compute_dir_size(profile_item) if show_space else 0
        rows.append((profile_item.name, display, installed, enabled, unsupported, clean, size))

        if show_space and verbose:
            print_profile_space_detail(profile_item, display, size)

    if not rows:
        if profile_filter:
            print(f"  (no profile matching '{profile_filter}' found)\n")
        else:
            print("  (no profiles found)\n")
        return 0

    name_w    = max(len("Profile"),      max(len(r[0]) for r in rows))
    display_w = max(len("Display Name"), max(len(r[1]) for r in rows))
    unsup_label = "Unsupported" if min_mv is not None else "Unsupported*"
    clean_w = max(len("Cleanable"), max(len(format_size(r[5])) for r in rows))
    size_w = max(len("Disk Space"), max((len(format_size(r[6])) for r in rows), default=0)) \
        if show_space else 0

    header = f"  {'Profile'.ljust(name_w)}   {'Display Name'.ljust(display_w)}"
    sep    = f"  {'-' * name_w}   {'-' * display_w}"
    if show_extensions:
        header += f"   Installed   Enabled   {unsup_label}   {'Cleanable'.rjust(clean_w)}"
        sep    += f"   ---------   -------   {'-' * len(unsup_label)}   {'-' * clean_w}"
    if show_space:
        header += f"   {'Disk Space'.rjust(size_w)}"
        sep    += f"   {'-' * size_w}"
    print(header)
    print(sep)

    total_size = total_clean = 0
    for name, display, installed, enabled, unsupported, clean, size in rows:
        line = f"  {name.ljust(name_w)}   {display.ljust(display_w)}"
        if show_extensions:
            unsup_cell = f"{unsupported:>{len(unsup_label)}}"
            if min_mv is not None and unsupported > 0:
                unsup_cell = _c(unsup_cell, _RED)
            line += f"   {installed:>9}   {enabled:>7}   {unsup_cell}   {format_size(clean).rjust(clean_w)}"
            total_clean += clean
        if show_space:
            line += f"   {format_size(size).rjust(size_w)}"
            total_size += size
        print(line)
    if show_extensions and min_mv is None:
        print("\n  * Cannot evaluate: Chrome version unknown, so no minimum manifest_version baseline.")
    if show_extensions:
        print(f"\n  Total reclaimable by --clean: {format_size(total_clean)}")
    if show_space:
        print(f"\n  Total disk space: {format_size(total_size)}")
    print()
    return len(rows)




# ---------------------------------------------------------------------------
# Profile cleaning (--clean / --clean-deep)
# ---------------------------------------------------------------------------

# Items --clean removes from each profile. Each name is also looked for under the
# profile's 'Network' sub-directory (where Chrome 96+ keeps cookies etc. on Windows),
# together with its SQLite companion files (-journal, -wal, -shm).
CLEAN_TARGETS = [
    'Cache', 'Download Service', 'Service Worker', 'Sessions', 'Sessions_Encrypted',
    'Cookies', 'History', 'Reporting and NEL', 'Network Action Predictor', 'Favicons',
    'Conversions', 'DawnGraphiteCache', 'GPUCache', 'DawnWebGPUCache', 'InterestGroups',
    'Visited Links', 'Affiliation Database',
]

# Extra per-profile items --clean-deep also removes: browsing records, the HTTPS
# (HSTS) host list, and per-site storage (signs you out of web apps).
CLEAN_DEEP_TARGETS = [
    'Top Sites', 'Shortcuts', 'DIPS', 'HistoryEmbeddings', 'Media History', 'DownloadMetadata',
    'TransportSecurity', 'Network Persistent State', 'SCT Auditing Pending Reports',
    'Trust Tokens', 'Shared Dictionary', 'Code Cache', 'heavy_ad_intervention_opt_out.db',
    'Local Storage', 'Session Storage', 'IndexedDB', 'File System', 'blob_storage',
    'BrowsingTopicsSiteData', 'BrowsingTopicsState', 'SharedStorage', 'Platform Notifications',
]

# Items in the User Data root (shared by all profiles) that --clean-deep removes.
ROOT_DEEP_TARGETS = [
    'Crashpad', 'GrShaderCache', 'ShaderCache', 'GraphiteDawnCache', 'GPUPersistentCache',
    'Local Traces', 'BrowserMetrics',
]

_SQLITE_SUFFIXES = ('', '-journal', '-wal', '-shm')

# Windows jump-list file id (AppID hash) used by Google Chrome.
_CHROME_JUMPLIST_ID = '5d696d521de238c3'

# --clean-deep lists (never removes) files in the download folders created this recently.
RECENT_DOWNLOAD_HOURS = 6


def _path_size(path):
    """Size of a file, or recursive size of a directory."""
    try:
        if path.is_dir():
            return compute_dir_size(path)
        return path.stat().st_size
    except (PermissionError, OSError):
        return 0


def _remove_path(path):
    """Delete a file or directory tree."""
    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(path)
    else:
        path.unlink()


def _iter_profile_dirs(root_path):
    """Yield (name, Path) for each standard profile dir under a Chrome User Data root."""
    for profile_item in sorted(_safe_iterdir(root_path), key=lambda p: p.name.lower()):
        try:
            if not (profile_item.is_dir() and
                    (profile_item.name == 'Default' or profile_item.name.startswith('Profile'))):
                continue
        except (PermissionError, OSError):
            continue
        yield profile_item.name, profile_item


def _user_home():
    """Home of the invoking user, even under sudo, so admin runs still target your files."""
    sudo_user = os.environ.get('SUDO_USER')
    if sudo_user and hasattr(os, 'geteuid') and os.geteuid() == 0:
        return Path(os.path.expanduser(f'~{sudo_user}'))
    return Path.home()


def is_admin():
    """True when running elevated (root / sudo on macOS+Linux, Administrator on Windows)."""
    try:
        if platform.system() == 'Windows':
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except (AttributeError, OSError):
        return False


def _chrome_bundle_id(root_path):
    """macOS bundle id of the Chrome variant that owns this User Data dir."""
    return {
        'chrome':        'com.google.Chrome',
        'chrome beta':   'com.google.Chrome.beta',
        'chrome canary': 'com.google.Chrome.canary',
        'chromium':      'org.chromium.Chromium',
    }.get(Path(root_path).name.lower(), 'com.google.Chrome')


def _mac_cache_root(root_path):
    """On macOS, Chrome keeps its HTTP cache in ~/Library/Caches/<same path>, not in the profile."""
    if platform.system() != 'Darwin':
        return None
    home = _user_home()
    try:
        rel = Path(root_path).resolve().relative_to((home / 'Library' / 'Application Support').resolve())
    except (ValueError, OSError):
        return None
    return home / 'Library' / 'Caches' / rel


def profile_clean_items(root_path, profile_name, profile_path, deep=False):
    """Return [(label, Path)] of existing items --clean (or --clean-deep) removes from one profile."""
    names = CLEAN_TARGETS + (CLEAN_DEEP_TARGETS if deep else [])
    items = []
    for base, prefix in ((profile_path, ''), (profile_path / 'Network', 'Network/')):
        for name in names:
            for suffix in _SQLITE_SUFFIXES:
                path = base / (name + suffix)
                if _safe_exists(path):
                    items.append((prefix + name + suffix, path))
    cache_root = _mac_cache_root(root_path)
    if cache_root:
        path = cache_root / profile_name
        if _safe_exists(path):
            items.append(('Caches (macOS)', path))
    return items


def clean_targets_size(root_path, profile_name, profile_path):
    """Total bytes --clean would remove from one profile."""
    return sum(_path_size(p) for _, p in profile_clean_items(root_path, profile_name, profile_path))


def _system_clean_items(root_path):
    """Return [(label, Path)] of Chrome traces outside the User Data dir (--clean-deep)."""
    system = platform.system()
    home = _user_home()
    tmp = Path(os.environ.get('TMPDIR') or os.environ.get('TEMP') or tempfile.gettempdir())
    items = []

    def add_glob(label, folder, pattern):
        try:
            items.extend((label, p) for p in sorted(Path(folder).glob(pattern)))
        except OSError:
            pass

    if system == 'Darwin':
        bundle = _chrome_bundle_id(root_path)
        add_glob('Temp files', tmp, f'{bundle}.*')
        add_glob('Temp files', tmp, f'.{bundle}.*')
        add_glob('Saved window state', home / 'Library' / 'Saved Application State',
                 f'{bundle}.savedState')
        add_glob('Recent documents list',
                 home / 'Library' / 'Application Support' / 'com.apple.sharedfilelist'
                 / 'com.apple.LSSharedFileList.ApplicationRecentDocuments',
                 f'{bundle.lower()}.sfl*')
    elif system == 'Windows':
        add_glob('Temp files', tmp, 'chrome_*')
        add_glob('Temp files', tmp, 'scoped_dir*')
        appdata = os.environ.get('APPDATA')
        if appdata:
            recent = Path(appdata) / 'Microsoft' / 'Windows' / 'Recent'
            add_glob('Taskbar jump list', recent / 'AutomaticDestinations',
                     f'{_CHROME_JUMPLIST_ID}.automaticDestinations-ms')
            add_glob('Taskbar jump list', recent / 'CustomDestinations',
                     f'{_CHROME_JUMPLIST_ID}.customDestinations-ms')
    else:
        add_glob('Temp files', tmp, '.com.google.Chrome.*')
        add_glob('Temp files', tmp, '.org.chromium.Chromium.*')
        add_glob('Temp files', tmp, 'scoped_dir*')
    return items


def _command_action(label, cmds, admin):
    """Build an action that runs each command in cmds; None if the tool isn't installed."""
    if shutil.which(cmds[0][0]) is None:
        return None

    def run():
        for cmd in cmds:
            result = subprocess.run(cmd, capture_output=True, text=True)
            if result.returncode != 0:
                raise OSError((result.stderr or result.stdout).strip() or f"exit {result.returncode}")

    return {'label': label, 'detail': '; '.join(' '.join(c) for c in cmds), 'admin': admin, 'run': run}


def _quarantine_action(root_path):
    """macOS: remove this Chrome's rows from the LaunchServices download (quarantine) database."""
    db = _user_home() / 'Library' / 'Preferences' / 'com.apple.LaunchServices.QuarantineEventsV2'
    if not _safe_exists(db):
        return None
    bundle = _chrome_bundle_id(root_path)
    query = 'FROM LSQuarantineEvent WHERE LSQuarantineAgentBundleIdentifier = ?'
    try:
        with closing(sqlite3.connect(f"{db.as_uri()}?mode=ro", uri=True)) as conn:
            count = conn.execute(f'SELECT COUNT(*) {query}', (bundle,)).fetchone()[0]
    except sqlite3.Error:
        return None
    if not count:
        return None

    def run():
        st = db.stat()
        with closing(sqlite3.connect(str(db))) as conn:
            conn.execute(f'DELETE {query}', (bundle,))
            conn.commit()
        # Under sudo, hand the database (and any companion file sqlite created) back to the user.
        if hasattr(os, 'geteuid') and os.geteuid() == 0:
            for suffix in _SQLITE_SUFFIXES:
                path = Path(f"{db}{suffix}")
                if path.exists():
                    os.chown(path, st.st_uid, st.st_gid)

    return {'label': f'Remove {count} Chrome download records from the quarantine database',
            'detail': str(db), 'admin': False, 'run': run}


def _prefetch_action():
    """Windows: delete Chrome's Prefetch entries (records that chrome.exe ran)."""
    prefetch = Path(os.environ.get('SystemRoot', r'C:\Windows')) / 'Prefetch'

    def run():
        for path in prefetch.glob('CHROME.EXE-*.pf'):
            path.unlink()

    return {'label': 'Delete Chrome Prefetch entries', 'detail': str(prefetch / 'CHROME.EXE-*.pf'),
            'admin': True, 'run': run}


def _system_actions(root_path):
    """Return the OS-level --clean-deep actions (DNS / ARP caches and similar) for this OS."""
    system = platform.system()
    if system == 'Darwin':
        actions = [
            _command_action('Flush DNS cache',
                            [['dscacheutil', '-flushcache'], ['killall', '-HUP', 'mDNSResponder']], True),
            _command_action('Clear ARP cache', [['arp', '-a', '-d']], True),
            _quarantine_action(root_path),
        ]
    elif system == 'Windows':
        actions = [
            _command_action('Flush DNS cache', [['ipconfig', '/flushdns']], False),
            _command_action('Clear ARP cache', [['netsh', 'interface', 'ip', 'delete', 'arpcache']], True),
            _command_action('Clear NetBIOS name cache', [['nbtstat', '-R']], True),
            _prefetch_action(),
        ]
    else:
        actions = [
            _command_action('Flush DNS cache', [['resolvectl', 'flush-caches']], True),
            _command_action('Clear ARP cache', [['ip', 'neigh', 'flush', 'all']], True),
        ]
    return [a for a in actions if a]


def _created_time(st):
    """Best available creation time for a stat result (birth time, else Windows ctime, else mtime)."""
    birth = getattr(st, 'st_birthtime', None)
    if birth:
        return birth
    return st.st_ctime if platform.system() == 'Windows' else st.st_mtime


def _download_dirs(selected):
    """~/Downloads plus each selected profile's configured download / save-as folders."""
    dirs = [_user_home() / 'Downloads']
    for _, profile_path in selected:
        try:
            with open(profile_path / 'Preferences', 'r', encoding='utf-8', errors='ignore') as f:
                prefs = json.load(f)
        except (OSError, ValueError):
            continue
        for section in ('download', 'savefile'):
            value = prefs.get(section)
            folder = value.get('default_directory') if isinstance(value, dict) else None
            if folder:
                dirs.append(Path(folder).expanduser())
    unique, seen = [], set()
    for folder in dirs:
        try:
            key = folder.resolve()
        except OSError:
            key = folder
        if key not in seen and _safe_exists(folder):
            seen.add(key)
            unique.append(folder)
    return unique


def format_age(seconds):
    """Compact age string: '45s', '12m', '3h 07m'."""
    seconds = max(0, int(seconds))
    if seconds < 60:
        return f"{seconds}s"
    if seconds < 3600:
        return f"{seconds // 60}m"
    return f"{seconds // 3600}h {(seconds % 3600) // 60:02d}m"


def print_recent_downloads(selected):
    """List (never remove) files created in the download folders within RECENT_DOWNLOAD_HOURS."""
    print(f"[*] Downloads from the last {RECENT_DOWNLOAD_HOURS} hours "
          f"(listed only, not removed):")
    now = time.time()
    found = False
    for folder in _download_dirs(selected):
        rows = []
        for entry in _safe_iterdir(folder):
            try:
                if entry.name.startswith('.') or not entry.is_file():
                    continue
                st = entry.stat()
            except OSError:
                continue
            age = now - _created_time(st)
            if -60 <= age <= RECENT_DOWNLOAD_HOURS * 3600:
                rows.append((entry.name, age, st.st_size))
        if not rows:
            continue
        found = True
        rows.sort(key=lambda r: r[1])
        name_w = max(len("Name"), max(len(r[0]) for r in rows))
        age_w  = max(len("Age"), max(len(format_age(r[1])) for r in rows))
        size_w = max(len("Size"), max(len(format_size(r[2])) for r in rows))
        print(f"  {folder}")
        print(f"    {'Name'.ljust(name_w)}   {'Age'.rjust(age_w)}   {'Size'.rjust(size_w)}")
        print(f"    {'-' * name_w}   {'-' * age_w}   {'-' * size_w}")
        for name, age, size in rows:
            print(f"    {name.ljust(name_w)}   {format_age(age).rjust(age_w)}   "
                  f"{format_size(size).rjust(size_w)}")
    if not found:
        print("  (none)")
    print()


def _chrome_running(root_path):
    """Best-effort check for a running Chrome using this User Data dir."""
    if platform.system() == 'Windows':
        try:
            out = subprocess.run(['tasklist', '/FI', 'IMAGENAME eq chrome.exe', '/NH'],
                                 capture_output=True, text=True).stdout
            return 'chrome.exe' in out.lower()
        except OSError:
            return False
    return os.path.lexists(Path(root_path) / 'SingletonLock')


def clean_chrome_directory(chrome_dir, target, deep=False, assume_yes=False, dry_run=False):
    """Remove the --clean (or --clean-deep) items for one or all profiles.

    deep=True adds CLEAN_DEEP_TARGETS, User Data root items, Chrome traces outside
    the User Data dir, OS-level actions (DNS/ARP caches ...; admin-only ones are
    skipped with a warning when not elevated) and a listing of recent downloads.
    dry_run=True only prints what would be done.
    """
    root_path = Path(chrome_dir)
    if not _safe_exists(root_path):
        print(f"[-] Error: The path '{chrome_dir}' does not exist.", file=sys.stderr)
        return 0

    all_profiles = list(_iter_profile_dirs(root_path))
    if target.lower() == 'all':
        selected = all_profiles
    else:
        profile_names = load_chrome_profile_names(root_path)
        selected = [(n, p) for n, p in all_profiles
                    if _profile_matches(n, profile_names.get(n, ''), target)]
        if not selected:
            print(f"[-] Error: Profile '{target}' not found under {root_path}.", file=sys.stderr)
            return 0

    files = []
    for name, profile_path in selected:
        files += [(name, label, path)
                  for label, path in profile_clean_items(root_path, name, profile_path, deep)]
    actions = []
    if deep:
        files += [('Chrome', n, root_path / n) for n in ROOT_DEEP_TARGETS
                  if _safe_exists(root_path / n)]
        files += [('System', label, path) for label, path in _system_clean_items(root_path)]
        actions = _system_actions(root_path)

    admin = is_admin()
    runnable = [a for a in actions if admin or not a['admin']]
    skipped  = [a for a in actions if not (admin or not a['admin'])]

    sized = [(scope, label, path, _path_size(path)) for scope, label, path in files]
    total_size = sum(s for *_, s in sized)
    verb = "would be" if dry_run else "will be"
    if sized:
        print(f"[*] Files that {verb} removed:")
        scope_w = max(len(r[0]) for r in sized)
        label_w = max(len(r[1]) for r in sized)
        for scope, label, path, size in sized:
            print(f"  {scope.ljust(scope_w)}   {label.ljust(label_w)}   "
                  f"{format_size(size):>10}   {path}")
        print(f"\n  Total space to be reclaimed: {format_size(total_size)}\n")
    else:
        print(f"[*] No files to remove under {root_path}.\n")

    if actions:
        print(f"[*] System actions that {verb} run:")
        label_w = max(len(a['label']) for a in actions)
        for a in runnable:
            print(f"  - {a['label'].ljust(label_w)}   {a['detail']}")
        for a in skipped:
            print(_c(f"  ! {a['label'].ljust(label_w)}   SKIPPED, requires admin   ({a['detail']})",
                     _YELLOW))
        if skipped:
            how = ("from an elevated (Run as administrator) prompt"
                   if platform.system() == 'Windows' else "with sudo")
            print(_c(f"\n  [!] Warning: not running as admin, so {len(skipped)} action"
                     f"{'s' if len(skipped) != 1 else ''} will be skipped. "
                     f"Re-run {how} to include them.", _YELLOW))
        print()

    if deep:
        print_recent_downloads(selected)

    if not sized and not runnable:
        return 0

    if dry_run:
        print("[*] Dry run: nothing was removed or changed.\n")
        return 0

    if _chrome_running(root_path):
        print(_c("[!] Warning: Chrome appears to be running. Quit it first, or files may be "
                 "locked or re-created.", _YELLOW))

    if not assume_yes:
        answer = input("Proceed? [y/N] ").strip().lower()
        if answer not in ('y', 'yes'):
            print("[*] Aborted, nothing removed.\n")
            return 0

    removed = 0
    for _, _, path, _ in sized:
        try:
            _remove_path(path)
            removed += 1
        except OSError as err:
            print(f"  [!] Failed to remove {path}: {err}", file=sys.stderr)
    print(f"\n[*] Removed {removed} of {len(sized)} item{'s' if len(sized) != 1 else ''}, "
          f"reclaiming up to {format_size(total_size)}.")

    done = 0
    for a in runnable:
        try:
            a['run']()
            done += 1
            print(f"  [+] {a['label']}")
        except (OSError, sqlite3.Error, subprocess.SubprocessError) as err:
            print(f"  [!] {a['label']} failed: {err}", file=sys.stderr)
    if runnable:
        print(f"[*] Ran {done} of {len(runnable)} system action{'s' if len(runnable) != 1 else ''}"
              f"{f', skipped {len(skipped)} (admin required)' if skipped else ''}.")
    print()
    return removed


# ---------------------------------------------------------------------------
# Bookmark verification
# ---------------------------------------------------------------------------

# HTTP statuses that mean "the server answered but refuses automated clients";
# the page probably exists, so these are reported but never deleted.
BLOCKED_STATUSES = {401, 403, 429, 999}
BOOKMARK_USER_AGENT = ('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 '
                       '(KHTML, like Gecko) Chrome/124.0 Safari/537.36')


def extract_bookmark_urls(node, folder='', out=None):
    """Walk a Chrome Bookmarks JSON tree; return a list of (guid, name, url, folder)."""
    if out is None:
        out = []
    if isinstance(node, dict):
        if node.get('type') == 'url':
            out.append((node.get('guid', ''), node.get('name', ''), node.get('url', ''), folder))
        elif 'children' in node:
            sub = f"{folder}/{node.get('name', '')}" if folder else node.get('name', '')
            for child in node['children']:
                extract_bookmark_urls(child, sub, out)
        else:
            # Top-level container: {'roots': {'bookmark_bar': {...}, ...}}
            for value in node.values():
                if isinstance(value, (dict, list)):
                    extract_bookmark_urls(value, folder, out)
    elif isinstance(node, list):
        for item in node:
            extract_bookmark_urls(item, folder, out)
    return out


def check_url(url, timeout):
    """Return (status, detail). status is an int HTTP code, or None on a network error."""
    import ssl
    import urllib.error
    import urllib.request

    ctx = ssl.create_default_context()
    last = (None, '')
    for method in ('HEAD', 'GET'):
        req = urllib.request.Request(url, method=method, headers={'User-Agent': BOOKMARK_USER_AGENT})
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                return resp.status, resp.reason
        except urllib.error.HTTPError as err:
            last = (err.code, str(err.reason))
            # Many servers mishandle HEAD; retry those with GET before judging.
            if method == 'HEAD' and err.code >= 400:
                continue
            return last
        except Exception as err:  # DNS failure, refused, TLS error, timeout, bad URL ...
            reason = getattr(err, 'reason', err)
            last = (None, f"{type(reason).__name__}: {reason}")
            if method == 'HEAD':
                continue
            return last
    return last


def _classify(status):
    if status is None:
        return 'failed'
    if status < 400:
        return 'ok'
    if status in BLOCKED_STATUSES:
        return 'blocked'
    return 'failed'


def delete_bookmarks_from_file(bookmarks_path, guids):
    """Remove bookmark entries with the given guids; back up the file first. Returns count removed."""
    with open(bookmarks_path, 'r', encoding='utf-8') as fh:
        data = json.load(fh)

    removed = 0

    def prune(node):
        nonlocal removed
        children = node.get('children')
        if not isinstance(children, list):
            return
        kept = []
        for child in children:
            if child.get('type') == 'url' and child.get('guid') in guids:
                removed += 1
            else:
                prune(child)
                kept.append(child)
        node['children'] = kept

    for root in data.get('roots', {}).values():
        if isinstance(root, dict):
            prune(root)

    backup = Path(str(bookmarks_path) + '.' + datetime.now().strftime('%Y%m%d-%H%M%S') + '.bak')
    shutil.copy2(bookmarks_path, backup)
    # Chrome recomputes the checksum when it is absent; a stale one is treated as corruption.
    data.pop('checksum', None)
    with open(bookmarks_path, 'w', encoding='utf-8') as fh:
        json.dump(data, fh, indent=3, ensure_ascii=False)
    print(f"  [*] Backup saved to {backup}")
    return removed


def check_profile_bookmarks(name, display, profile_path, delete=False, assume_yes=False,
                            timeout=10, workers=16):
    """Verify every http(s) bookmark in one profile; optionally delete the failed ones."""
    from concurrent.futures import ThreadPoolExecutor, as_completed

    bookmarks_path = profile_path / 'Bookmarks'
    label = f"{name} ({display})" if display else name
    if not _safe_exists(bookmarks_path):
        print(f"[*] {label}: no Bookmarks file.\n")
        return 0

    try:
        with open(bookmarks_path, 'r', encoding='utf-8') as fh:
            data = json.load(fh)
    except (OSError, ValueError) as err:
        print(f"[-] {label}: cannot read {bookmarks_path}: {err}", file=sys.stderr)
        return 0

    entries = extract_bookmark_urls(data.get('roots', {}))
    checkable = [e for e in entries if e[2].lower().startswith(('http://', 'https://'))]
    print(f"[*] {label}: checking {len(checkable)} of {len(entries)} bookmarks "
          f"(skipping non-http URLs)...")

    results = {}
    done = 0
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(check_url, e[2], timeout): e for e in checkable}
        for fut in as_completed(futures):
            entry = futures[fut]
            results[entry[0] or entry[2]] = (entry, fut.result())
            done += 1
            if sys.stdout.isatty():
                print(f"\r  {done}/{len(checkable)}", end='', flush=True)
    if sys.stdout.isatty() and checkable:
        print('\r' + ' ' * 20 + '\r', end='')

    failed, blocked = [], []
    for entry, (status, detail) in results.values():
        kind = _classify(status)
        if kind == 'failed':
            failed.append((entry, status, detail))
        elif kind == 'blocked':
            blocked.append((entry, status, detail))

    for entry, status, detail in sorted(failed, key=lambda f: (f[0][3], f[0][1])):
        code = status if status is not None else 'ERR'
        print(f"  {_c(f'[FAILED {code}]', _RED)} {entry[1]}\n      {entry[2]}\n"
              f"      folder: {entry[3]}  {detail}")
    for entry, status, _ in sorted(blocked, key=lambda f: (f[0][3], f[0][1])):
        print(f"  {_c(f'[BLOCKED {status}]', _YELLOW)} {entry[1]}: {entry[2]} (kept)")

    print(f"\n  {len(checkable) - len(failed) - len(blocked)} ok, {len(failed)} failed, "
          f"{len(blocked)} blocked/restricted (never deleted)\n")

    if not delete or not failed:
        return len(failed)

    print(f"  [!] Chrome must be closed, or it will overwrite the Bookmarks file on exit.")
    if not assume_yes:
        answer = input(f"  Delete {len(failed)} failed bookmark{'s' if len(failed) != 1 else ''} "
                       f"from {label}? [y/N] ").strip().lower()
        if answer not in ('y', 'yes'):
            print("  [*] Aborted, nothing removed.\n")
            return len(failed)

    try:
        removed = delete_bookmarks_from_file(bookmarks_path, {e[0] for e, _, _ in failed if e[0]})
    except (OSError, ValueError) as err:
        print(f"  [-] Failed to update {bookmarks_path}: {err}", file=sys.stderr)
        return len(failed)
    print(f"  [*] Deleted {removed} bookmark{'s' if removed != 1 else ''}. "
          f"If Chrome sync is on, they may reappear from the sync server.\n")
    return len(failed)


def check_bookmarks_directory(chrome_dir, target, delete=False, assume_yes=False, timeout=10):
    root_path = Path(chrome_dir)
    if not _safe_exists(root_path):
        print(f"[-] Error: The path '{chrome_dir}' does not exist.", file=sys.stderr)
        return
    profile_names = load_chrome_profile_names(root_path)
    selected = [(n, p) for n, p in _iter_profile_dirs(root_path)
                if target in (None, 'ALL') or _profile_matches(n, profile_names.get(n, ''), target)]
    if not selected:
        print(f"[-] Error: Profile '{target}' not found under {root_path}.", file=sys.stderr)
        return
    for name, path in selected:
        check_profile_bookmarks(name, profile_names.get(name, ''), path, delete, assume_yes, timeout)




def resolve_chrome_path(chrome_arg):
    """
    Return the Chrome User Data directory to operate on, or None to give up.

    An explicit --chrome PATH is used as-is. Otherwise (--chrome with no value,
    or --chrome omitted entirely) the first existing OS default location is used.
    Only when no default exists is the user prompted for a path (interactive
    terminals only; non-interactive runs just report the failure).
    """
    if chrome_arg and chrome_arg != 'AUTO':
        return os.path.expanduser(chrome_arg)

    path = get_default_chrome_path()
    if path:
        print(f"[*] Using default Chrome location for {platform.system()}: {path}\n")
        return str(path)

    print(f"[-] No Chrome installation found in standard locations "
          f"for {platform.system()}.", file=sys.stderr)
    if not sys.stdin.isatty():
        print("    Pass --chrome PATH to point at a Chrome User Data directory.", file=sys.stderr)
        return None

    while True:
        try:
            answer = input("Enter Chrome User Data path (blank to quit): ").strip().strip('"\'')
        except EOFError:
            print()
            return None
        if not answer:
            return None
        candidate = Path(os.path.expanduser(answer))
        if candidate.is_dir():
            return str(candidate)
        print(f"[-] '{candidate}' is not a directory.", file=sys.stderr)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description=f"browser-tool {VERSION}\nBrowser directory analysis and forensics tool.",
        epilog="""Examples:
  # Scan Chrome at the first default OS-specific User Data location found:
  browser-tool.py --summary --chrome

  # Same, but limited to one profile, by display name or internal name:
  browser-tool.py --chrome --summary "Work"
  browser-tool.py --chrome --summary "Profile 10"

  # Full per-extension detail (manifest version, description, path, ...):
  browser-tool.py --summary --verbose --chrome

  # List profiles with installed/enabled extension counts:
  browser-tool.py --profiles --chrome

  # List profiles with disk space used by each profile's directory tree:
  browser-tool.py --space --chrome

  # Same, but limited to one profile, by display name or internal name:
  browser-tool.py --chrome --space "Work"
  browser-tool.py --chrome --space "Profile 10"

  # Same, plus each profile's path and a per-sub-directory size breakdown:
  browser-tool.py --space --verbose --chrome

  # Both at once:
  browser-tool.py --summary --profiles --chrome

  # Remove cache/telemetry items (see below for the full list) from every profile:
  browser-tool.py --clean=all --chrome

  # Remove those same items from just "Profile 1", by internal or display name:
  browser-tool.py --clean="Profile 1" --chrome
  browser-tool.py --clean="Work" --chrome

  # Show what --clean-deep would remove / run, without changing anything:
  browser-tool.py --clean-deep=all --dry-run --chrome

  # --clean plus site storage, temp files, DNS/ARP caches ... (see below):
  browser-tool.py --clean-deep=all --chrome
  sudo browser-tool.py --clean-deep=all --chrome     # include admin-only actions

  # Check every http(s) bookmark and report the ones that fail to load:
  browser-tool.py --bookmarks --chrome
  browser-tool.py --bookmarks="Work" --chrome

  # Same, then offer to delete the failed ones (close Chrome first; a backup is kept):
  browser-tool.py --bookmarks --delete-failed --chrome
  browser-tool.py --bookmarks --delete-failed -y --chrome

  # Scan a specific Chrome User Data directory:
  browser-tool.py --summary --chrome "%LOCALAPPDATA%\\Google\\Chrome\\User Data"
  browser-tool.py --summary --chrome ~/.config/google-chrome
  browser-tool.py --summary --chrome "~/Library/Application Support/Google/Chrome"

Default locations checked (in order) when --chrome is omitted or given without
a path; the first one that exists is used. If none exists, you are prompted
for the path (interactive terminals only):
  Windows:  %LOCALAPPDATA%\\Google\\Chrome\\User Data
            %LOCALAPPDATA%\\Google\\Chrome Beta\\User Data
            %LOCALAPPDATA%\\Google\\Chrome SxS\\User Data   (Canary)
            %LOCALAPPDATA%\\Chromium\\User Data
  macOS:    ~/Library/Application Support/Google/Chrome
            ~/Library/Application Support/Google/Chrome Beta
            ~/Library/Application Support/Google/Chrome Canary
            ~/Library/Application Support/Chromium
  Linux:    ~/.config/google-chrome
            ~/.config/google-chrome-beta
            ~/.config/google-chrome-unstable
            ~/.config/chromium

--clean removes these items from each selected profile (each also checked under
the profile's Network/ sub-directory, with any -journal/-wal/-shm companions):
  Cache, Download Service, Service Worker, Sessions, Sessions_Encrypted, Cookies,
  History, Reporting and NEL, Network Action Predictor, Favicons, Conversions,
  DawnGraphiteCache, GPUCache, DawnWebGPUCache, InterestGroups, Visited Links,
  Affiliation Database
  macOS: also the profile's HTTP cache in ~/Library/Caches/Google/Chrome/<Profile>

--clean-deep does everything --clean does, plus:
  Profile:  Top Sites, Shortcuts, DIPS, HistoryEmbeddings, Media History,
            DownloadMetadata, TransportSecurity, Network Persistent State,
            SCT Auditing Pending Reports, Trust Tokens, Shared Dictionary,
            Code Cache, heavy_ad_intervention_opt_out.db, Local Storage,
            Session Storage, IndexedDB, File System, blob_storage,
            BrowsingTopicsSiteData, BrowsingTopicsState, SharedStorage,
            Platform Notifications   (site storage: signs you out of web apps)
  User Data root:  Crashpad, GrShaderCache, ShaderCache, GraphiteDawnCache,
            GPUPersistentCache, Local Traces, BrowserMetrics
  macOS:    Chrome temp files in $TMPDIR, saved window state, recent-documents
            list, Chrome rows in the download quarantine database;
            flush DNS cache* and ARP cache*
  Windows:  Chrome temp files in %TEMP%, taskbar jump list; flush DNS cache,
            ARP cache*, NetBIOS name cache*, Prefetch CHROME.EXE-*.pf*
  Linux:    Chrome temp files; flush DNS cache* (resolvectl), ARP cache* (ip neigh)
  It also lists (never removes) files created in the download folders in the
  last 6 hours: name, age and size.
  * requires admin (sudo / Run as administrator); skipped with a warning otherwise.

  Neither option can remove copies held elsewhere: Google account sync and My
  Activity, router / ISP / DNS-provider logs, backups (Time Machine, shadow
  copies), or deleted-but-not-overwritten data on disk.

Notes:
  The --chrome path should point to the Chrome "User Data" directory, which
  contains profile subdirectories such as 'Default' and 'Profile 1'.
  Future versions may add --firefox and --opera switches with the same behavior.
""",
        formatter_class=argparse.RawTextHelpFormatter,
    )

    parser.add_argument(
        '--summary',
        nargs='?',
        const='ALL',
        default=None,
        metavar='PROFILE',
        help='Provide a summary of profiles and their installed extensions as a table of '
             'size, install date, version and name (--verbose for full detail). '
             'With no value, shows all profiles; '
             "with a value, shows only the profile matching that internal name "
             "(e.g. 'Profile 10') or display name (e.g. 'Work')",
    )
    parser.add_argument(
        '--profiles',
        action='store_true',
        help='List profile dir, browser display name, installed/enabled extension counts, '
             'and the disk space --clean would reclaim from each profile',
    )
    parser.add_argument(
        '--space',
        nargs='?',
        const='ALL',
        default=None,
        metavar='PROFILE',
        help="Compute and show the disk space used by each profile's directory tree. "
             "With no value, shows all profiles; with a value, shows only the profile "
             "matching that internal name (e.g. 'Profile 10') or display name (e.g. 'Work')",
    )
    parser.add_argument(
        '--clean',
        metavar='all|PROFILE',
        default=None,
        help="Remove cache/telemetry items (see epilog for the full list) from 'all' "
             "profiles or a specific profile, matched by internal name "
             "(e.g. 'Profile 10') or display name (e.g. 'Work')",
    )
    parser.add_argument(
        '--clean-deep',
        metavar='all|PROFILE',
        default=None,
        help="Everything --clean does, plus site storage, User Data caches, Chrome temp "
             "files and OS traces, DNS/ARP caches (admin-only actions are skipped with a "
             "warning when not elevated), and a listing of files downloaded in the last "
             f"{RECENT_DOWNLOAD_HOURS} hours. See epilog for the full list",
    )
    parser.add_argument(
        '--dry-run', '--no',
        dest='dry_run',
        action='store_true',
        help='With --clean or --clean-deep, only show what would be removed or run',
    )
    parser.add_argument(
        '--bookmarks',
        nargs='?',
        const='ALL',
        default=None,
        metavar='PROFILE',
        help='Check every http(s) bookmark and report which fail to load (connection error, '
             '404, 5xx ...). 401/403/429 are reported as blocked and are never deleted. '
             'With no value, checks all profiles; with a value, only the matching profile',
    )
    parser.add_argument(
        '--delete-failed',
        action='store_true',
        help='With --bookmarks, delete the failed bookmarks (asks first; backs up the '
             'Bookmarks file; close Chrome beforehand)',
    )
    parser.add_argument(
        '--timeout',
        type=float,
        default=10,
        metavar='SECONDS',
        help='With --bookmarks, per-request timeout (default: 10)',
    )
    parser.add_argument(
        '-y', '--yes',
        action='store_true',
        help='Skip the confirmation prompt when using --clean, --clean-deep or --delete-failed',
    )
    parser.add_argument(
        '--chrome',
        nargs='?',
        const='AUTO',
        default=None,
        metavar='PATH',
        help='Chrome User Data directory to scan. Optional: when omitted (or given with '
             'no value) the first existing OS default location is used, and you are '
             'prompted for a path only if none is found.',
    )
    parser.add_argument(
        '--verbose',
        action='store_true',
        help='With --summary, show the full per-extension detail block instead of the table. '
             'With --space, also show each profile\'s path and the size of its sub-directories',
    )
    parser.add_argument(
        '--no-color', action='store_true',
        help='Disable colored output (also honors the NO_COLOR env var)',
    )
    parser.add_argument('--version', action='version', version=f'%(prog)s {VERSION}')

    args = parser.parse_args()

    if not args.no_color:
        _init_colors()

    if not (args.summary is not None or args.profiles or args.space is not None or args.clean
            or args.clean_deep or args.bookmarks is not None):
        parser.error("specify at least one of --summary, --profiles, --space, --clean, "
                     "--clean-deep, or --bookmarks")

    if args.clean and args.clean_deep:
        parser.error("use either --clean or --clean-deep, not both (--clean-deep includes --clean)")

    if args.dry_run and not (args.clean or args.clean_deep):
        parser.error("--dry-run requires --clean or --clean-deep")

    if args.delete_failed and args.bookmarks is None:
        parser.error("--delete-failed requires --bookmarks")

    chrome_path = resolve_chrome_path(args.chrome)
    if not chrome_path:
        sys.exit(1)

    if args.profiles or args.space is not None:
        profile_filter = args.space if args.space not in (None, 'ALL') else None
        list_chrome_profiles_directory(chrome_path, show_extensions=args.profiles,
                                       show_space=args.space is not None,
                                       verbose=args.verbose, profile_filter=profile_filter)

    if args.summary is not None:
        profile_filter = args.summary if args.summary != 'ALL' else None
        scan_chrome_directory(chrome_path, profile_filter=profile_filter, verbose=args.verbose)

    if args.clean or args.clean_deep:
        clean_chrome_directory(chrome_path, args.clean_deep or args.clean, deep=bool(args.clean_deep),
                               assume_yes=args.yes, dry_run=args.dry_run)

    if args.bookmarks is not None:
        check_bookmarks_directory(chrome_path, args.bookmarks, delete=args.delete_failed,
                                  assume_yes=args.yes, timeout=args.timeout)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        sys.exit(130)
    except Exception as e:
        print(f"Unexpected error: {e}", file=sys.stderr)
        traceback.print_exc()
        sys.exit(1)
