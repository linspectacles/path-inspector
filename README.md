# Path Inspector

**Expose. Explore. Explain.**

Path Inspector is a read-only specialist for a user-selected filesystem path, with independent Access, Integrity, Usage and Hex views and explicit recursive operations.

Current release: **0.2.8**

Repository: <https://github.com/linspectacles/path-inspector>

<p align="center">
  <a href="https://github.com/linspectacles/linspectacles/blob/main/screenshots/applets/path-inspector.png">
    <img
      src="https://raw.githubusercontent.com/linspectacles/linspectacles/main/screenshots/applets/path-inspector.png"
      alt="Path Inspector screenshot"
      width="900"
    >
  </a>
</p>

## Overview

Path Inspector starts from a path the user deliberately chooses. It does not crawl the machine automatically and does not turn filesystem inspection into a cleanup or file-management workflow.

Path Inspector brings together several ideas that were inspired in part by **Microsoft Sysinternals**: **AccessChk / AccessEnum** informed the Access side, **Sigcheck** together with **FindLinks, Streams and Strings** informed the Integrity side, and **DU** informed the Usage side. They are implemented as Linux-native, path-scoped inspection rather than as one-for-one clones.

Access, Integrity and Usage are independent inventory tabs with independent snapshots. Hex is a fourth, dedicated inventory tab for regular files within the selected file/folder target. Its **Inspect Hex** action acquires the file inventory explicitly, and selecting an inventory row opens its read-only hexadecimal content. Changing the target invalidates all four inventories and any open Hex source.

## Highlights

- **Access** — ownership/mode, POSIX ACL, SELinux context and file capabilities.
- Account-specific DAC/ACL checks for a selected path, including required traversal permissions on parent directories.
- Explicit recursive access scanning without following symlinks and with same-device containment.
- **Integrity** — SHA-256, direct ELF identity/build-ID parsing, xattrs, capabilities and hard-link information.
- Target-scoped package ownership/verification where supported by local package metadata/tools.
- Bounded strings extraction as an explicit integrity-side inspection tool.
- Explicit recursive content verification with progress/cancellation support.
- **Usage** — apparent vs allocated bytes and immediate-child rows with recursive totals.
- **Hex** — explicit regular-file inventory from a chosen file or folder, [Beespector](https://github.com/brunonlinespace/beespector)-derived virtualised byte reader, file signature detection and bounded embedded metadata through **Metadata... (F4)**.
- Usage accounting deduplicates hard-linked files and reports inaccessible/vanished entries.
- No treemap, cleanup action, Trash integration, global package-integrity inventory or SELinux policy evaluation.

## Data sources and acquisition

### Access

Access inspection reads the selected object’s ownership, mode, POSIX ACL stored in extended attributes, SELinux context and file capabilities. Account-specific checks calculate DAC/ACL access for a selected UID/group set and include directory-traversal requirements.

The result is deliberately described as DAC/ACL evidence. Path Inspector reports SELinux context but does **not** evaluate SELinux policy decisions.

### Integrity

Integrity inspection can calculate SHA-256 for regular files, parse ELF class/type/architecture and GNU Build ID directly, inspect xattrs/capabilities, search for hard links and perform target-scoped native package ownership/verification where supported.

A hash is evidence about the current file; it is not automatically presented as proof of trust. Package verification is supporting evidence only and remains scoped to the selected path.

### Usage

Usage compares apparent and allocated size. For a selected directory, an explicit scan presents immediate children while calculating recursive totals beneath each child. Hard-linked file content is deduplicated, and scan completeness counters distinguish inaccessible or vanished entries.

### Hex

The shared **Choose…** action still accepts files or folders, just as for the other tabs. Hex has **no second file/folder chooser**. Its actions are **Inspect Hex** and **Metadata... (F4)**. **Inspect Hex** inventories a selected regular file as one row. For a directory, the same button asks **Include subdirectories?** (Yes / No / Cancel; default No), then inventories either immediate regular files or regular files recursively, bounded to 50,000 files and 10,000 directory visits, without following symlinks or crossing devices. Cancelling preserves the existing inventory. Directory scanning reads file metadata, not file contents.

The Hex tab has its own sortable inventory with File, Extension, Size, Modified and Path columns (Permissions and Inode optional), Search and Size filters. **Selecting an inventory row displays its bytes immediately**, read-only and lazily, in the adjoining **Hex Content** panel. File source identity is checked against the inventory snapshot; if a file changes, its stale bytes are invalidated until a new explicit inspection. Selecting a file target produces a single inventory row. Symbolic link targets are not followed; Path's existing **Follow Target** action can be used explicitly.

**Metadata... (F4)** opens the selected inventory file's own FILE, SOURCE, IDENTIFICATION and EMBEDDED METADATA dialog with the Options → Sources text styling. No Hex metadata is added to the other tabs or Path Inspector's high-level target surface. Identification and bounded format parsing are performed on demand from the already-open verified source. Supported embedded formats include PNG, JPEG, GIF, ELF, PE, SQLite, RIFF/WAV, PDF and ZIP-family containers. ZIP central-directory inspection remains bounded; archives are not extracted. A signature indicates a likely format, not integrity or authenticity.

**Options... → Appearance** keeps Hex-specific 8/16/32-byte row widths, LinSpectacles Metadata/Character Classes/Detected Strings colours, and Offset and ASCII controls. `Shift+F5` repeats the last explicit Hex inventory scope, and inventory export uses the existing Export tab. No Hex-specific target chooser is introduced.

### Recursive safety

Recursive operations are always explicit, never follow symbolic links and stay on the selected starting device. Path Inspector does not silently cross into another mounted filesystem.

## Interface

The target selector is shared across tabs. **Clear Path**, immediately to the left of **Choose…**, clears the selected target and all four inventories, including any open Hex byte source. All four tabs retain their own filters, sorting, column visibility, selection and page-local status. Access, Integrity and Usage keep their Metadata Details; Hex places its reader alongside its file inventory and opens file metadata only through F4. All Metadata Details panes and the Hex Metadata dialog follow the Options → Sources text styling. Options continues to provide Appearance, Behaviour, Sources, Export and About.

## Read-only and scope boundaries

Path Inspector does not modify the inspected target, ACLs, modes, labels, capabilities, package state or filesystem contents.

## Useful keyboard shortcuts

| Command | Shortcut |
| --- | --- |
| Show / hide Metadata Details / Hex Content | `F3` |
| Open Hex Metadata dialog (Hex tab only) | `F4` |
| Toggle Horizontal / Vertical inventory-details layout | `Ctrl+L` |
| Refresh active inventory / snapshot | `Shift+F5` |
| Options | `Ctrl+/` |
| Next tab | `Ctrl+Tab` |
| Previous tab | `Ctrl+Shift+Tab` |

The in-application interface remains authoritative for context-specific actions that do not have a global shortcut.

## Running from source

The current source is directly runnable on Linux. Runtime requirements are deliberately kept separate from distribution packaging:

- Python 3.
- PyQt6 for the graphical interface.
- Linux filesystem interfaces used by the selected inspection; some optional evidence depends on filesystem xattr/capability support and locally available package metadata tools.

A local virtual environment is a straightforward way to run the applet without installing its Python GUI dependency into the system Python environment:

The standalone launcher imports the `linspectacles_path_inspector` package. If your extracted source folder has a different name (for example, `path-inspector-main` after downloading from GitHub), rename it to `linspectacles_path_inspector` first. Run the following commands from its parent directory:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install PyQt6
python3 linspectacles_path_inspector/standalone.py
```

If PyQt6 is already provided by the Python environment you intend to use, the virtual-environment step is optional.

The standalone launcher is the canonical direct source entrypoint in this source package.

## LinSpectacles Hub

This applet can run independently, but it can also be installed and used inside **[LinSpectacles Hub](https://github.com/linspectacles/linspectacles-hub)**.

LinSpectacles Hub is the optional workbench for the LinSpectacles applet family. It provides shared applet discovery, navigation and management while each inspector remains independently runnable.

To install a portable or user applet through the Hub, open **Configuration... → Applets** and add the applet ZIP. Once discovered, the applet can be enabled and opened from the Hub navigation.

System-installed applets are discovered by the Hub from its system applet store and remain managed by the system package manager.

## Source layout and LinSpectacles integration

The applet source is contained in:

```text
linspectacles_path_inspector/
├── __init__.py
├── applet.json
├── LICENSE
├── README.md
├── standalone.py
└── path_inspector/
    ├── __init__.py
    ├── _support.py
    ├── applet.py
    ├── hex_page.py
    ├── icon.png
    ├── path_data.py
    ├── README.md
    ├── selinux_context.py
    └── hex/
        ├── __init__.py
        ├── byte_source.py
        ├── color_engine.py
        ├── formatting.py
        ├── hex_data.py
        ├── hex_view.py
        ├── metadata.py
        └── signatures.py
```

`applet.json` provides the LinSpectacles applet identity and entrypoint metadata, while `create_applet()` in `applet.py` provides the host-loadable widget factory. `standalone.py` launches the same applet as an independent window.

## Configuration

UI preferences are stored through Qt `QSettings` under the `brunonlinespace` organisation and the applet’s application name. Path Inspector saves the selected mode, per-mode search and filter choices, column widths, visibility and sorting, recursive package-check preference, Strings minimum length and maximum read size, Metadata Details visibility and layout, and the Hex view’s splitter sizes, bytes per row, colour mode, offset visibility and ASCII visibility.

The applet does not use configuration persistence as a path to modify the inspected Linux subsystem.

## Scope

Path Inspector owns deliberate path-scoped Access, Integrity, Usage and regular-file Hex evidence. It is not a whole-disk analyser, cleanup utility, global software-integrity scanner or SELinux policy engine.

## License

GNU General Public License v3.0 or later. See [`LICENSE`](LICENSE).

## Links

- LinSpectacles organisation: <https://github.com/linspectacles/>
- LinSpectacles Hub: <https://github.com/linspectacles/linspectacles-hub>
- LinSpectacles Fedora COPR: <https://copr.fedorainfracloud.org/coprs/brunonlinespace/linspectacles/>
- Repository: <https://github.com/linspectacles/path-inspector>
- Issues: <https://github.com/linspectacles/path-inspector/issues>

<p align="center">
  <a href="https://github.com/linspectacles/path-inspector">
    <img
      src="path_inspector/icon.png"
      alt="Path Inspector"
      width="256"
    >
  </a>
</p>
