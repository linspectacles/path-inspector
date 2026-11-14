# Path Inspector

**Expose. Explore. Explain.**

Path Inspector is a read-only specialist for a user-selected filesystem path, with independent Access, Integrity and Usage views and explicit recursive operations.

Current release: **0.0.14**

Repository: <https://github.com/linspectacles/path-inspector>

<p align="center">
  <a href="https://github.com/brunonlinespace/brunonlinespace/blob/main/linspectacles/path-inspector.png">
    <img
      src="https://raw.githubusercontent.com/brunonlinespace/brunonlinespace/main/linspectacles/path-inspector.png"
      alt="Path Inspector screenshot"
      width="900"
    >
  </a>
</p>

## What Path Inspector is

Path Inspector starts from a path the user deliberately chooses. It does not crawl the machine automatically and does not turn filesystem inspection into a cleanup or file-management workflow.

Path Inspector brings together several ideas that were inspired in part by **Microsoft Sysinternals**: **AccessChk / AccessEnum** informed the Access side, **Sigcheck** together with **FindLinks, Streams and Strings** informed the Integrity side, and **DU** informed the Usage side. They are implemented as Linux-native, path-scoped inspection rather than as one-for-one clones.

Access, Integrity and Usage are independent tabs with independent snapshots. Changing the target invalidates all three; switching tabs does not silently start an inspection.

## Highlights

- **Access** — ownership/mode, POSIX ACL, SELinux context and file capabilities.
- Account-specific DAC/ACL checks for a selected path, including required traversal permissions on parent directories.
- Explicit recursive access scanning without following symlinks and with same-device containment.
- **Integrity** — SHA-256, direct ELF identity/build-ID parsing, xattrs, capabilities and hard-link information.
- Target-scoped package ownership/verification where supported by local package metadata/tools.
- Bounded strings extraction as an explicit integrity-side inspection tool.
- Explicit recursive content verification with progress/cancellation support.
- **Usage** — apparent vs allocated bytes and immediate-child rows with recursive totals.
- Usage accounting deduplicates hard-linked files and reports inaccessible/vanished entries.
- No treemap, cleanup action, Trash integration, global package-integrity inventory or SELinux policy evaluation.

## Access

Access inspection reads the selected object’s ownership, mode, POSIX ACL stored in extended attributes, SELinux context and file capabilities. Account-specific checks calculate DAC/ACL access for a selected UID/group set and include directory-traversal requirements.

The result is deliberately described as DAC/ACL evidence. Path Inspector reports SELinux context but does **not** evaluate SELinux policy decisions.

## Integrity

Integrity inspection can calculate SHA-256 for regular files, parse ELF class/type/architecture and GNU Build ID directly, inspect xattrs/capabilities, search for hard links and perform target-scoped native package ownership/verification where supported.

A hash is evidence about the current file; it is not automatically presented as proof of trust. Package verification is supporting evidence only and remains scoped to the selected path.

## Usage

Usage compares apparent and allocated size. For a selected directory, an explicit scan presents immediate children while calculating recursive totals beneath each child. Hard-linked file content is deduplicated, and scan completeness counters distinguish inaccessible or vanished entries.

## Recursive safety

Recursive operations are always explicit, never follow symbolic links and stay on the selected starting device. Path Inspector does not silently cross into another mounted filesystem.

## Interface and export

The target selector is shared across tabs. Each tab keeps its own inventory, search, type filter, sorting, column visibility, selection and Metadata Details. Options provides Appearance, Behaviour, Sources, Export and About.

## Read-only guarantees

Path Inspector does not modify the inspected target, ACLs, modes, labels, capabilities, package state or filesystem contents.

## Useful keyboard shortcuts

| Command | Shortcut |
| --- | --- |
| Show / hide Metadata Details | `F3` |
| Toggle Horizontal / Vertical details layout | `Ctrl+L` |
| Refresh active inventory / snapshot | `Shift+F5` |
| Options | `Ctrl+/` |

The in-application interface remains authoritative for context-specific actions that do not have a global shortcut.

## Running from source

The current source is directly runnable on Linux. Runtime requirements are deliberately kept separate from distribution packaging:

- Python 3.
- PyQt6 for the graphical interface.
- Linux filesystem interfaces used by the selected inspection; some optional evidence depends on filesystem xattr/capability support and locally available package metadata tools.

A local virtual environment is a straightforward way to run the applet without installing its Python GUI dependency into the system Python environment:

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
├── standalone.py
├── LICENSE
├── applet.json
├── README.md
└── path_inspector/
    ├── __init__.py
    ├── applet.py
    ├── _support.py
    ├── icon.png
    ├── path_data.py
    ├── selinux_context.py
    └── README.md
```

`applet.json` provides the LinSpectacles applet identity and entrypoint metadata, while `create_applet()` in `applet.py` provides the host-loadable widget factory. `standalone.py` launches the same applet as an independent window.

## Configuration

UI preferences are stored through Qt `QSettings` under the `brunonlinespace` organisation and the applet’s application name. The exact persisted presentation fields depend on the applet, but are limited to UI/inspection presentation state such as view/filter choices, columns, sorting, splitter/layout state and Metadata Details where implemented.

The applet does not use configuration persistence as a path to modify the inspected Linux subsystem.

## Scope

Path Inspector owns deliberate path-scoped Access, Integrity and Usage evidence. It is not a whole-disk analyser, cleanup utility, global software-integrity scanner or SELinux policy engine.

## License

GNU General Public License v3.0 or later. See [`LICENSE`](LICENSE).

## Links

- LinSpectacles organisation: <https://github.com/linspectacles/>
- LinSpectacles Hub: <https://github.com/linspectacles/linspectacles-hub>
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
