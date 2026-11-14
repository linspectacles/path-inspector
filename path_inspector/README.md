# Path Inspector 0.0.14

Path Inspector is a read-only LinSpectacles applet for deliberately selected filesystem objects.

## Inspection tabs

- **Access** — ownership/mode, POSIX ACL, SELinux context and file capabilities, account-specific DAC/ACL checks, an explicit recursive access scan, and a **Check SELinux Context…** action comparing the selected target against the active SELinux policy using `ls -Zd` and `matchpathcon -n`.
- **Integrity** — SHA-256, direct ELF identity/build-id parsing, target-scoped package ownership/verification, xattrs, file capabilities, hard-link search, strings extraction, and explicit recursive content verification.
- **Usage** — apparent versus allocated bytes and explicit immediate-child recursive accounting for a selected directory, including hard-link deduplication and scan-completeness counters.

## Safety and boundaries

Path Inspector never modifies the inspected target. Recursive operations are always explicit, never follow symlinks, and stay on the selected starting device. Tab snapshots are independent and changing targets invalidates all three.

It is intentionally not a Baobab replacement: there is no treemap/ring view, remote browsing, Devices & Locations screen, cleanup/Trash action, or whole-machine disk-space exploration. It does not perform global installed-package integrity inventory or enumerate SELinux policy. The selected-target SELinux label comparison does not establish effective SELinux authorization.

## Shortcuts

- `F3` — show/hide Metadata Details
- `Ctrl+L` — Horizontal/Vertical layout
- `Ctrl+/` — Options
- `Shift+F5` — repeat the active tab's last deliberate inspection operation
- `Ctrl+Tab` — next inspection tab (wraps from Usage to Access)
- `Ctrl+Shift+Tab` — previous inspection tab (wraps from Access to Usage)

The three native tabs have independent inventory tables, searches, type filters, sort and column visibility, selections, and Metadata Details. Switching tabs never launches an inspection, and previously acquired snapshots remain available until the target changes. The target selector, Options, theme, and shortcut contract are shared.

GPL-3.0-or-later.

## 0.0.12 — SELinux File Context Check and canonical metadata geometry

The Access tab includes **Check SELinux Context…** for the already-selected file or folder (no second chooser). The read-only result dialog reports Actual Context, Expected Context, Result, and any acquisition notes, using SELinux Inspector 0.0.10 semantics. Results are not added to the Access inventory or exports; they are transient and do not alter inspection snapshots. **SELinux Inspector remains unchanged.** All three Metadata Details panes now follow the Kernel Modules 1.0.7 splitter orientation, margins and proportional sizing. Splitter proportions use the canonical geometry rather than restoring legacy per-tab saved sizes.

## 0.0.13 — SELinux tab-shell parity

Removed the redundant applet-wide status line beneath the tab widget. Access,
Integrity and Usage now display operation and progress messages in their own
page-local status surfaces, consistent with SELinux Inspector. Status messages
from a worker follow the tab where the operation started, even if another tab
is selected. Each tab page uses the SELinux Inspector's 12-pixel contents
margins and 10-pixel layout spacing, with 4-pixel status-label margins and
matching host theme styling. Existing target, acquisition, Metadata Details,
inspection actions, shortcuts and Sources presentation remain unchanged.
