# Path Inspector 0.3.0

Path Inspector is a read-only LinSpectacles applet for deliberately selected filesystem objects.

## Inspection tabs

- **Access** — ownership/mode, POSIX ACL, SELinux context and file capabilities, account-specific DAC/ACL checks, an explicit recursive access scan, and a **Check SELinux Context…** action comparing the selected target against the active SELinux policy using `ls -Zd` and `matchpathcon -n`.
- **Integrity** — SHA-256, direct ELF identity/build-id parsing, target-scoped package ownership/verification, xattrs, file capabilities, hard-link search, strings extraction, and explicit recursive content verification.
- **Usage** — apparent versus allocated bytes and explicit immediate-child recursive accounting for a selected directory, including hard-link deduplication and scan-completeness counters.
- **Hex** — **Inspect Hex** is the only inventory button: selected files produce one row, while selected directories prompt for immediate or recursive scanning (Yes / No / Cancel, default No). Selecting a file row opens its read-only Beespector-based Hex Content. File signatures and bounded embedded format metadata are available through **Metadata...** (`F4`).

## Safety and boundaries

Path Inspector never modifies the inspected target. Recursive operations are always explicit, never follow symlinks, and stay on the selected starting device. The four inventory snapshots are independent, and changing targets invalidates them and any open Hex source.

It is intentionally not a Baobab replacement: there is no treemap/ring view, remote browsing, Devices & Locations screen, cleanup/Trash action, or whole-machine disk-space exploration. It does not perform global installed-package integrity inventory or enumerate SELinux policy. The selected-target SELinux label comparison does not establish effective SELinux authorization.

## Shortcuts

- `F3` — show/hide Metadata Details or Hex Content
- `F4` — Hex Metadata... (only when Hex is selected)
- `Ctrl+L` — Horizontal/Vertical layout
- `Ctrl+/` — Options
- `Shift+F5` — repeat the active tab's last deliberate inspection operation
- `Ctrl+Tab` — next inspection tab (wraps from Hex to Access)
- `Ctrl+Shift+Tab` — previous inspection tab (wraps from Access to Hex)

All four tabs have independent inventory tables, filters, sorting, selection and status. Hex retains the common target chooser but provides its own regular-file inventory, Search/Size filtering, and Hex Content instead of a Metadata Details pane. Switching tabs never launches an inspection; select **Inspect Hex** to acquire Hex inventory rows. Existing snapshots remain until the target changes. The target selector, Options, theme, and shortcut contract are shared.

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


## 0.1.0 — Hex integration

Absorbed Hex Inspector 0.0.7's Beespector-based read-only ByteSource, hex renderer, colour engine, format signatures and bounded embedded metadata into a fourth **Hex** tab after Usage. The existing Path target selector remains the only chooser for files and folders. Hex restricts itself to regular-file targets and reads lazily, while all existing folder and symlink workflows remain available in Access, Integrity and Usage. Hex Metadata... (`F4`) keeps FILE, SOURCE, IDENTIFICATION and EMBEDDED METADATA in a separate dialogue using the existing LinSpectacles key/value palette. Appearance gains 8/16/32 bytes per row, three colour schemes and Offset/ASCII toggles. Hex has no folder scan, inventory, file filters or inventory export. All Beespector acknowledgements omit the retired Lite designation. The prior inventory tabs and their metadata/scan behaviour are preserved.

## 0.1.1 — Restore Hex inventory/action parity

Corrects the 0.1.0 integration's mistaken removal of Hex Inspector's inventory. The Hex tab now follows Path Inspector's inventory-first structure: **Inspect Hex** acquires regular files from the shared target, **Recursive Scan…** handles selected directories, and selecting a row displays its Hex Content beside the table. The standalone Hex folder chooser remains absent; F4 metadata, Appearance and the Beespector reader are retained. Export can include the visible Hex inventory. The three original Path tabs are unchanged.

## 0.1.2 — Single Inspect Hex action with directory-scope popup

Removed the separate Hex **Recursive Scan…** button. **Inspect Hex** now follows standalone Hex Inspector 0.0.7's Yes / No / Cancel prompt to decide whether a selected directory scan includes subdirectories (default No); cancelling leaves the existing inventory unchanged. Selecting a regular file still inventories that file directly without a popup. The common Path chooser, inventory, filtering, Hex Content reader, F4 metadata, refresh-scope preservation, all other Path tabs, and their existing behaviours are unchanged.

## 0.1.3 — Status-bar geometry correction

Retains the existing 4-pixel `QLabel.setContentsMargins(4, 4, 4, 4)` on all four tab-local status labels and removes the duplicate `padding: 4px` from their theme stylesheets. Access, Integrity and Usage follow the confirmed 0.0.15 correction; Hex uses the same treatment. Status colours, messages and all other inspection behaviour are unchanged.

## 0.1.4 — Unified tab status geometry

All four tabs now use one shared status-label implementation with the same one-line font-based height, four-pixel content margins, explicit no-wrap/left-vertical alignment, fixed vertical size policy, and zero stylesheet padding/border. This supplements the 0.0.15/0.1.3 duplicate-padding correction without changing status messages, colours, filtering, inspection, or Hex features. Graphical acceptance on Fedora is still required.

## 0.1.5 — Status text horizontal alignment

All four tab-local status labels now explicitly disable QLabel's automatic
text indentation (`setIndent(0)`) and its separate internal text margin
(`setMargin(0)`), while retaining the established 4 px content margins,
shared fixed-height status widget, colours, messages and zero stylesheet
padding. This targets the visible four-pixel extra inset in Usage and Hex
versus Access and Integrity. All inspection behaviour is unchanged.

## 0.1.6 — Clear Path, Sources-style metadata, Beespector credit

Added **Clear Path** directly before **Choose…**. Clearing a target removes all
Access, Integrity, Usage and Hex inventories, selections, metadata and the open
Hex byte source without changing presentation preferences. Clearing is unavailable
while a scan is active.

The three Metadata Details panels and the Hex **Metadata...** (`F4`) dialog now
use the same background (`#151719`), border (`#333333`), blue key/section
colour (`#9cdcfe`) and light values (`#dcdcdc`) as Options → Sources.
The hexadecimal reader's separate Appearance colour settings remain unchanged.

In About, the word **Beespector** preceding “technology” now links to
<https://github.com/brunonlinespace/beespector>.

## 0.1.7 — Export safety convergence

All four tabs now use the same protected, same-directory temporary-file export
writer. Existing Plain Text, CSV, JSON and Markdown content is retained.
Inspected paths and inode aliases from the active target and completed tab
inventories cannot be selected as export destinations. Failed writes leave the
prior destination untouched and discard temporary output.

## 0.1.8 — Integrity source consistency

Regular-file SHA-256, ELF identity/build-ID parsing and package-recorded digest
checks now use the same read-only verified file descriptor per inspection.
The opened file, its original pathname and its enumeration identity are
revalidated for replacement or modification, including size, mtime and ctime.
Integrity workers also bind their result to the selected target identity;
recursive scans account for changed individual entries as errors rather
than successful inspections. Cancellation keeps the previous completed
snapshot. Existing package-provider verification semantics, other tabs,
exports and the Hex reader remain unchanged.

## 0.1.9 — Strings and extended-attribute correctness

Strings now reads through the existing verified Integrity source, uses a 512-byte
maximum preview per printable run, preserves the observed length and offset,
and distinguishes scan-boundary partial strings from completed strings. The
existing tab-printable rule, scan/result bounds and cancellation remain intact.
Strings workers reject results for a replaced or modified selected inventory
file, including when the overall target is an unchanged directory.

Extended Attributes prefers descriptor-backed access to regular files when
available, retains non-following pathname access for symlinks or unreadable
files, and checks object identity across attribute reads. Binary values and
trailing NUL bytes are displayed without loss. The existing Name/Bytes/Value
dialog is unchanged.

## 0.2.6 — ELF and metadata interpretation consistency

Integrity and Hex Metadata (F4) now use the same pure, bounded ELF header
interpretation for class, byte order, object type and architecture. Valid
ELF32/ELF64, little/big endian, and the established MIPS, PowerPC,
PowerPC64, LoongArch and other machine mappings are handled consistently.
Truncated or malformed ELF headers and program-header tables are explicitly
reported as invalid instead of guessing architecture or endian fields.
Integrity retains GNU Build ID extraction, with bounds checks on ELF note
payloads; Hex retains its existing OS/ABI display and independent F4 dialog.
No other metadata formats or inspection capabilities were modified. The
public root README is deliberately byte-for-byte frozen for later repackaging.

## 0.2.7 — ELF header validation closure

Both Integrity and Hex Metadata (F4) reject non-current `EI_VERSION` and
`e_version` values, incorrect ELF32/ELF64 declared header sizes, and
out-of-bounds or inconsistent section-header tables. Extended ELF section
and program-header numbering is interpreted from bounded section-header
entry zero where needed. Existing source identity checks and GNU Build ID
handling remain unchanged. The public root README was changed **only** on
its `Current release` line from 0.1.7 to 0.2.7, as expressly authorised.


## 0.2.8 — reserved ELF extended-numbering encoding correction

The shared ELF parser rejects reserved *direct* section count values
(`e_shnum` at or above `SHN_LORESERVE`) and reserved *direct* section-name
indexes (`e_shstrndx` from `SHN_LORESERVE` to below `SHN_XINDEX`). Legitimate
extended section counts via `e_shnum=0`/section-zero `sh_size`, and extended
section-name indexes via `SHN_XINDEX`/section-zero `sh_link`, remain supported.
Integrity and Hex Metadata continue to share the parser. No unrelated read,
export, parsing, UI, or metadata functionality was changed. Root README
updates only its canonical current-release line from 0.2.7 to 0.2.8.

## 0.2.9 — Restore canonical LinSpectacles Metadata Details appearance

Restores the pre-0.1.6 LinSpectacles Metadata Details presentation in the
Access, Integrity and Usage panels and the Hex Metadata (F4) dialog. The
background, foreground, border and syntax-highlight colours again follow the
existing host-provided metadata/theme settings; Hex F4 uses the same palette
and metadata font as the other Metadata Details views. This reverses the
unauthorised 0.1.6 Sources-colour substitution. Options → Sources retains its
independent styling unchanged. No inspection, exports, Hex byte rendering,
layout, status geometry or other functionality changed. The root README was
updated only on its canonical release-version line.


## 0.3.0 — Contextual controls and Hex F4 presentation

Hex Metadata (F4), a separate dialog, now uses the established Options →
Sources text palette; Access, Integrity and Usage Metadata Details remain
on the canonical LinSpectacles host-controlled palette. Clear Path is visible
only with an actionable selected target and no active scan. Stop appears only
while a cancellable operation is active, on whichever tab is open. Directory
Hex inventories run through a cancellable background thread with tab-local
progress instead of a modal progress dialog. Cancel preserves the prior
completed Hex snapshot. The original Hex inventory safety limits, folder
scope prompt, non-following/same-device traversal, file-first inspection,
metadata and byte-reading behaviour remain unchanged.
