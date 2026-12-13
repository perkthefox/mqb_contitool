---
name: ContiTool
description: A dark Qt desktop workspace for vehicle diagnostics and local ECU files.
colors:
  window: "#101012"
  chrome: "#131315"
  sidebar: "#171719"
  section: "#1C1C20"
  header: "#232328"
  input: "#0C0C0E"
  control: "#2B2B30"
  hover: "#353539"
  selected: "#351F24"
  border-subtle: "#252529"
  border: "#313136"
  border-strong: "#44444A"
  text: "#F6F5F6"
  secondary: "#C7C7CF"
  muted: "#A9A7AF"
  disabled: "#929199"
  accent: "#B73743"
  accent-hover: "#C53E4A"
  on-accent: "#FFFFFF"
  focus: "#FFDBD7"
  ok: "#A4CF8E"
  warn: "#EEC16F"
  err: "#FF9686"
  info: "#C7C7DA"
  can: "#C7B4F7"
  danger-fill: "#381C21"
  accent-text: "#FF9699"
  action-edge: "#CD5A64"
  current-border: "#BD5961"
  pressed: "#962B36"
  field-edge: "#787881"
  map-ground: "#33292D"
  map-line: "#C86369"
  trace: "#F17479"
typography:
  start-title: { fontSize: "27px", fontWeight: 650 }
  page-title: { fontSize: "21px", fontWeight: 650 }
  dialog-title: { fontSize: "20px", fontWeight: 650 }
  part-number: { fontSize: "17px", fontWeight: 600 }
  section-title: { fontSize: "15px", fontWeight: 600 }
  body: { fontSize: "13px", fontWeight: 400 }
  field-label: { fontSize: "13px", fontWeight: 600 }
  readout: { fontSize: "12px", fontWeight: 600 }
  group-label: { fontSize: "11px", fontWeight: 600 }
rounded:
  readout: "5px"
  input: "6px"
  button: "7px"
  selection: "8px"
  section: "11px"
  selector: "14px"
spacing:
  header-gap: "8px"
  header-inset: "22px"
  start-gap: "18px"
  start-inset: "30px"
  page-gap: "14px"
  page-inset: "24px"
  section-inset: "18px"
  section-gap: "9px"
components:
  button-primary:
    backgroundColor: "{colors.accent}"
    textColor: "{colors.on-accent}"
    typography: "{typography.field-label}"
    rounded: "{rounded.button}"
    padding: "6px 15px"
  button-primary-hover:
    backgroundColor: "{colors.accent-hover}"
  button-default:
    backgroundColor: "{colors.control}"
    textColor: "{colors.text}"
    rounded: "{rounded.button}"
    padding: "6px 12px"
  button-danger:
    backgroundColor: "{colors.danger-fill}"
    textColor: "{colors.err}"
    rounded: "{rounded.button}"
    padding: "6px 12px"
  button-ghost:
    textColor: "{colors.secondary}"
    rounded: "{rounded.button}"
    padding: "5px 9px"
  field:
    backgroundColor: "{colors.input}"
    textColor: "{colors.text}"
    rounded: "{rounded.input}"
    padding: "5px 9px"
  chip:
    backgroundColor: "{colors.header}"
    textColor: "{colors.secondary}"
    rounded: "{rounded.input}"
    padding: "4px 9px"
  mode-active:
    backgroundColor: "{colors.selected}"
    textColor: "{colors.text}"
    rounded: "{rounded.button}"
    padding: "6px 12px"
  target-active:
    backgroundColor: "{colors.selected}"
    textColor: "{colors.text}"
    rounded: "{rounded.selection}"
    padding: "5px 15px"
  map-active:
    backgroundColor: "{colors.selected}"
    textColor: "{colors.accent-text}"
    rounded: "{rounded.input}"
    padding: "4px 10px"
  section:
    backgroundColor: "{colors.section}"
    textColor: "{colors.text}"
    rounded: "{rounded.section}"
---

# ContiTool desktop design

## Overview

The selected controller connects the vehicle drawing, scan tree and workspace. For example, follow address 17 from the instrument cluster on the map to its part number and data source in the identity bar.

The vehicle drawing belongs on the selector. Once work begins, the same muted red selection and aligned identifiers carry the context into denser views. Keep the operation status and log within reach while the content scrolls.

## Colors

### Primary

A muted red fill with a white label marks the next action. Selection uses a dark burgundy surface with a red outline. Use the pale focus color for keyboard focus. The contrast of white text on the primary fill is 5.77 to 1, dropping to 5.05 to 1 on hover.

### Secondary

Green marks success, amber flags caution and coral identifies errors or destructive controls. A neutral readout carries information and violet distinguishes CAN traffic. Pair meaningful states with a label or symbol.

### Neutral

Use the window tone behind work areas, chrome for the top and bottom bars, sidebar for navigation and section for grouped tasks. Inputs and log text sit on the darkest surface. Reserve disabled ink for unavailable controls.

A selected target identifies where the next action goes. Only a response from the ECU establishes contact.

## Typography

Use `ui_font()` for instructions and `mono_font()` for part numbers, addresses and data. The first choices on macOS, Windows and Linux are SF Pro Text, Segoe UI Variable Text and Inter respectively. Their fixed-width counterparts are SF Mono, Cascadia Mono and JetBrains Mono. Let `theme.py` resolve installed alternatives.

### Hierarchy

Reserve the largest title for the selector. Page and dialog titles introduce a task, section titles group related controls, and body text carries instructions. Use the smaller readout size for status and the smallest label for group names. Let Qt measure both Russian and English text.

## Layout

All dimensions are logical pixels. The window opens at 1180 × 840 and supports 940 × 640. With the bus mode visible, the header compacts below 1050 px. A second tab row appears when multiple units are open.

Center the start column within 1160 px. Keep the target list between 294 and 345 px wide and let the map take the remaining width. Place the route summary and action below the drawing, with local files below the selector.

In the ECU workspace, place the identity bar above a 266 px navigation pane and a page column up to 1100 px wide. Dock the journal above the status strip. When the ECU workspace drops below 410 px in height, collapse the memory summary and restore its previous state when space returns.

## Elevation & Depth

Use tonal changes and one-pixel borders to separate controls, panels and navigation. The controls cast no shadows. Tables use alternating dark rows and a lighter header.

## Shapes

Use the smallest corners for status labels, slightly larger corners for inputs and buttons, and broader corners for grouped tasks. The selector has the widest corners. A dashed boundary identifies a file drop area.

## Components

- **Target list and map.** Keep all six choices keyboard accessible. Selecting one ECU isolates its leader line and updates the route and action together. Show the family alongside shared addresses 17 and 13.
- **Buttons and fields.** Use the filled primary for the next step, outlined controls for alternatives and transparent buttons for utilities. A focused primary has a pale outline. Inputs use the focus color during editing and coral for errors.
- **Navigation and status.** Give the selected mode and workspace row a burgundy fill. A readout reports state in words. Keep the adapter control separate from the ECU identity and file source.
- **Secondary commands.** Keep ECU details, the Actions menu and Close ECU together. Put infrequent file operations in a named menu. Keep the current operation, warnings and its destination visible.
- **Editing.** Identify the working copy and the ECU separately. Mark factory previews and explain where saving puts the changes. Opening a section or selecting a target must never trigger CAN traffic. In the memory view, keep write and recovery controls in a separate section.
- **Language.** Give an action a verb and an object in each language. Reserve diagnostic IDs for the details, tooltips and logs when a plain caption is enough.

### Motion

Update the selection immediately and move only its background. For jumps over 1.5 row heights, reveal the destination in place. Keep the moving edge clear of the address. Reserve space for workspace scrollbars so opening the journal never moves controls sideways. Fade a translucent overlay off the incoming page so the previous ECU's data never lingers.

Use Qt OutCubic easing for selection (165 ms), map trace (245 ms) and fade-in (155 ms). Expand identity and summary details in 185 ms and collapse them in 145 ms. Open the journal in 195 ms and close it in 150 ms. Honor the platform motion preference where available, Qt's style fallback and the local `ui/animations` setting. Leave the interface still at rest.

## Maintaining the desktop UI

The shared code lives under `src/contitool/gui/`.

| Change | Entry point |
| --- | --- |
| Colors, type and native controls | `theme.py` and `assets/controls.qss` |
| Main modes and open units | `widgets/header.py` |
| Language preference, native Qt text, language menu and translation files | `language.py`, `widgets/language.py` and `dialogs/languages.py` |
| Target names, addresses and selection | `targets.py`, `screens/start.py` and `widgets/vehicle_map.py` |
| Scan results | `screens/bus.py` and `widgets/topology.py` |
| ECU identity, navigation and summary | `widgets/unit_screen.py` and `assets/workspace.qss` |
| 2Q0 radar data and pending settings | `screens/ars4b_overview.py` renders observed data. `ars4b/pages/settings.py` edits a separate draft. |
| Forms and command rows | `widgets/fields.py`, `widgets/action_row.py`, `widgets/commands.py` and `widgets/page.py` |
| Paths and multiline checkboxes | `widgets/labels.py` |
| Search in logs and reports | `widgets/find_bar.py` |
| Transitions and reduced motion | `motion.py` |

### Cluster and radar workspaces

`screens/fpke.py`, `screens/kombi.py` and `screens/ars4b.py` are the Qt entry points. They connect the window, the runner and the active page. Existing imports and command signatures stay stable. Kombi inherits the common cluster controls and overrides its own pages and file handling.

| Responsibility | FPK_E and Kombi | 2Q0 radar |
| --- | --- | --- |
| Document, pending values and retained choices | `cluster/state.py` | `ars4b/state.py` |
| Identity and sidebar | `cluster/navigation.py` | `ars4b/navigation.py` |
| Form layout and widget bindings | `cluster/pages/` | `ars4b/pages/` |
| Commands and worker callbacks | `cluster/actions/` | `ars4b/actions/` |
| Dialogs | `dialogs/cluster.py`, `dialogs/cluster_learning.py` | `dialogs/ars4b.py` |

Page builders can run again on a language change. Keep form values in the owning document or draft, and keep long-running tasks on the worker. Before applying an asynchronous result, check the session that requested it. The document determines which files are available to the problem report dialog. The user chooses which ones to attach.

Run `QT_QPA_PLATFORM=offscreen python -m pytest -q tests/test_gui_reskin.py tests/test_gui_documents.py` for focused checks.
Review all bundled languages at 940 × 640 and 1180 × 840 with the journal open and closed. Use [the translation guide](TRANSLATING.en.md) to check a local pack without rebuilding.
Keep keyboard focus distinct from selection. Provide a text or symbol cue when a state changes.
