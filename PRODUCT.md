# ContiTool

<!-- impeccable:product-schema 1 -->

## Platform

adaptive

ContiTool is a desktop application for Windows, macOS and Linux. Its GUI uses
PySide6 Widgets. It also has a separately usable command-line interface.

## Users and purpose

People working with VAG MQB control units connect a CAN adapter to a bench or
vehicle, identify the unit they need and work with its data. They also inspect
saved files without an adapter. Both workflows need to remain available.

## Operating context

The starting workflow is connection, ECU selection and the ECU workspace.
Users can scan the bus through the gateway or choose a specific ECU directly.
Address 17 covers two cluster families and address 13 covers two radar families.
The address alone does not determine the variant.

## Product principles

- Distinguish a saved adapter configuration from an ECU that has replied.
- Keep the selected ECU, the source of its data and the operation in progress identifiable.
- Preserve the existing confirmation steps, connection checks and write protections.
- Keep the log, reports, wiring reference and local files accessible.
- Include Russian, English, Turkish and Simplified Chinese. Let users switch languages during a session and install a local JSON translation without rebuilding.

## Evidence

The platform and supported workflows are documented in the project README
and exercised in the GUI tests. Use simulated data for examples and screenshots.
The redesign covers the entire desktop UI. Connection, target selection and the
workspace set the standard for the remaining screens.

## Brand commitments

The desktop application has a black and red theme with restrained accents.
Keep common actions visible and group less frequent ones by purpose.
Use short, interruptible transitions and provide a way to turn them off.
