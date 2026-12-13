# Translating ContiTool

[Русский](TRANSLATING.md) · [English source](src/contitool/locales/en.json) · [Russian source](src/contitool/locales/ru.json)

You can install a translation with a text editor and a single JSON file. No build, Python installation or connection to a vehicle is required. Russian, English, Turkish and Simplified Chinese ship with the application.

## Try a small translation

1. Save the example below as `fr.json` in UTF-8.
2. In ContiTool, choose **View → Languages and translations… → Translation files → Open folder**. The language menu in the top right also opens the language settings.
3. Copy `fr.json` into that folder. Choose **Translation files → Refresh list**, select **Français** and click **Apply**.
4. Look for **Analyser le bus CAN** on the start screen. You can check the label without clicking the button. Edit the file and refresh the list again to preview your changes immediately.

```json
{
  "version": 1,
  "language": "fr",
  "name": "Français",
  "messages": {
    "common.cancel": "Annuler",
    "common.file": "Fichier",
    "common.select_ecu": "Sélectionner un calculateur",
    "labels.targets.full_can_bus": "Tout le bus CAN",
    "ui.start.open_recent": "Ouvrir {folder}",
    "ui.start.scan_bus": "Analyser le bus CAN"
  }
}
```

The filename must match `language`. For Brazilian Portuguese, use `pt-BR.json`, `"language": "pt-BR"` and `"name": "Português (Brasil)"`. You may include a script subtag, as in `zh-Hant`. Use the language's own name for the menu. Choose an unused code. User files cannot replace bundled languages.

## Where to install a pack

| System | Folder for JSON files |
| --- | --- |
| Windows | `%APPDATA%\ContiTool\translations` |
| macOS | `~/Library/Application Support/ContiTool/translations` |
| Linux | `$XDG_DATA_HOME/ContiTool/translations` or `~/.local/share/ContiTool/translations` |

Set `CONTI_CP_LANG_DIR` to use another directory. To preview a language from the command line, run `contitool --lang fr gui` or `contitool --lang fr --help`. The GUI checks `--lang`, then `CONTI_CP_LANG`, the saved selection and finally the system language. In the desktop app you can simply use the language menu.

## What to translate

Use **Translation files → Save English template…** to export a full copy. Save it in your work folder, rename it and set `language` and `name`. Keep `version` at `1`. Within `messages`, edit the values on the right. The keys on the left connect each message to its place in the application.

| Section | Contents |
| --- | --- |
| `common`, `ui.start`, `ui.header`, `labels.targets` | Common actions, connecting and selecting an ECU |
| `ui.dialog`, `ui.language`, other `ui.*` | Dialogs, preferences and workspaces |
| `labels`, `core`, `can`, `progress`, `report` | Status, parameters, operation messages and reports |
| `cli` | Command-line output and help |
| `dtc` | Diagnostic descriptions grouped by ECU family |

- Keep labels short and terminology consistent. Review warnings, actions and their consequences carefully. Preserve negations, numbers, units, filenames and technical identifiers.
- You may reorder named placeholders. For example, `Open {folder}` becomes `Ouvrir {folder}`. Keep the names inside braces unchanged. Use `\n` for line breaks in JSON. Preserve markup, link targets and significant spaces.
- Skip a key or set it to `""` until the translation is ready. For `pt-BR`, ContiTool checks `pt-BR`, then `pt`, then `en`. An entry with incorrect placeholders also falls back. If you leave English text in a template, the coverage count includes it as a filled entry.
- Each key must appear once. Duplicate keys, an unsupported version or invalid JSON prevent the file from loading. The language dialog shows details. Each pack may be up to 16 MiB.
- Native dialogs and standard buttons use the available Qt and operating system translations. Technical identifiers, commands and data returned by an ECU remain unchanged.

## Check and update your translation

Run these commands from the repository root or the unpacked translation kit with Python 3.12 or later. No application dependencies are needed. Windows users can replace `python3` with `py -3.12`. If you installed the Python package, `contitool-i18n` and `python -m contitool.localization` provide the same commands.

```bash
python3 scripts/translations.py path
python3 scripts/translations.py list
python3 scripts/translations.py create fr --name "Français" --scope common --scope ui.start --output work
python3 scripts/translations.py check work/fr.json
python3 scripts/translations.py sync work/fr.json --output updated
python3 scripts/translations.py check updated/fr.json --strict
```

- `create` starts with empty entries. Omit `--scope` to include all sections. To prefill the values, add `--base en` or `--base ru`.
- `check` validates the file, keys, placeholders and markup. Errors and unknown keys produce a nonzero exit code. Add `--missing` to list untranslated keys. With `--strict`, missing entries also count as errors, so the final example will pass once you fill in every string.
- `sync` writes a new file, keeps existing translations, adds blank entries for new keys and lists obsolete keys. Your original stays intact. If placeholders changed, correct the affected strings or clear them before syncing. Review the English source for wording changes before release.
- You can associate the [JSON schema](translations.schema.json) with your editor. Use the checker to verify keys and placeholders against the current catalog.

## Contribute a bundled language

Place the completed file in `src/contitool/locales/` and run `python3 scripts/translations.py check --strict`. The build automatically includes the catalog. Check the narrowest window, ECU selection, language switching, warnings and help. In your pull request, mention the language and the screens you checked.

For developers, use stable identifiers such as `tr("ui.start.open_recent", folder=path.name)`. When revising a sentence, keep its key if the meaning is the same. Add or update the values in every bundled catalog. Format numbers, addresses and filenames in code.
