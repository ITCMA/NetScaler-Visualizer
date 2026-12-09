# Third-party notices / Hinweise zu Drittkomponenten

The report embeds the following libraries as unchanged, minified builds so that it works offline. License texts are stored
next to the files in `nsviz/assets/vendor/`. The Python code uses only the standard library.

Der Report bettet die folgenden Bibliotheken als unveränderte, minifizierte Builds ein, damit er offline funktioniert. Die
Lizenztexte liegen neben den Dateien in `nsviz/assets/vendor/`. Der Python-Code nutzt nur die Standardbibliothek.

| Component | License | Copyright |
|---|---|---|
| Cytoscape.js | MIT | The Cytoscape Consortium |
| cytoscape-dagre | MIT | The Cytoscape Consortium |
| dagre (the minified build includes graphlib and lodash, both MIT) | MIT | Chris Pettitt |
| PyObjC (`pyobjc-core`, `pyobjc-framework-Cocoa`): only in the macOS app, for the menu bar item; not needed to run from source | MIT | Ronald Oussoren and contributors |

Optional sample configurations are not part of this repository. `scripts/fetch_testdata.py` downloads them from a
third-party project under the Apache License 2.0; see [docs/SOURCES.md](docs/SOURCES.md).
Optionale Beispiel-Konfigurationen gehören nicht zum Repository; `scripts/fetch_testdata.py` lädt sie aus einem
Drittprojekt unter der Apache License 2.0, siehe [docs/SOURCES.de.md](docs/SOURCES.de.md).
