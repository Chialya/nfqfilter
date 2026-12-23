# Betrieb und Release

## Installation

- Programm: `/persistent/nfqfilter_<version>/`. Daten: `/persistent/nfqfilter.data/`.
- Die individuelle `config.py`, Listen und `cache_state.json` nie mit Dateien aus dem Repository überschreiben.
- Konfiguration und Listen werden nur beim Start gelesen.

## Verbesserungsvorschläge

- **systemd-Dienst:** Das Projekt liefert keinen. Vorschlag: Unit mit `Restart=on-failure`, `TimeoutStopSec=20`
  und Start nach der UniFi-Firewall. Ohne automatischen Neustart bleibt der Verkehr nach einem Absturz unbemerkt ungefiltert.
  Vorher klären, ob die Unit ein Firmware-Update übersteht.
- **Ausfallmeldung:** Lebenszeichen prüfen, etwa Alter von `cache_state.json` und Vorhandensein der Regeln.
- **Beispielkonfiguration:** `nfqfilter.data/config.py` als `config.example.py` führen. Echte Konfiguration, Logs, Lock- und
  Statusdateien in `.gitignore`.
- **`dns_errors.log` entfernen:** Die Datei enthält echte Fremd-IPs aus dem Betrieb und gehört nicht ins Repository.
- **Dateirechte:** `config.py` enthält den API-Schlüssel, deshalb `chmod 600`.
- **Konfigurationsprüfung:** `nfqfilter.py --check` prüft Typen, Portlisten, Interfaces und Listen, ohne Regeln zu setzen.
- **Verzeichnisname ohne Version:** `nfqfilter_13.6/` in `nfqfilter/` umbenennen und Versionen über Git-Tags führen.
  Sonst zeigt jeder Versionswechsel alle Dateien als neu. Die Versionsnummer an einer Stelle pflegen: Die Modulköpfe nennen
  noch 12.6, 12.8, 13.1 und 13.5.
- **Release:** 13.6 erst nach den Punkten aus Phase 1 des [Optimierungsplans](optimierungsplan.md) taggen,
  oder 13.6 als Ist-Stand taggen und die Korrekturen als 13.7 veröffentlichen.
- **Lizenz:** Vor der Veröffentlichung prüfen, ob das Weitergabeverbot zu den GitHub-Nutzungsbedingungen passt.
  Sie erlauben anderen Nutzern das Forken öffentlicher Repositories.
