# Persistenz und Logging

## Verhalten

- `StateWorker` schreibt den kompletten RAM-Zustand alle 60 s und bei Ereignissen (mindestens 5 s Abstand).
- Ablauf: temporäre Datei, `fsync`, `os.replace`, `fsync` des Verzeichnisses. Diese Reihenfolge erhalten.
- Ablaufzeiten sind absolute Zeitpunkte. Beim Laden nur gültige Einträge übernehmen.
- Formatversion ist 2. Bei Änderungen erhöhen und die alte Version weiter lesen können.
- Log: 8 Felder, mit Tab getrennt. Nur `ACPT W` geht in das Whitelist-Log.

## Verbesserungsvorschläge

- **K9 Logs wachsen unbegrenzt [Code]:** Es gibt keine Rotation für `nfqfilter.log`, das Whitelist-Log und
  `dns_errors.log`. Vorschlag: Größenlimit mit 3–5 Generationen, etwa `RotatingFileHandler`.
- **Log-Stufen statt `DEBUG` [Code]:** Bei `DEBUG = False` fehlen auch Sperren und Fehler.
  Vorschlag: `LOG_LEVEL` mit `error`, `block`, `all`.
- **Log-Thread:** Jede Zeile öffnet und schließt die Datei, meist im Paket-Callback. Gemessen: 21.500 Pakete/s mit Log,
  30.500 ohne (offline auf einem Server, nicht auf dem Gateway). Eine begrenzte Queue mit Schreib-Thread entkoppelt das.
- **K10 Schreiblast [Code]:** Der Zustand wird auch ohne Änderung jede Minute geschrieben und belastet den Flash-Speicher.
  Vorschlag: nur bei Änderung schreiben und das Intervall auf 5–15 Minuten erhöhen, Sperren weiter sofort sichern.
- **`json.dumps` statt `json.dump` [Test]:** 38 statt 140 ms bei je 20.000 Einträgen in zwei Caches (5,6 MB).
  Der Vorteil kommt vom C-Encoder.
- **Cache-Obergrenze [Code]:** `IPCache` hat keine maximale Größe. Eine Grenze mit Verdrängung vorsehen.
- **Defekte Sicherung [Code]:** Eine unlesbare `cache_state.json` wird beim nächsten Speichern überschrieben.
  Vorher als `.bad` sichern.
- **Kennzahlen:** Alle 5 Minuten eine Statuszeile mit Entscheidungen je Grund, Warteschlangen, DNS-Fehlern und
  verlorenen Paketen schreiben.
