# DNS und PTR

## Verhalten

| Ergebnis | Entscheidung | TTL |
|---|---|---|
| PTR passt auf Blockliste | DROP `B` | `CACHE_TTL` (24 h) |
| PTR unauffällig | ACPT `-` | `CACHE_TTL` (24 h) |
| kein PTR, IPv4 | DROP `-` | `TEMP_BLOCK_TTL` (1 h) |
| kein PTR, IPv6 | ACPT `-` | `TEMP_BLOCK_TTL` (1 h) |
| alle Resolver mit Fehler, Gesundheitstest gut | DROP `T` | `DNS_TIMEOUT_DROP_TTL` (24 h) |
| alle Resolver mit Fehler, Gesundheitstest schlecht | ACPT `T` | `HEALTH_NEGATIVE_TTL` (30 s) |

## Regeln

- Den PTR-Inhalt bestimmt der Betreiber der Quell-IP. Er ist nicht vertrauenswürdig und kein Beweis für Identität.
- `*` in `blocked_ptr.txt` steht für **mindestens ein** Zeichen und auch über Punkte hinweg.
  `*scan*` trifft `scan.example.com` deshalb nicht, dafür gibt es `scan*`.
- Nach Änderungen am Parser mit Kompressionszeigern, CNAME, leeren und abgeschnittenen Antworten testen.

## Verbesserungsvorschläge

- **K3 DNS-Ausfall sperrt neue Quellen 24 h [Test]:** Ein positives Testergebnis gilt 10 Minuten. Fällt DNS in dieser Zeit
  aus, gilt es als „HEALTH OK“, und jede neue Quelle bekommt DROP `T`. Im Test blieb eine legitime Quelle gesperrt, obwohl
  DNS wieder lief. Vorschlag: Bei Timeouts den Test frisch ausführen (Ergebnis höchstens 5–10 s nutzen) und
  `DNS_TIMEOUT_DROP_TTL` deutlich senken, zum Beispiel auf 15–30 Minuten.
- **SERVFAIL von Timeout trennen:** SERVFAIL aller Resolver bedeutet meist eine defekte Reverse-Zone der Quelle.
  Timeouts deuten eher auf ein eigenes Problem. Getrennte TTLs vorsehen.
- **K8 Zu breite Muster [Test]:** `*scan*` und `scan*` treffen auch `mail.scandlines.com`, `mail.scania.com` und
  `mx.scanhaus.de`. `*.jp`, `*.br` und `*.pl` sperren ganze Länder, auch für Mail auf Port 25.
  Vorschlag: `scan` nur als eigenes Label oder mit Trennzeichen, Ländersperren pro Port.
- **Doppelte Muster:** `telnetropczyce.pl` steckt in `*.pl`, `swe1.tohou.io` in `tohou.io`.
- **K6 Neue Muster greifen verzögert [Test]:** Nach einem Neustart gelten gespeicherte ACPT-Entscheidungen bis zu 24 h weiter.
  Vorschlag: Prüfsumme der Blockliste mitspeichern und bei Abweichung `cache` und `dns_cache` neu bewerten.
- **Vorwärtsprüfung (FCrDNS):** Für Port 25 zusätzlich prüfen, ob der PTR-Name wieder auf die Quell-IP zeigt.
  Zuerst nur protokollieren.
- **Listen ohne Neustart laden:** SIGHUP oder Prüfung der Änderungszeit für Blockliste und Whitelists.
