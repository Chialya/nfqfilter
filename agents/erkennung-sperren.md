# Erkennung und Sperren

## Übersicht

| Stufe | Auslöser | Wirkung |
|---|---|---|
| Whitelist | Eintrag in `whitelist_ipv*.txt` | immer ACCEPT |
| /24-Tracker | `SUBNET24_THRESHOLD` verschiedene IPs | /24 für 1 h gesperrt, nur auf `SUBNET24_PORTS` |
| IP-Flood | viele Quellports in 60 s | IP für 15 min gesperrt |
| Einzel-IP | 10 SYN/60 s, 20 SYN/300 s oder 5 gleiche SYN über ≥ 60 s | DROP-Quelle: Sperre. ACCEPT-Quelle: Helper-Abfrage |
| AbuseIPDB | Score ≥ Grenzwert des Ports | DROP nur auf diesem Port |

Jeder weitere SYN verlängert eine aktive Sperre wieder auf die volle Dauer.

## Regeln

- `observe()` erst aufrufen, wenn die reguläre Entscheidung feststeht.
- Den AbuseIPDB-Rohscore cachen, nie die Entscheidung.
- Ein Transportfehler des Helpers ist `ERROR`, niemals `UNKNOWN`.
- SYN-Quelladressen sind fälschbar. Sperren immer zeitlich begrenzen.

## Verbesserungsvorschläge

- **K4 Eine einzige Verbindung reicht für eine Sperre [Test]:** Wird ein SYN verworfen, wiederholt ihn der Client.
  Aktuelle Linux-Kernel (ab 6.5) senden so 10 SYNs in 35 s, ältere 7 in 63 s. Beides erreicht eine Schwelle.
  Die Folge ist eine Einzel-IP-Sperre für **alle** Ports. So wird aus einem AbuseIPDB-DROP nur für Port 5001 auch eine
  Sperre für Port 25. Das widerspricht README Abschnitt 5.1.
  Vorschlag: Wiederholungen mit gleichem Quellport innerhalb von etwa 130 s nur einmal zählen und Sperren pro Port führen.
- **K5 Helper-Listen sind wirkungslos [Test]:** `HelperClient` läuft mit `record_result=False`. Deshalb bleiben `trusted_ips`
  und `bad_ips` leer, die Schritte 3 und 4 der README greifen nie, und Log-Grund `H` erscheint nie. Die Ergebnisse stecken
  stattdessen in `SingleIPFilter`. Folge: `tc_subnet24._safe_to_drop` schützt freigegebene IPs nicht.
  Vorschlag: Listen entfernen und tc24 den Zustand `WHITE` abfragen lassen. Das ist eine Entscheidung über Filterlogik.
- **K7 /24-Fenster [Test]:** Jede neue IP verlängert das Fenster. Zehn IPs im Abstand von 55 s lösten nach 495 s eine
  Sperre aus, obwohl `SUBNET24_WINDOW` 60 s beträgt. Vorschlag: Zeitstempel pro IP speichern und alte entfernen.
- **K15 Portlisten passen nicht zusammen [Code]:** `SUBNET24_PORTS` enthält 443, `NFQ_PORTS` nicht. Port 443 wird nie geprüft.
  Port 25 hat keine /24-Erkennung. Beim Start alle Portlisten gegen `NFQ_PORTS` prüfen und Abweichungen melden.
- **K14 AbuseIPDB-Vorlage [Code]:** `ABUSEIPDB_ENABLE = True` mit Schlüssel `"xxx"` erzeugt bei jeder neuen IP eine
  Fehlabfrage und verzögert den Verbindungsaufbau. Vorlage auf `False` setzen, Platzhalter und HTTP 401 klar melden.
- **AbuseIPDB-Kontingent:** Tageslimit des eigenen Tarifs in der [API-Dokumentation](https://docs.abuseipdb.com/) prüfen,
  Verbrauch protokollieren und vor dem Limit bremsen.
- **Helper:** Antwort nur bis Zeilenende oder Verbindungsende lesen statt mit einem einzelnen `recv(64)`.
- **Gemeinsame Basis:** /24, IP-Flood und Einzel-IP nutzen drei eigene Zeitfenster-Umsetzungen. Eine getestete Klasse
  mit fester Obergrenze genügt.
