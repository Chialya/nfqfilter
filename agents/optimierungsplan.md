# Bewertung und Optimierungsplan

## Bewertung

**Gut**

- Klare Trennung von Programm und Daten, sinnvolle Module, nur Standardbibliothek
- DNS und HTTP laufen außerhalb des Callbacks, gleiche Anfragen werden gebündelt
- Vorsichtiger Umgang mit fremden Firewallregeln, sauberes Aufräumen
- Atomare Sicherung, Sperren überstehen einen Neustart
- Ungewöhnlich ausführliche README

**Schwach**

- Keine Tests, obwohl die Logik viele Zeit- und Zustandsfälle hat
- Kein Schutz gegen Regelverlust, kein Dienst, keine Ausfallmeldung: Der Filter kann unbemerkt wirkungslos sein
- Mehrere Regeln verhalten sich anders als beschrieben (K4, K5, K7)
- Reste früherer Versionen: toter Code, drei überlappende Zähler, veraltete Versionsköpfe

**Fazit:** Solide Grundlage für den privaten Einsatz. Für ein öffentliches Release fehlen vor allem Ausfallsicherheit und Tests.

## Phase 1 – Zuverlässig laufen

| ID | Aufgabe | Ändert Filterlogik |
|---|---|---|
| K1 | Regelwächter für die NFQUEUE-Regeln | nein |
| K2 | Beenden unter Last | nein |
| K3 | DNS-Ausfall darf neue Quellen nicht 24 h sperren | **ja** |
| K4 | SYN-Wiederholungen nicht als Angriff zählen, Sperren pro Port | **ja** |
| K9 | Log-Rotation | nein |
| – | systemd-Dienst mit Neustart und Ausfallmeldung | nein |
| – | Private Sicherheitsbefunde beheben (liegen beim Eigentümer) | teils |

Zu jeder Korrektur gehört ein Test, der vorher fehlschlägt.

## Phase 2 – Verhalten und Beschreibung angleichen

| ID | Aufgabe | Ändert Filterlogik |
|---|---|---|
| K5 | Helper-Listen entfernen oder wieder anschließen | **ja** |
| K6 | Blocklisten-Änderung verwirft alte Entscheidungen | nein |
| K7 | Echtes gleitendes /24-Fenster | **ja** |
| K8 | PTR-Muster schärfen | **ja** |
| K11 | Port-Tabelle extern/intern | nein |
| K14, K15 | Vorlage und Prüfung der Konfiguration | nein |
| – | Testsammlung und GitHub Actions | nein |

## Phase 3 – Aufräumen und beschleunigen

| ID | Aufgabe |
|---|---|
| K10 | Zustand nur bei Änderung schreiben, `json.dumps` |
| K12 | Toten Code entfernen, `nfqfilter.py` aufteilen |
| K13 | Empfangspuffer und Kopierlänge anpassen |
| K16, K17 | Worker sauber stoppen, Empfangsfehler behandeln |
| – | Log-Thread, Log-Stufen, Kennzahlen |
| – | Verzeichnis ohne Versionsnummer, Release mit Tag |

## Phase 4 – Optional

- FCrDNS für Port 25, zuerst nur protokollierend
- nftables-Sets statt ipset und tc
- Listen ohne Neustart laden

## Offene Entscheidungen des Eigentümers

1. K4: Soll eine Einzel-IP-Sperre alle Ports oder nur den auffälligen Port treffen?
2. K5: Helper-Listen entfernen oder wieder nutzen?
3. K8: Sollen `*.jp`, `*.br` und `*.pl` auch für Mail auf Port 25 gelten?
4. IPv4 ohne PTR wird verworfen. Soll das auf Port 5001 so bleiben, falls Mobilfunkzugänge ohne PTR vorkommen?
