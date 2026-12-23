# Tests

Das Repository enthält keine Tests. Die Befunde wurden mit den beiden folgenden Wegen nachgestellt.

## Offline (ohne Root)

`libnetfilter_queue1` muss installiert sein, weil `nfqfilter.py` die Bibliothek beim Import lädt.

1. Programm- und Datenverzeichnis nach `/tmp` kopieren, `DATA_DIR` in der Kopie anpassen, `ABUSEIPDB_ENABLE = False`.
2. `nfqfilter` importieren und `lib.nfq_get_msg_packet_hdr`, `lib.nfq_get_payload` und `lib.nfq_set_verdict`
   durch Python-Funktionen ersetzen.
3. Selbst gebaute IPv4-/IPv6-Pakete an `packet_callback` geben und Verdicts prüfen.

`SingleIPFilter`-Methoden nehmen `now` als Parameter, Zeitabläufe brauchen dort kein Warten.

## Testnetz (Root, Linux mit NFQUEUE)

Drei Network-Namespaces: `wan` (Clients und Schein-Resolver), `gw` (Filter, `eth1` und `br0`), `nas` (Dienste und Helper).
DNAT auf `gw` leitet Port 25 und 5001 weiter. Damit laufen echte iptables-Regeln und die echte Queue.
AbuseIPDB und öffentliche Resolver bleiben aus.

Geprüft wurde IPv4 komplett. IPv6 nur offline und auf Annahme der ip6tables-Regel, weil dem Container IPv6-Routing fehlte.

## Verbesserungsvorschläge

Zuerst `pytest`-Tests für diese Fälle anlegen:

- Parser: IPv4 mit Optionen, IPv6, zu kurze Pakete
- Entscheidungskette: je ein Fall pro Log-Grund, genau ein Verdict pro Paket
- `SingleIPFilter`: jede Schwelle, SYN-Wiederholungen (K4), Zustandswechsel, veraltete `generation`
- /24-Fenster (K7), DNS-Ausfall nach gutem Gesundheitstest (K3), Neustart mit geänderter Blockliste (K6)
- `PTRBlocklist`: gewollte und ungewollte Treffer (K8)
- `FirewallRuleManager`: über den vorhandenen Parameter `runner`, ohne echtes iptables
- StateWorker: Speichern und Laden, Version 1, defekte Datei

Danach:

- GitHub Actions mit Python 3.11: `py_compile`, `ruff`, `pytest`
- Testnetz als Skript unter `tests/lab/`, lokal ausführbar
- Checkliste für den Live-Test auf dem Gateway: Start, Provisionierung, Neustart, Beenden unter Last
