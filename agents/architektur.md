# Architektur

## Paketfluss

```
WAN → DNAT → mangle/POSTROUTING (NFQUEUE 0, --queue-bypass) → packet_callback
                                                                │
   Whitelist → Helper-Listen → /24 → IP-Flood → Einzel-IP-Sperre → Haupt-Cache
                                                                │ Miss
                                      DNSWorker → AbuseIPDBWorker → _finalize_packet → Verdict
```

## Threads

| Thread | Aufgabe | Setzt Verdicts |
|---|---|---|
| Hauptthread | `recv` und `packet_callback` | ja |
| DNS-Worker (`DNS_WORKERS`) | PTR, Gesundheitstest | ja, über `_after_dns` |
| AbuseIPDB-Worker (`ABUSEIPDB_WORKERS`) | HTTP-Abfrage | ja, über `_after_api` |
| Helper-Worker (1) | Scrambler-Abfrage per TCP | nein |
| StateWorker | Sicherung nach `cache_state.json` | nein |
| tc24 / IP32 (optional) | Kernel-Sperren | nein |

## Zustände

- `cache`: endgültige Entscheidungen. Ein AbuseIPDB-DROP steht hier bewusst nicht, weil er portabhängig ist.
- `dns_cache`, `api_cache`: Zwischenergebnisse. `api_cache` enthält den Rohscore, nie eine portbezogene Entscheidung.
- `single_ip_filter.records`: `NORMAL → CHECKING → WHITE | BLACK | BLOCK | ERROR`. `generation` verwirft veraltete Antworten.

## Stolperfallen

- Module lesen `config` beim Import. `nfqfilter.py` muss `config` deshalb vor allen Projektmodulen registrieren.
- `DATA_DIR` ist in `nfqfilter.py` fest eingetragen. Für Tests eine Kopie anpassen, nicht das Original.
- `packet["dst_port"]` ist der Port **nach** DNAT, `NFQ_PORTS` bei IPv4 der Port **vor** DNAT (Befund K11).
- Eine Exception im ctypes-Callback beendet das Programm nicht. Python gibt sie nur aus, und das Verdict fehlt.

## Verbesserungsvorschläge

- **K2 Beenden unter Last [Test]:** `_stop_signal` löst `KeyboardInterrupt` aus. Trifft das Signal den Callback,
  verschluckt ctypes die Exception, und der Prozess läuft weiter. In zwei Kontrollläufen unter Dauerlast lief er
  4 s nach SIGTERM noch, ohne Last endete er nach etwa 1,4 s.
  Vorschlag: Signalhandler setzt nur ein Flag und weckt die Schleife (`signal.set_wakeup_fd` mit `select`).
- **Schutzhülle um den Callback [Code]:** `try/except` um den gesamten Inhalt. Im Fehlerfall ein definiertes Verdict
  setzen und den Fehler protokollieren.
- **K16 Reihenfolge beim Schließen [Code]:** DNS- und API-Worker sind Daemon-Threads ohne Stop. Sie können
  `nfq_set_verdict` nach `nfq_destroy_queue` aufrufen. Vorschlag: Worker stoppen, dann Queue schließen.
- **K17 Fehler in der Empfangsschleife [Code]:** `recv` ≤ 0 wird ohne Prüfung von `errno` wiederholt. Ein dauerhafter
  Fehler ergibt eine Endlosschleife mit voller CPU-Last. `EINTR` und `ENOBUFS` fortsetzen, sonst beenden.
- **K13 Lastspitzen [Test]:** Sehr schnelle SYN-Folgen überlaufen den Netlink-Empfangspuffer. `nfnl_rcvbufsiz` erhöhen,
  Kopierlänge von 65535 auf etwa 256 Byte senken, `nfq_set_queue_maxlen` bewusst wählen und
  `/proc/net/netfilter/nfnetlink_queue` überwachen.
- **Aufteilung von `nfqfilter.py`:** ctypes-Bindung, /24-Tracker und Entscheidungskette in eigene Module legen.
  Erst danach lässt sich die Kette ohne Bibliothek testen.
- **K12 Toter Code [Test]:** `filter.py` wird nirgends importiert und scheitert mit `KeyError('version')`.
  `nfqfilter_13.6/config.py` importiert das nicht vorhandene Paket `data`. Ebenfalls ungenutzt: `_dns_single_decision`
  und der Pfad `on_decision` in `dns_worker.py`. Entfernen.
