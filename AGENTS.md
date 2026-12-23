# AGENTS.md – NFQfilter

Einstieg für KI-Agenten und Entwickler. Details stehen in `agents/`; lies nur die Datei zu deinem Thema.
Stand der Analyse: Version 13.6, Commit `63628d6`, 2026-12-23.

## Was das Projekt ist

Python-Prozess auf UniFi-Gateways (UCG-Ultra, UXG-Lite, Debian 12). Er bekommt neue TCP-SYNs zu einem NAS
über NFQUEUE 0, bewertet die Quell-IP und setzt ACCEPT oder DROP. Nur Standardbibliothek plus
`libnetfilter_queue.so.1`, `iptables`/`ip6tables`, optional `ipset` und `tc`.

## Unterdateien

| Datei | Lesen bei Arbeit an |
|---|---|
| [agents/architektur.md](agents/architektur.md) | Paketfluss, Threads, Entscheidungsreihenfolge, `nfqfilter.py`, `packet.py`, `cache.py` |
| [agents/netfilter-kernel.md](agents/netfilter-kernel.md) | `firewall_rules.py`, `kernel_ip32.py`, `tc_subnet24.py` |
| [agents/dns-ptr.md](agents/dns-ptr.md) | `dns_worker.py`, `ptr_blocklist.py`, `blocked_ptr.txt` |
| [agents/erkennung-sperren.md](agents/erkennung-sperren.md) | `single_ip_filter.py`, `ip_flood.py`, /24-Tracker, Helper, AbuseIPDB, Whitelist |
| [agents/persistenz-logging.md](agents/persistenz-logging.md) | `state_worker.py`, `logger.py`, `cache_state.json` |
| [agents/tests.md](agents/tests.md) | Offline-Tests und Testnetz mit echtem NFQUEUE |
| [agents/betrieb-release.md](agents/betrieb-release.md) | Installation, Konfiguration, Versionierung, Veröffentlichung |
| [agents/optimierungsplan.md](agents/optimierungsplan.md) | Bewertung, priorisierter Plan, alle Befund-IDs |

## Verbindliche Regeln

1. **Filterlogik nicht ohne ausdrückliche Zustimmung des Eigentümers ändern** (siehe `PROJECT_STATUS.md`).
   Dazu zählen Schwellen, Reihenfolge, TTLs und Fail-open/Fail-closed-Verhalten.
2. **Jedes Paket braucht genau ein Verdict**, auch in jedem Fehlerpfad. Ohne Verdict bleibt es in der Kernel-Queue.
3. **Im Paket-Callback nicht blockieren:** kein DNS, kein HTTP, kein `subprocess`, kein `fsync`.
4. **Nur eigene Regeln anfassen:** Kommentar `NFQfilter`, eigene ipsets, eigener tc-Prioritätsbereich. UniFi-Ketten nie ändern.
5. **Listener vor Regeln öffnen, Regeln vor Listener entfernen.**
6. **IPv4 und IPv6 immer beide betrachten.** Entscheidungs-Caches: /32 und /64. Einzel-IP-Zustände: /32 und /128.
7. **Keine Fremdpakete einführen**, solange der Eigentümer nicht zustimmt. Python 3.11 (Debian 12) muss reichen.
8. **Das Repository ist öffentlich.** Keine Schlüssel, echten Adressen, Benutzernamen, Logs, Screenshots oder
   ungefixten Schwachstellen committen, auch nicht vorübergehend: Die Historie bleibt lesbar.
9. README und `CHANGELOG.md` zusammen mit dem Verhalten ändern.

## Schnellprüfung

```sh
cd nfqfilter_13.6
python3 -m py_compile *.py
python3 -m pyflakes *.py      # falls installiert
```

Das prüft nur Syntax. Verhalten prüfst du nach [agents/tests.md](agents/tests.md).

## Kennzeichnung der Befunde

- **[Test]** im Testnetz oder offline mit dem Originalcode nachgestellt
- **[Code]** aus dem Code abgeleitet, nicht nachgestellt

Kein Befund wurde auf einem UniFi-Gerät geprüft.
