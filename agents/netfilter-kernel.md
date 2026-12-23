# Netfilter und Kernel-Sperren

## Zuständigkeit

- `firewall_rules.py`: je Port und Adressfamilie eine NFQUEUE-Regel in `mangle/POSTROUTING`
- `kernel_ip32.py`: optional, ipset plus DROP-Regel in `mangle/PREROUTING`
- `tc_subnet24.py`: optional, tc-Ingress-Filter für /24-Netze

## Regeln

- `iptables` immer mit `-w` aufrufen. Eigene Regeln am Kommentar `NFQfilter` erkennen.
- `--queue-bypass` bleibt: Ohne laufenden Prozess fließt der Verkehr ungefiltert, statt zu stehen.
- Vor dem Löschen einer tc-Regel immer `_identifies_rule` prüfen.
- Kernel-Zähler vor dem Ablauf einer Sperre auslesen, sonst endet sie trotz Treffern.

## Geprüft [Test]

- Regeln werden installiert und beim Beenden vollständig entfernt.
- IP32: Regel wird angelegt, gesperrte Quelle landet im Set, weitere SYNs zählen im Kernel und erreichen Python nicht mehr.
- tc24: Filter ließ sich im Container nicht anlegen (Kernelmodul fehlt). Der Rückfall auf NFQUEUE funktionierte.
  Die tc-Sperre selbst ist **ungeprüft**.

## Verbesserungsvorschläge

- **K1 Regelwächter [Test]:** Werden die NFQUEUE-Regeln extern gelöscht, etwa durch UniFi-Provisionierung, stellt nichts
  sie wieder her. Im Test fehlten sie nach 65 s weiter, eine gesperrte Quelle kam durch, und kein Log meldete das.
  Vorschlag: alle 10–30 s mit `iptables -C` prüfen, fehlende Regeln neu setzen und melden. `kernel_ip32._ensure_rules`
  macht das bereits und taugt als Vorlage. Den ipset-Ausschluss mitprüfen.
- **Regeln unterbrechungsfrei ersetzen [Code]:** Beim Start wird erst gelöscht, dann neu angelegt. Vorschlag:
  `iptables-restore --noflush` in einem Schritt.
- **Zeitlimit [Code]:** `FirewallRuleManager._run` hat kein `timeout`. Ein hängendes `iptables` blockiert Start und Stop.
- **K11 Interner und externer Port [Code]:** IP32 und tc24 sehen den Port vor DNAT, die Python-Prüfungen den Port danach.
  Bei Weiterleitungen wie 8443 → 5001 passen `SINGLE_IP_PORTS` und `SUBNET24_PORTS` nur zu einer der beiden Seiten.
  Vorschlag: eine Port-Tabelle `{extern: intern}`, aus der alle Regeln abgeleitet werden.
- **IP32 nach Fehler [Code]:** Ein einzelner Laufzeitfehler schaltet die Kernel-Sperren bis zum Neustart ab.
  Vorschlag: mit Wartezeit neu versuchen.
- **PPPoE [Code]:** Bei PPPoE liegt der IP-Verkehr auf `ppp0`. `TC24_INTERFACE` und `IP32_KERNEL_INTERFACE` dann anpassen.
- **nftables langfristig:** Ein eigenes `table inet nfqfilter` mit Timeout-Sets könnte IP32 und tc24 ersetzen.
  Vorher auf dem Gerät prüfen, ob `nft` verfügbar ist.
