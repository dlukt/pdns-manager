# PDNS Manager – Bestandsaufnahme und Plan bis 1.0

Stand 26. Dezember 2026. Grundlage ist [GitHub-`master` bei `d7e56b6`](https://github.com/dlukt/pdns-manager/commit/d7e56b6ed258174e2cf5c151549d827436571d9e). Der Plan berücksichtigt die Entwicklungsumgebung und die überarbeitete PowerDNS-Konfiguration. Zum Zeitpunkt der Bestandsaufnahme gab es auf GitHub zwei geschlossene Issues. [Issues](https://github.com/dlukt/pdns-manager/issues)

## Vorgeschlagenes Ziel für 1.0

PDNS Manager lässt sich als interne Webanwendung für ein kleines DNS-Team betreiben. Ein Administrator richtet die Anwendung und die Benutzer ein. Operatoren finden Zonen und pflegen DNS-Einträge. DNS-Änderungen sind nachvollziehbar. Die Referenzinstallation besteht aus einer App-Instanz hinter einem HTTPS-Reverse-Proxy, PostgreSQL, SMTP und einem konfigurierten PowerDNS-Authoritative-Endpunkt. PowerDNS 5.1 mit PostgreSQL-Backend und Native-Zonen bilden den verbindlichen Testumfang.

Für 1.0 vorgesehen sind die Rollen Admin und Operator mit Zugriff auf denselben Zonenbestand. Admins verwalten Benutzer, Verbindungseinstellungen und Zonen. Operatoren suchen und pflegen Records. Die Unterstützung von Primary- und Secondary-Zonen ist eine Freigabeentscheidung in M2. Mandantentrennung, Zonenrechte, mehrere unabhängige PowerDNS-Endpunkte, DNSSEC-Verwaltung und Zonenimport sind mögliche Erweiterungen nach 1.0.

## Was heute funktioniert

| Bereich | Implementierter Stand | Offene Arbeit |
|---|---|---|
| Konten und Profil | Registrierung, E-Mail-Bestätigung, Login, Logout und Passwort-Reset. Im Profil lassen sich Name, Passwort und E-Mail ändern. | Admin-Einrichtung und Benutzerverwaltung, Rollen, abgesicherte Sitzungen und vollständige Mailabläufe. Das Löschen eines Kontos gibt es bisher als Service-Methode. [Auth-Service](https://github.com/dlukt/pdns-manager/blob/d7e56b6/auth/auth.go) · [Routen](https://github.com/dlukt/pdns-manager/blob/d7e56b6/web/web.go#L157) |
| PowerDNS-Verbindung | Startkonfiguration über Flags und Umgebung. Die UI speichert URL und Key gemeinsam in PostgreSQL und aktiviert die Verbindung zur Laufzeit. Gespeicherte Werte haben beim nächsten Start Vorrang. | Zugriff auf Einstellungen begrenzen, Secret-Verwaltung festlegen, Verbindung sicher prüfen und Fehler verständlich melden. [Start](https://github.com/dlukt/pdns-manager/blob/d7e56b6/cmd/start.go#L33) · [Einstellungen](https://github.com/dlukt/pdns-manager/blob/d7e56b6/web/web.go#L1495) |
| Zonen und Suche | Server auswählen, Zonen auflisten, anlegen und löschen. Die Suche fragt einen ausgewählten Server ab. | Native-Zonen vollständig anlegen, angebotene Zonentypen prüfen, Teilsuche verständlich machen und Treffer zur Zone verlinken. Umfangreiche Änderungen an bestehenden Zoneneinstellungen sind bisher ohne UI. [Zonenanlage](https://github.com/dlukt/pdns-manager/blob/d7e56b6/web/web.go#L1184) · [Suche](https://github.com/dlukt/pdns-manager/blob/d7e56b6/web/web.go#L482) |
| Records | RRsets anzeigen. Records hinzufügen, ändern und einzeln oder als komplettes RRset löschen. TTL und grundlegende typabhängige Validierung sind vorhanden. | Änderungen am Set zuverlässig zusammenführen, TTL bei Einzeländerungen bewahren, Namen und Werte robuster validieren und SOA/Apex-NS schützen. [Record-Handler](https://github.com/dlukt/pdns-manager/blob/d7e56b6/web/web.go#L634) |
| Entwicklung und Betrieb | Go-Binary mit eingebetteten Templates und CSS. README, Makefile und Dev-Compose für PostgreSQL, PowerDNS und Mailpit. Tests für HTTP-Client, Handler und Profil. | CI, automatisierte Integrationstests, versionierte App-Migrationen, Produktionspaket und dokumentierte Updates samt Wiederherstellung. [README](https://github.com/dlukt/pdns-manager/blob/d7e56b6/README.md) · [Dev-Compose](https://github.com/dlukt/pdns-manager/blob/d7e56b6/docker-compose.dev.yml) · [Installationsfrage #31](https://github.com/dlukt/pdns-manager/issues/31) |

### Verifiziert am Upstream-Stand

- Go-Build, `go vet ./...`, Tests mit Coverage, `go test -race -count=1 ./...` und die Compose-Syntaxprüfung liefen erfolgreich. Die paketbezogene Statement-Abdeckung lag bei 55,3 % für `pdns` und 42,2 % für `web`. `npm ci` und der CSS-Build liefen in der Prüfkopie erfolgreich. Der Neubau änderte das eingecheckte Stylesheet.
- Ein isolierter Test mit PowerDNS 5.1.8 (`gpgsql`) und PostgreSQL 18.7 bestätigte Registrierung, manuelle Mailbestätigung und Passwort-Reset über den Log-Mailer, Login, sofort wirksame Servereinstellungen, Anlage und Löschung einer Native-Zone sowie Record-Anlage, -Änderung und -Löschung. Die A-Record-Änderungen wurden auch per `dig` geprüft. SMTP/Mailpit, Browser-Oberfläche und Primary-/Secondary-Transfers waren außerhalb dieses Tests.
- PowerDNS wies die Zonenanlage mit `unnormalized.test` ab. Beim Anlegen von `audit.test.` wurde der SOA erzeugt. Der Apex-NS fehlte. Die UI-Suche fand die angelegten A-Records mit `*web*`. Die Anfragen mit `web` und `web.audit.test.` lieferten im getesteten Setup keine Treffer. [PowerDNS-Zonen-API](https://doc.powerdns.com/authoritative/http-api/zone.html) · [PowerDNS-Such-API](https://doc.powerdns.com/authoritative/http-api/search.html)
- `govulncheck ./...` meldete auf dem Upstream-Stand einen Treffer für `golang.org/x/text@v0.40.0`. Der Bericht nennt `v0.41.0` als erste korrigierte Version. [GO-2026-6629](https://pkg.go.dev/vuln/GO-2026-6629)

## Meilensteine und Tasks

M1 und M2 bilden die Grundlage für den gemeinsamen Systemtest in M3. M4 setzt die Abnahme von M1 bis M3 voraus. Die IDs sind als Referenzen für einzelne Issues gedacht.

### M1 · Zugriff, Konten und Secrets absichern

Die aktuelle Middleware prüft auf DNS- und Einstellungsrouten nur die Sitzung. Eine öffentliche Registrierung kann nach Bestätigung dieselben DNS- und Einstellungsfunktionen nutzen wie ein bestehender Benutzer. Das Einstellungsformular gibt den gespeicherten Key im HTML aus. [Login-Middleware](https://github.com/dlukt/pdns-manager/blob/d7e56b6/web/web.go#L190) · [Serverformular](https://github.com/dlukt/pdns-manager/blob/d7e56b6/web/templates/settings/server.html#L15)

- [ ] **M1-01 · Admin-Bootstrap und Rollen.** Beim Erststart einen Admin per CLI einrichten. Admins können Operatoren einladen und deaktivieren. Öffentliche Registrierung standardmäßig schließen. Rollen auf jeder geschützten Route prüfen. Bestehende Konten beim Upgrade ohne automatische Admin-Rechte übernehmen.
- [ ] **M1-02 · PowerDNS-Konfiguration und Secret.** Nur Admins ändern freigegebene Endpunkte. API-Key im UI nur zur Eingabe, beim Lesen lediglich den Konfigurationsstatus anzeigen. Quelle und Priorität der Secrets festlegen, Legacy-Key migrieren und Rotation dokumentieren. Ungültige URL oder fehlgeschlagene Verbindung lassen die wirksame Konfiguration bestehen. Änderungen an URL und Key bleiben zusammen konsistent. Die Betriebsgrenzen für interne Ziele und Redirects testen.
- [ ] **M1-03 · Sitzungen und Formulare.** Ablauf und Widerruf von Sitzungen, sichere Cookie-Attribute unter HTTPS, POST-Logout und CSRF-Schutz für browserbasierte Änderungen. Nach Deaktivierung und Passwort-Reset werden vorhandene Sitzungen ungültig.
- [ ] **M1-04 · Kontomails und Wiederherstellung.** Klickbare Links aus einer konfigurierten öffentlichen Basis-URL erzeugen. Abgelaufene oder eingelöste Tokens ablehnen, Bestätigung erneut versenden können und Mailfehler wiederholbar behandeln. Einheitliche Passwortregeln, Rate Limits für Login und Reset sowie neutrale Antworten beim Reset einführen. E-Mail-Wechsel erst nach Bestätigung wirksam machen.
- [ ] **M1-05 · Go-Abhängigkeiten aktualisieren.** Den gemeldeten Befund beheben, Versionsanforderungen der Go-Toolchain mitziehen und Tests sowie `govulncheck` wiederholen.

**Abnahme.** Ein Operator kann DNS-Records pflegen. Direkte Aufrufe von Admin-Routen werden abgewiesen. Ein neuer Admin lässt sich reproduzierbar einrichten. Einstellungen liefern keinen Key aus. Sitzungsablauf, Sperrung, CSRF, Bestätigung und Reset sind getestet.

### M2 · DNS-Kernabläufe zuverlässig machen

- [ ] **M2-01 · Zonenanlage und Zonentypen.** Namen kanonisieren und verständlich validieren. Beim Anlegen von Native-Zonen Nameserver erfassen oder aus einer dokumentierten Vorgabe übernehmen. SOA und Apex-NS per API und DNS nachweisen. Primary/Secondary nur dann für 1.0 freigeben, wenn Einrichtung und Transfer im Ziel-Stack getestet sind. Die UI reflektiert den freigegebenen Umfang. [Zonen-API](https://doc.powerdns.com/authoritative/http-api/zone.html)
- [ ] **M2-02 · RRset-Operationen und Validierung.** Apex, Wildcards, FQDNs, Namen außerhalb der Zone und Reverse-Zonen abdecken. TTL als Eigenschaft des Sets behandeln, vorhandene TTL beim Hinzufügen bewahren, doppelte Werte unabhängig von der Reihenfolge erkennen und die an PowerDNS gesendeten JSON-Daten pro Operation prüfen. SOA und letzten Apex-NS gegen versehentliches Löschen absichern. Kernfälle für A, AAAA, CNAME, MX, TXT, NS, PTR und SRV mit echtem PowerDNS testen. [RRset-API](https://doc.powerdns.com/authoritative/http-api/zone.html#rrset)
- [ ] **M2-03 · Gleichzeitige Änderungen.** Schreibzugriffe innerhalb der App je Zone koordinieren. Veraltete Formulare erkennen und einen Konflikt anzeigen, bevor ein neuerer Stand überschrieben wird. Zwei parallele App-Eingriffe testen und das Verhalten bei direkten Änderungen außerhalb der App dokumentieren.
- [ ] **M2-04 · Suche und Navigation.** Normale Eingaben als Teilsuche behandeln, bewusste Wildcard-Syntax erhalten, ein Ergebnislimit setzen und Treffer über die API-Zonen-ID verlinken. Bei API-Fehlern eine verständliche Meldung zeigen. [Such-API](https://doc.powerdns.com/authoritative/http-api/search.html)
- [ ] **M2-05 · Audit und Löschabläufe.** DNS- und Konfigurationsänderungen mit Zeit, Benutzer, Ziel, Aktion und Ergebnis protokollieren. Secrets auslassen. Zonen- und RRset-Löschungen im UI eindeutig bestätigen. API-Fehler und Timeout-Fälle in Tests abdecken.

**Abnahme.** Eine Native-Zone lässt sich über die UI vollständig einrichten. Records lassen sich finden und pflegen. `dig` bestätigt die erwarteten Antworten. Gleichzeitige Änderungen über die App verlieren keine stillen Updates und eine Löschung ist im Audit nachvollziehbar.

### M3 · Reproduzierbaren Build und Systemtest einrichten

- [ ] **M3-01 · CI und Assets.** Eine Node-Paketverwaltung und ihr Lockfile für den Build festlegen. Go- und Node-Versionen dokumentieren. Build, CSS-Erzeugung, `go test -race`, `go vet` und Schwachstellenscan in CI laufen lassen. CI baut das tatsächlich veröffentlichte Artefakt.
- [ ] **M3-02 · Ende-zu-Ende-Tests.** Den vorhandenen Dev-Stack als Referenz nutzen. Über echte Routen mit PostgreSQL, PowerDNS und Mailpit Bootstrap, Rollen, Mail-Links, Einstellungen inklusive Neustart, Suche und DNS-Schreibpfade testen. Externe DNS-Abfrage mit `dig` und mindestens einen Browser-Smoke-Test für die wichtigsten Formulare aufnehmen.
- [ ] **M3-03 · App-Migrationen, Backup und Restore.** Versionierte Migrationen mit dokumentiertem Ablauf für frische und vorhandene Installationen einführen. Sicherung von App-Datenbank und PowerDNS-Daten sowie Wiederherstellung und Rückweg bei fehlgeschlagenem Upgrade im Testsystem erproben.

**Abnahme.** Ein frischer Checkout baut reproduzierbar. Die CI prüft die unterstützten Dienste und der getestete Upgrade-Pfad erhält Benutzer, Einstellungen und DNS-Daten.

### M4 · Betriebsfertige 1.0 ausliefern

- [ ] **M4-01 · Installation und Betrieb.** Ein versioniertes OCI-Image und ein minimales Produktionsbeispiel liefern. Konfigurierbare Bind-Adresse, Health/Readiness, HTTP-Zeitlimits, sauberes Herunterfahren und verständliche Logs bereitstellen. HTTPS-Proxy, SMTP, Netzwerkzugriff auf PowerDNS, Secret-Quelle, Updates und Restore in der Betriebsanleitung beschreiben.
- [ ] **M4-02 · Release-Kandidat und Freigabe.** Die Betriebsanleitung auf einer frischen Staging-Installation mit Testzonen ausführen. Bootstrap, Wiederanlauf, Rollen, DNS-Arbeitsabläufe und Wiederherstellung abnehmen. Danach `v1.0.0` mit Image, Release Notes, unterstützten Versionen und Installationsanleitung veröffentlichen.

**Abnahme.** Eine zweite Person kann das veröffentlichte Paket mit der Anleitung installieren, eine Testzone anlegen und pflegen, es aktualisieren und die Daten aus einer Sicherung wiederherstellen.
