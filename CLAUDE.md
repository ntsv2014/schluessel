# Schlüssel

- Öffentliches Repo: nie Schlüssel, Geräte-Kennungen oder andere Daten der Familie einchecken.
- Daten: `einkaufsliste-daten/zugang.json`. `geraete[<einkauf.device>]` = {p, h, typ, name, seit, apps:{app:Tag}, gesperrt}, `sperre[Name]` = {am, h:[Token-Hashes]}, `keys[<Token-Hash>]` = verschlüsselter GitHub-Schlüssel, `fs` = verschlüsselter Familienschlüssel (Tickets), `kk` = verschlüsselter Kalender-Schlüssel (School Desk), `fuer` = `admin`|`alle` (wessen Nutzung erfasst wird).
- Tresor: zufälliger Schlüssel, in `tresor` verschlüsselt mit einem Schlüssel aus dem GitHub-Schlüssel des Administrators. Erneuert der Administrator seinen Schlüssel über die App, wird nur `tresor` neu verpackt.
- `wache.js` wird von Einkaufsliste, To-do, Tickets, Musterdepot, School Desk (Repo `klassenarbeiten`) und Nebenkosten direkt von `/schluessel/wache.js` geladen: Änderungen wirken sofort in allen Apps. Fehler dürfen dort nie eine App stören. Nur der Tag der Nutzung wird erfasst, keine Uhrzeit.
- Sperren in den Apps ist keine sichere Sperre (alle Familien-Schlüssel dürfen `zugang.json` schreiben). Sicher ist nur der Widerruf bei GitHub (`POST /credentials/revoke`, ohne Anmeldung, nicht umkehrbar).
- `abmelden()` löscht auf gesperrten Geräten Zugänge und Familienschlüssel, nicht die verschlüsselten Tickets.
- Einkaufsliste und To-do binden den Schlüssel eines Mitglieds an ein Gerät; `localStorage` `zugang.ok` (Token-Hash) lässt eingerichtete weitere Geräte zu.
- Einrichtungs-Link `#ein=`: {n, t, a, f, k} als base64url. Steht nur hinter dem #, sofort aus der Adresse entfernen.
- Nebenkosten: Mieter haben eigene Schlüssel (`nk.cfg` mit `rolle:"mieter"`). `Wache.mieter()` schützt sie: nie erfassen, nie abmelden, `nk.cfg` nie überschreiben.
- `localStorage`, IndexedDB und Caches gehören allen Apps unter ntsv2014.github.io gemeinsam. Caches hier beginnen mit `schluessel-v`.
