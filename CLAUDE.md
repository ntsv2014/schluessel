# Family Apps (bis 28.12.2026 „Schlüssel“)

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
- Name in der Oberfläche „Family Apps“. Repo, Adresse `/schluessel/`, Manifest-`id` und Cache-Namen bleiben: Alle Apps laden `wache.js` von dort, und installierte Fassungen hängen an der Adresse.
- `zugang.json` `frei[Name]` = [App-Kürzel]: welche Apps eine Person bekommt. Fehlt der Eintrag, gilt `frei()` (alle ohne `nurAdmin`, für den Administrator alle). Steuert Mitgliederansicht, Einrichtungs-Link und Repo-Liste, ist keine Sperre.
- Mitgliederansicht `zeigApps()`: Kacheln mit den Symbolen der Apps (Ingos Vorgabe), Antippen kopiert den Link und zeigt `anleitung()` je Gerät und Browser.
- iPhone, iPad und Safari am Mac (`EIGEN`): Installierte Apps haben einen eigenen Speicher. Der Link trägt dort die Anmeldung (`#invite=` mit `z` = Token-Hash für `zugang.ok`, School Desk zusätzlich `&kk=`, Tickets `#ein=`). Sonst nur die Adresse ohne Schlüssel.
- `browserFrage()`: Einrichtungs-Link fragt auf Android außerhalb von Chrome und auf iPhone/iPad immer, ob er in Chrome (`intent://`) oder Safari (`x-safari-https://`, von Apple nicht dokumentiert, daher Ausweg „Link kopieren“) geöffnet werden soll. `&b=1` = schon gefragt.
- Übergabe der Schlüssel: `pub` (RSA-OAEP, öffentlich) und `pk` (privat, mit dem Tresor verschlüsselt) in `zugang.json`. `Wache.abgeben()` legt den GitHub-Schlüssel eines Mitglieds unter `abgabe[<Token-Hash>]` ab, solange für die Person keiner in `keys` steht; `uebernehme()` prüft ihn beim Administrator und verschiebt ihn in den Tresor. Grenze: Wer einen Familien-Schlüssel hat, könnte `pub` austauschen.
- Personenkarten zeigen nur Geräte (Ingos Vorgabe); Apps je Gerät beim Antippen, Haken je Person, „Gerät hinzufügen“, Schlüssel und Sperren hinter dem Zahnrad der Karte. `geraeteVon()` fasst alle iPhone- bzw. iPad-Einträge einer Person zu einem Gerät zusammen; zwei iPads derselben Person wären also ein Eintrag.
