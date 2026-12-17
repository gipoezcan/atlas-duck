---
id: rules
title: Regeln
mode: both
order: 85
---

## Regeln {#rules}

Mit einer Regel gibt atlas-duck einen Lesezugriff oder eine Schreibfreigabe für ein Jira-Projekt oder einen Confluence-Bereich (Space) ohne Rückfrage frei, oder lehnt ihn ohne Rückfrage ab. Was keine Regel abdeckt, fragt weiterhin Sie, und eine Regel zum Ablehnen gilt immer vor einer Regel zum Erlauben.

Regeln sind für Stellen gedacht, an denen Sie den ganzen Tag dieselbe Antwort anklicken würden (Erlauben), oder an denen Agents gar nichts zu suchen haben (Ablehnen). Jede automatische Entscheidung wird in Ihrer Audit-Kette mit der Regel vermerkt, die sie getroffen hat. So können Sie hinterher immer nachsehen, was ohne Sie entschieden wurde.

::: desktop

Öffnen Sie „Einstellungen“ und gehen Sie zum Abschnitt „Regeln“, um Ihre Regeln zu sehen und zu ändern, siehe [Einstellungen](settings#rules).

:::

::: server

Öffnen Sie „Regeln“ in der Kopfzeile, um Ihre Regeln zu sehen und zu ändern. Die Regeln Ihres Administrators stehen über Ihren, unter „Von Ihrem Administrator festgelegt“, und sind nur lesbar. An ihnen sehen Sie, warum eine Regel von Ihnen womöglich keine Wirkung hat.

:::

## Was eine Regel festlegt {#rule-fields}

Eine Regel besteht aus vier Angaben:

| Angabe | Bedeutung |
| --- | --- |
| Instanz | Die Instanz (der Alias), für die die Regel gilt. Eine Regel für eine Instanz gilt nicht für eine andere. |
| Projekt oder Bereich | Ein Jira-Projektschlüssel oder ein Confluence-Bereichsschlüssel. Groß- und Kleinschreibung spielt keine Rolle, gespeichert wird in Großbuchstaben. Eine Regel gilt für das ganze Projekt oder den ganzen Bereich; es gibt weder Muster noch Regeln für einzelne Seiten oder Seitenbäume. |
| Gilt für | „Lesen“, „Schreiben“ oder „Lesen & Schreiben“. |
| Wirkung | Für Sie: „Erlauben“ oder „Ablehnen“. |

::: server

Ein Administrator kann außerdem die Wirkung „Immer fragen“ festlegen: Die Anfrage wartet auf Ihre Entscheidung, und Ihre eigene Regel zum Erlauben kann das nicht überspringen. Siehe [Regeln für alle Benutzer](rules#admin-rules).

:::

## Welche Regel gewinnt {#precedence}

Passen mehrere Regeln, entscheidet die erste in dieser Liste:

::: server

1. Die Regel eines Administrators zum Ablehnen: Die Anfrage wird abgelehnt.
2. Ihre Regel zum Ablehnen: Die Anfrage wird abgelehnt.
3. Die Regel eines Administrators zum Immer-fragen: Die Anfrage wartet auf Ihre Entscheidung.
4. Ihre Regel zum Erlauben: Die Anfrage wird ohne Sie entschieden.
5. Keine Regel: Die Anfrage wartet wie bisher auf Ihre Entscheidung.

:::

::: desktop

1. Ihre Regel zum Ablehnen: Die Anfrage wird abgelehnt.
2. Ihre Regel zum Erlauben: Die Anfrage wird ohne Sie entschieden.
3. Keine Regel: Die Anfrage wartet wie bisher auf Ihre Entscheidung.

:::

Regeln werden angewendet, wenn die Anfrage entschieden wird. Eine Regel, die Sie hinzufügen oder entfernen, gilt für neue Anfragen; Anfragen, die schon in der Warteschlange stehen, werden nicht neu entschieden.

## Was mit einer Anfrage geschieht {#what-happens}

**Schreibvorgänge.** Ist das Ziel eines Schreibvorgangs abgelehnt, wird der Vorgang abgelehnt. Ist es erlaubt und könnte atlas-duck den Vorgang für Sie genehmigen (er ist genehmigungsfähig, nicht als mögliches Duplikat oder ähnliche Anfrage markiert und ohne Konflikt), wird er automatisch genehmigt. Die Genehmigung bindet genau das, was Sie selbst genehmigt hätten, und der Vorgang läuft dann wie immer: als Sie, mit Ihrem Token und mit der Prüfung, dass sich das Ziel zwischenzeitlich nicht geändert hat. Findet diese Prüfung eine Änderung, geht der Vorgang als geändert markiert zurück in Ihre Warteschlange. In allen anderen Fällen wartet der Vorgang auf Sie.

Einen Schreibvorgang, den Sie selbst bearbeitet haben, genehmigt nie eine Regel.

**Lesezugriffe.** Das Ergebnis eines Lesezugriffs wird Eintrag für Eintrag geprüft. Einträge aus einem abgelehnten Projekt oder Bereich werden entfernt, bevor irgendetwas den Agenten erreicht, ebenso Verweise darauf innerhalb der übrigen Einträge: Jira-Vorgangsverknüpfungen, Unteraufgaben und der übergeordnete Vorgang sowie Confluence-Vorgängerseiten und Unterseiten. Summen und Zähler werden angepasst. Diese Entfernungen können Sie beim Freigeben nicht rückgängig machen.

- Sind alle übrigen Einträge erlaubt und konnte keiner nicht zugeordnet werden, wird das Ergebnis automatisch freigegeben, ohne die entfernten Einträge und mit geschwärzten personenbezogenen Daten (siehe [Personenbezogene Daten bei automatischer Freigabe](rules#pii)).
- Wurde ein einzelner Eintrag angefordert und ist er abgelehnt, wird der Lesezugriff abgelehnt.
- Sonst wartet der Lesezugriff auf Sie, mit den bereits angewendeten Entfernungen. Seine Details zeigen, wie viele Einträge eine Regel entfernt hat.

Eine Anfrage, die ein abgelehntes Projekt oder einen abgelehnten Bereich nennt (zum Beispiel einen Vorgangsschlüssel oder einen Bereichsschlüssel), wird abgelehnt, bevor irgendetwas von Jira oder Confluence abgerufen wird.

**Skripte.** Das Endergebnis eines Skripts wartet immer auf Ihre Freigabe; keine Regel gibt es frei. Die Daten, die das Skript liest, werden wie jeder Lesezugriff geprüft: Abgelehnte Einträge werden entfernt, bevor das Skript sie sieht, und hat die Instanz irgendeine Regel zum Ablehnen, werden auch Einträge entfernt, die sich nicht zuordnen lassen. Die Ansicht zur Freigabe nennt Ihnen, wie viele Einträge aus den Daten des Skripts entfernt wurden. Ein Skriptaufruf, der ein abgelehntes Projekt oder einen abgelehnten Bereich nennt, erhält den Fehler `denied_by_rule`.

**Anfragen ohne Projekt oder Bereich** (zum Beispiel „Wer bin ich?“ oder die Liste der Felder) fallen nicht unter Regeln und warten immer auf Sie.

## Personenbezogene Daten bei automatischer Freigabe {#pii}

Gibt eine Regel einen Lesezugriff frei, sieht ihn niemand an. Wenn Sie nicht festgelegt haben, dass eine Regel ohne Maskierung freigibt (siehe [Lesezugriffe ohne Maskierung freigeben](rules#unmasked)), schickt atlas-duck deshalb den Text des Ergebnisses zuerst an die Erkennung für personenbezogene Daten der Organisation (duck-detective) und schwärzt, was sie findet: Namen, E-Mail-Adressen, Telefonnummern, Benutzernamen, Postanschriften, IP-Adressen, Konto- und Kartennummern, Ausweisnummern und Geheimnisse wie Passwörter oder API-Schlüssel. Jeder gefundene Text wird überall im Ergebnis durch `[REDACTED]` ersetzt, und ein Link, der ihn enthält, wird als Ganzes ersetzt. Manche Texte werden nie geschwärzt, weil sie keine personenbezogenen Daten sind, auch wenn die Erkennung sie meldet: Jira-Vorgangsschlüssel, der Schlüssel des Projekts oder Bereichs der Regel selbst, genau so, wie er gespeichert ist, in Großbuchstaben (kein persönlicher Bereich; `Max` oder `max` zum Schlüssel `MAX` wird weiter geschwärzt, weil es ein Name sein kann), Versionsnummern wie `29.5.0` (aber keine, die sich auch als Datum lesen, etwa `18.2.13`, `12.31.85` oder `85.12.31`), Ziffern, die die ID eines Eintrags im Ergebnis sind, Typwerte aus einem Wort wie `page` und die Namen, die Confluence im Speicherformat einer Seite für ihre Makros, Makroparameter und Emoticons verwendet (etwa `expand`, `title` oder `smile`), ihre Schemaversionen und die IDs, die Confluence für Makros und andere Elemente erzeugt. Das Markup des Speicherformats selbst geht nicht an die Erkennung, nur der Text der Seite und die Attribute, die jemanden nennen können, etwa der Benutzerschlüssel einer Erwähnung oder das Ziel eines Links.

- Die Erkennung läuft im Netz der Organisation und behält nichts von dem, was sie erhält.
- Die Schwärzungen werden mit der Freigabe in Ihrer Audit-Kette festgehalten, wie Schwärzungen, die Sie selbst setzen, zusammen mit Name und Version der Erkennung.
- Einen Lesezugriff, den Sie selbst freigeben, schwärzt atlas-duck nicht automatisch: Sie sehen das Ergebnis und entscheiden.

Kann atlas-duck ein Ergebnis nicht schwärzen, gibt die Regel es nicht frei. Der Lesezugriff wartet dann ungeschwärzt auf Sie, wie ohne die Regel. Das passiert, wenn die Erkennung nicht erreichbar ist oder nicht innerhalb von 90 Sekunden antwortet, wenn das Ergebnis mehr als 60 000 Zeichen Text enthält wenn sich eine Schwärzung nicht sauber anwenden lässt (zum Beispiel wenn ein gefundener Text zugleich der Name eines Felds ist) oder wenn sich die Regeln ändern, während das Ergebnis geprüft wird.

Die Erkennung ist ein Modell und kann sich in beide Richtungen irren. Sie kann personenbezogene Daten übersehen, und sie kann Wörter schwärzen, die keine sind, etwa Produkt- oder Teamnamen, die wie Personennamen aussehen. Eine Regel zum Erlauben heißt also weiterhin, dass Sie Agenten dieses Projekt oder diesen Bereich anvertrauen; die Schwärzung verringert, was bei ihnen ankommt.

Der Agent sieht die Schwärzung in `meta.redactions.spans_masked`, wie bei Schwärzungen, die Sie setzen.

Die Schwärzung gilt standardmäßig für jede Regel zum Erlauben. Für eine einzelne Regel zum Erlauben können Sie sie abschalten, siehe den nächsten Abschnitt.

::: desktop

Die Desktop-App nutzt `https://duck-detective.dux.intern.gipmbh.de`. Für eine andere Erkennung tragen Sie deren `https://`-Adresse als `service_url` in der Tabelle `[pii]` der Datei `config.toml` ein und starten atlas-duck neu. Ein Wert, der sich nicht verwenden lässt, lässt atlas-duck ohne Erkennung: Lesezugriffe unter Regeln zum Erlauben warten dann auf Sie.

:::

::: server

Die Erkennung legen die Betreiber des Servers fest. Solange sie nicht erreichbar ist, warten Lesezugriffe unter Ihren Regeln zum Erlauben auf Sie.

:::

## Lesezugriffe ohne Maskierung freigeben {#unmasked}

Manche Projekte und Bereiche enthalten nichts, was sich zu schwärzen lohnt, oder der Agent braucht die Namen darin (wer welchem Vorgang zugewiesen ist, wer welche Seite geschrieben hat). Dort nimmt die Schwärzung dem Agenten nur weg, was er sehen soll. Für einen solchen Ort können Sie eine Regel zum Erlauben als **unmaskiert** festlegen: Die Lesezugriffe, die sie freigibt, gehen nicht an die Erkennung für personenbezogene Daten und werden unverändert weitergegeben.

- **Nur Lesezugriffe.** Die Option gibt es für Regeln zum Erlauben, die für „Lesen“ oder „Lesen und Schreiben“ gelten. Bei einer Regel für Lesen und Schreiben ändert sie nur die Leseseite; Schreibvorgänge schwärzt eine Regel ohnehin nie.
- **Welche Regeln.** Nur Ihre eigenen Regeln zum Erlauben. Eine unmaskierte Regel gilt wie jede Regel für ein Projekt oder einen Bereich auf einer Instanz. Eine Einstellung für alle Projekte auf einmal gibt es nicht.
- **Alles andere bleibt.** Eine Regel eines Administrators zum Ablehnen oder für „Immer fragen“ gewinnt weiterhin gegen Ihre Regel zum Erlauben (siehe [Welche Regel gewinnt](rules#precedence)). Abgelehnte Einträge werden weiter entfernt, und ein Lesezugriff mit Einträgen, die sich nicht zuordnen lassen, wartet weiter auf Sie. Das Endergebnis eines Skripts wartet weiter immer auf Ihre Freigabe.
- **Eine Liste über mehrere Projekte.** Ein Lesezugriff über mehrere Projekte oder Bereiche wird nur dann unmaskiert freigegeben, wenn jede Regel, die einen seiner Einträge freigegeben hat, unmaskiert ist. Ist eine davon maskiert, wird das ganze Ergebnis geschwärzt. Dasselbe gilt für verknüpfte Einträge aus anderen Projekten oder Bereichen, die ein Ergebnis mitbringt, etwa verknüpfte Vorgänge, ein übergeordneter Vorgang, Unteraufgaben oder über- und untergeordnete Seiten: Der Lesezugriff bleibt geschwärzt, außer ihr Projekt oder Bereich ist ebenfalls unmaskiert.
- **Kein Warten auf die Erkennung.** Die Erkennung wird nicht gefragt. Eine solche Freigabe wartet daher nicht mehr, wenn die Erkennung nicht erreichbar oder nicht eingerichtet ist.

**Einschalten.** Haken Sie im Formular für eine neue Regel „Ohne Maskierung freigeben“ an. Das Kästchen erscheint nur bei der Wirkung „Erlauben“ mit „Lesen“ oder „Lesen und Schreiben“. Beim Hinzufügen öffnet sich eine Warnung. Sie müssen eine Bestätigung ankreuzen, bevor Sie fortfahren können:

::: desktop

„Mir ist bewusst, dass personenbezogene Daten (Namen, Benutzernamen, E-Mail-Adressen und alles andere in diesem Projekt oder Bereich) ungeschwärzt bei Agents ankommen.“

:::

::: server

„Mir ist bewusst, dass personenbezogene Daten (Namen, Benutzernamen, E-Mail-Adressen und alles andere in diesem Projekt oder Bereich) ungeschwärzt bei Agents ankommen und dass Administratoren und Auditoren diese Regel sehen können.“

:::

Bei einer Regel, die Sie schon haben, wählen Sie in ihrer Zeile „Ohne Maskierung freigeben…“; es öffnet sich dieselbe Warnung. „Wieder maskieren“ in der Zeile schaltet die Maskierung wieder ein und braucht keine Warnung. Bleibt eine Regel unmaskiert, brauchen Sie keine neue Bestätigung, wenn Sie andere Regeln ändern. Ihre Zustimmung steht in der Konfigurationsänderung (Schlüssel `rules`) in Ihrem Audit-Protokoll.

**Was das bedeutet.** Der Agent erhält die personenbezogenen Daten, die das Projekt oder der Bereich enthält: Namen, Benutzernamen, E-Mail-Adressen und alles, was der Inhalt sonst noch hergibt. Ist ein Lesezugriff einmal freigegeben, lässt sich das nicht zurücknehmen. Ihr Audit-Protokoll zeigt später, welche Lesezugriffe unmaskiert hinausgingen: Der Datensatz der Freigabe sagt, dass die Schwärzung übersprungen wurde, und nennt die Regel. Eine Regel läuft nicht ab; sie bleibt unmaskiert, bis Sie sie ändern.

**Was Sie sehen.** Eine unmaskierte Regel trägt die Markierung „Unmaskiert“, und die Seite „Regeln“ zeigt ein Banner, solange Sie eine haben. Im Verlauf erscheint ein so freigegebener Lesezugriff als „Durch Regel freigegeben (unmaskiert)“, siehe [Wo Sie Entscheidungen sehen](rules#history).

::: desktop

**Änderungen an der Datei.** Die Option ist Teil der Regel in `config.toml` und wird deshalb wie jede andere Regel zum Erlauben geschützt (siehe [Regeln, die außerhalb von atlas-duck geschrieben wurden](rules#outside-edits)). Ändert ein Programm, darunter ein Agent, die Datei und setzt `unmasked = true`, bleiben alle Ihre Regeln zum Erlauben ausgeschaltet, bis Sie die Liste auf der Seite „Regeln“ bestätigen.

:::

::: server

**Wer es sehen kann.** Administratoren und Auditoren sehen, dass die Regel existiert: Ihren Benutzernamen, die Instanz, das Projekt oder den Bereich, wofür die Regel gilt und seit wann sie unmaskiert ist. Andere Regeln von Ihnen sehen sie nicht, und nie, was die Regel freigegeben hat. Jedes Mal, wenn sie die Liste öffnen, wird die Ansicht in ihrer eigenen Audit-Kette und in der Ankerkette des Servers festgehalten, siehe [Unmaskierte Regeln zum Erlauben](admin#unmasked-rules). Administratoren können Ihre Regeln nicht ändern. Wollen sie Lesezugriffe auf ein Projekt oder einen Bereich unterbinden, legen sie eine Administrator-Regel zum Ablehnen oder für „Immer fragen“ fest, die gegen Ihre Regel zum Erlauben gewinnt. Deaktivierte Benutzer stehen nicht in der Liste.

**Die Organisation kann die Funktion abschalten.** Solange Ihr Betreiber unmaskierte Regeln zum Erlauben ausgeschaltet hat, behält die Regel ihre Markierung, ihre Lesezugriffe werden aber wie bei jeder Regel zum Erlauben geschwärzt. Die Seite „Regeln“ sagt, dass der Server keine unmaskierten Regeln zulässt, die Markierung sagt es ebenfalls, und für weitere Regeln können Sie die Option nicht einschalten. Schaltet der Betreiber die Funktion wieder ein, ist Ihre Regel wieder unmaskiert, ohne dass Sie noch einmal gefragt werden.

:::

## Was der Agent sieht {#agent-view}

- Wenn eine Regel genehmigt oder freigibt, erhält der Agent dieselbe Antwort wie nach Ihrer eigenen Entscheidung, nur sind personenbezogene Daten in einem freigegebenen Lesezugriff geschwärzt, außer die Regel ist unmaskiert (siehe [Personenbezogene Daten bei automatischer Freigabe](rules#pii) und [Lesezugriffe ohne Maskierung freigeben](rules#unmasked)).
- Wenn eine Regel ablehnt, erhält der Agent `denied_by_rule` (Exit 3, nicht wiederholbar). In `details.layer` steht, ob die Regel von einem Administrator (`admin`) oder von Ihnen (`user`) stammt. Die Liste der Regeln und die passende Regel sieht der Agent nie. Der Agent soll Ihnen sagen, dass eine Regel die Anfrage blockiert hat, und nicht versuchen, sie zu umgehen.
- Ein Lesezugriff mit entfernten Einträgen sagt das in seinen `meta`-Angaben: `meta.rule_drops` enthält Zahlen, nicht die Einträge.

## Wo Sie Entscheidungen sehen {#history}

Bei den Freigaben zeigt „Zuletzt entschieden (24 Std.)“, was eine Regel entschieden hat: „Durch Regel genehmigt“, „Durch Regel freigegeben“ oder „Durch Regel abgelehnt“, mit der Regel, zum Beispiel „Regel: confluence_space:DOC (Lesen, Sie)“. Das letzte Wort nennt, wessen Regel es war: Ihre („Sie“) oder die eines Administrators („Admin“). Ein Lesezugriff, den eine unmaskierte Regel freigegeben hat, erscheint als „Durch Regel freigegeben (unmaskiert)“. Ein Lesezugriff, den eine unmaskierte Regel freigegeben hätte, der aber geschwärzt wurde, weil die Organisation die Funktion abgeschaltet hat, erscheint als „Durch Regel freigegeben“.

Im Audit-Protokoll ist eine automatische Entscheidung ein Eintrag wie eine manuelle, vermerkt aber, dass keine Person ihn angesehen hat, und nennt die entscheidende Regel. Zwei weitere Arten von Einträgen gehören zu den Regeln:

- Die geltenden Regeln werden beim Start von atlas-duck und bei jeder Änderung festgehalten, zusammen mit einer Prüfsumme über den ganzen Satz (`RULES_LOADED`). Ihr Protokoll allein erklärt so jede Entscheidung.
- Eine Änderung Ihrer eigenen Regeln wird als Konfigurationsänderung festgehalten (Schlüssel `rules`).

::: server

Änderungen an Administrator-Regeln stehen nicht in Ihrem Protokoll. Sie werden in der Ankerkette des Servers festgehalten.

:::

## Was Regeln nicht abdecken {#limits}

Eine Regel entscheidet nur, wenn atlas-duck sicher sagen kann, wohin eine Anfrage zielt. Andernfalls wartet die Anfrage auf Sie, auch bei einer Regel zum Erlauben.

- **Schreibvorgänge, die immer fragen.** Bei manchen Schreibvorgängen ergibt die Vorschau nie ein Projekt oder einen Bereich: Jira-Kommentare, Arbeitszeiterfassungen, Vorgangsverknüpfungen und das Verschieben von Vorgängen zwischen Sprints oder ins Backlog; Confluence-Labels und Anhänge. Auch ein Schreibvorgang, den Sie selbst bearbeitet haben, und einer, der von der Prüfung auf Änderungen zurückkam, wartet auf Sie.
- **Lesezugriffe, die sich ablehnen, aber nie erlauben lassen.** Manche Jira-Lesezugriffe tragen den Vorgangsschlüssel nicht in ihrem Ergebnis (Listen von Kommentaren oder Arbeitszeiten, Übergänge, Metadaten zum Bearbeiten und Anlegen). Die Anfrage nennt den Vorgang, deshalb weist eine Regel zum Ablehnen sie ab; eine Regel zum Erlauben gibt sie nicht frei.
- **Lesezugriffe, über die Regeln gar nicht entscheiden können.** Die Label-Liste und die Verlaufsübersicht einer Seite in Confluence nennen nur eine Seiten-ID, und ihr Ergebnis enthält keinen Bereich. Eine Regel kann sie weder ablehnen noch erlauben: Sie warten immer auf Sie, auch wenn die Seite in einem abgelehnten Bereich liegt. Die Details eines Jira-Anhangs gehören in dieselbe Gruppe. Anders ist eine frühere Version einer Seite (Seitenverlauf mit Version): Sie liefert den Seitentext samt Bereich und wird deshalb wie das Lesen einer Seite entschieden.
- **Zu groß zum Lesen.** Eine Confluence-Seite, die zu groß für die Umwandlung ist und in einem abgelehnten Bereich liegt, erscheint als Ergebniskarte „zu groß“ ohne Inhalt. Sie wird nicht automatisch abgelehnt, und nichts davon erreicht den Agenten.
- **Mehrere Ziele.** Eine Anfrage mit mehreren Zielen wird abgelehnt, sobald ein Ziel abgelehnt ist; automatisch genehmigt oder freigegeben wird sie nur, wenn jedes Ziel erlaubt ist.

## Was eine Regel nicht verbirgt {#leaks}

atlas-duck entfernt abgelehnte Einträge und die strukturierten Verweise darauf. Text bearbeitet es nicht, denn das würde verändern, was Sie genehmigen, und das Versprechen brechen, dass Sie über genau das entscheiden, was gesendet wird. Einige Dinge bleiben deshalb möglich, und Sie sollten sie kennen, bevor Sie sich auf eine Regel zum Ablehnen verlassen:

- **Erwähnungen im Text.** Ein Vorgangsschlüssel oder ein Seitentitel eines abgelehnten Projekts oder Bereichs im Freitext erlaubter Inhalte (einer Beschreibung, einem Kommentar, einem Seitentext) bleibt stehen. Der Agent kann ihn dort lesen.
- **Epic-Verknüpfungen.** Die Epic-Verknüpfung eines Jira-Vorgangs (ein benutzerdefiniertes Feld) wird nicht entfernt. Ein erlaubter Vorgang kann also weiterhin sein Epic in einem abgelehnten Projekt nennen.
- **Ihr eigenes Protokoll.** Bei einer Suche, bei einer Seite, die über ihre ID gelesen wird, oder bei einem verschobenen Vorgang kann atlas-duck erst nach dem Abruf feststellen, dass der Eintrag abgelehnt ist. Dieser Abruf und seine Vorschau stehen in Ihrer eigenen Audit-Kette und erreichen den Agenten nie.
- **Boards und Sprints.** Die Listen der Boards und Sprints (ihre Namen und das Projekt, in dem ein Board liegt) decken Regeln nicht ab. Sie warten immer auf Sie.
- **Eine Instanz, die Sie erneut hinzufügen.** Entfernen Sie eine Instanz und fügen später eine mit demselben Alias hinzu, gelten die alten Regeln dieses Alias wieder für sie, Ihre eigenen und die eines Administrators. Prüfen Sie die Liste, nachdem Sie eine Instanz wieder hinzugefügt haben.

## Regeln, die außerhalb von atlas-duck geschrieben wurden {#outside-edits}

Eine Regel zum Erlauben zählt nur, wenn Sie sie auf der Seite „Regeln“ gespeichert haben. Die Regeln stehen in der Datei `config.toml`, die auch andere Programme ändern können, darunter ein Agent, der unter Ihrem Konto läuft. atlas-duck übernimmt deshalb Ihre Regeln zum Ablehnen aus der Datei, was auch mit ihr geschehen ist, ignoriert aber Regeln zum Erlauben, die es Sie nicht hat speichern sehen: Es vergleicht die Datei mit der Liste, die Sie zuletzt auf der Seite „Regeln“ gespeichert haben, und weichen beide voneinander ab, bleiben alle Regeln zum Erlauben ausgeschaltet. Der Unterschied steht in Ihrem Audit-Protokoll als nicht angewendete Änderung der Konfiguration.

Dann sagt die Seite „Regeln“: „Die Regeln wurden außerhalb von atlas-duck geändert. Regeln zum Erlauben bleiben ausgeschaltet, bis Sie sie hier bestätigen.“ Prüfen Sie die Liste und wählen Sie dann „Regeln bestätigen“, um Ihre Regeln zum Erlauben einzuschalten. Auch jede gespeicherte Änderung der Liste bestätigt sie. Lassen sich die Regeln in `config.toml` gar nicht lesen (eine Tabelle ist beschädigt), sagt die Seite das, und atlas-duck fragt bei jeder Anfrage nach, bis Sie die Datei korrigieren oder die Regeln neu speichern.

::: server

Auf dem Server geschieht dasselbe, wenn Ihre Regeln im Speicher des Servers nicht zu dem passen, was Sie zuletzt auf der Seite gespeichert haben, zum Beispiel nach dem Einspielen einer Sicherung: Die Regeln zum Erlauben bleiben ausgeschaltet, bis Sie sie auf der Seite „Regeln“ bestätigen.

:::

::: server

Schlägt das Speichern fehl, erklärt die [Fehlerreferenz](error-reference#err-rules-read-only) die Regel-Codes, zum Beispiel `rules/read_only` und `rules/not_recorded`.

:::

::: server

## Regeln für alle Benutzer {#admin-rules}

Als Administrator können Sie Regeln festlegen, die für jeden Benutzer und jeden Agenten gelten und die kein Benutzer außer Kraft setzen kann. Sie können nur ablehnen oder „Immer fragen“ verlangen: Ein Administrator kann nichts im Namen eines Benutzers erlauben.

Öffnen Sie „Administration“ in der Kopfzeile und gehen Sie zu „Regeln für alle Benutzer“. Eine Regel legen Sie an wie ein Benutzer (Instanz, Schlüssel, Gilt für, Wirkung „Ablehnen“ oder „Immer fragen“). Mit „Entfernen“ nehmen Sie eine Regel weg; atlas-duck fragt vorher nach, weil sie dann für alle Benutzer auf einmal nicht mehr gilt. In der Befehlszeile im Server-Container sind das `admin rules list`, `admin rules add` und `admin rules remove`.

Eine Änderung gilt sofort für die neuen Anfragen aller Benutzer. Jede Änderung wird in der Ankerkette des Servers als „Regel hinzugefügt“ oder „Regel entfernt“ festgehalten. In das Audit-Protokoll eines Benutzers wird sie nicht geschrieben, aber dessen Kette hält die geltenden Regeln fest, sobald er sie das nächste Mal lädt.

Sie sehen nur die hier festgelegten Regeln. Die Regeln der Benutzer sehen Sie nie, ebenso wenig, welche Anfragen eine Regel entschieden oder abgelehnt hat. Entfernen Sie eine Instanz, bleiben ihre Regeln als „Unbekannte Instanz“ in der Liste und lassen sich entfernen; fügen Sie eine Instanz mit demselben Alias wieder hinzu, gelten sie wieder.

Lässt sich eine Änderung nicht überall bestätigen, sagt die Seite, dass sie gespeichert ist und für neue Sitzungen gilt, siehe `rules/uncertain` in der [Fehlerreferenz](error-reference#err-rules-uncertain).

:::
