import { formatNumber } from '../format';
import type { Dict } from '../index';

export const admin: Dict['admin'] = {
  instances: {
    title: 'Instanzen',
    admins_only: 'Nur für Administratoren.',
    section_title: 'Jira- und Confluence-Instanzen',
    intro: 'Jeder Benutzer sieht diese Instanzen und gibt für jede sein eigenes Token ein.',
    list_label: 'Eingerichtete Instanzen',
    product_name: {
      jira: 'Jira',
      confluence: 'Confluence',
    },
    load_failed: 'Die Instanzen konnten nicht geladen werden.',
    loading: 'Wird geladen…',
    none: 'Es ist keine Instanz eingerichtet.',
    add_title: 'Instanz hinzufügen',
    alias: 'Alias',
    product: 'Produkt',
    base_url: 'Basis-URL',
    alias_hint: 'Bis zu 64 Zeichen: Buchstaben, Ziffern, Punkt, Bindestrich und Unterstrich. Benutzer und Agenten sehen ihn.',
    base_url_hint: 'Die https://-Adresse, die Benutzer im Browser öffnen, mit Kontextpfad, falls es einen gibt.',
    base_url_placeholder: {
      jira: 'https://jira.example.com',
      confluence: 'https://confluence.example.com/wiki',
    },
    proxy: 'Proxy (optional)',
    proxy_hint: 'Leer: die Proxy-Einstellung des Servers. direct: kein Proxy. Sonst host:port.',
    proxy_placeholder: 'proxy.example.com:8080',
    no_test:
      'atlas-duck prüft die Verbindung beim Hinzufügen nicht. Sie wird zum ersten Mal genutzt, wenn ein Benutzer ein Token dafür speichert.',
    org_ca: 'CA-Bundle der Organisation verwenden',
    is_default: 'Standardinstanz für dieses Produkt',
    add: 'Instanz hinzufügen',
    added: (alias) => `Instanz ${alias} hinzugefügt.`,
    remove: 'Entfernen',
    remove_label: (alias) => `Entfernen: ${alias}`,
    remove_confirm: (alias) =>
      `Die Instanz ${alias} entfernen? Die Tokens aller Benutzer für diese Instanz werden gelöscht.`,
    removed: (alias) => `Instanz ${alias} entfernt.`,
    col_url: 'URL',
    col_proxy: 'Proxy',
    col_org_ca: 'Organisations-CA',
    col_default: 'Standard für das Produkt',
    make_default: 'Als Standard festlegen',
    make_default_label: (alias, product) => `Als Standard festlegen: ${alias} (${product})`,
    default_set: (alias, product) =>
      `${alias} ist jetzt die Standardinstanz für ${product}. Die Tokens der Benutzer bleiben unverändert.`,
    col_actions: 'Aktionen',
    none_value: '—',
    yes: 'ja',
    no: 'nein',
    errors: {
      invalid:
        'Die Instanz ist nicht gültig: Prüfen Sie den Alias (Buchstaben, Ziffern, - und _), das Produkt, eine Basis-URL mit https:// und den Proxy. Außerdem darf ein Produkt nur eine Standardinstanz haben.',
      exists: 'Eine Instanz mit diesem Alias gibt es bereits.',
      unknown: 'Diese Instanz gibt es nicht mehr.',
      role: 'Nur für Administratoren.',
      failed: 'Die Änderung ist fehlgeschlagen. Versuchen Sie es erneut.',
      alias_required: 'Geben Sie einen Alias ein.',
      alias_invalid: 'Ein Alias hat 1 bis 64 Zeichen: Buchstaben, Ziffern, Punkt, Bindestrich und Unterstrich.',
      url_required: 'Geben Sie die Basis-URL ein.',
      url_invalid: 'Geben Sie eine vollständige Adresse ein, zum Beispiel https://jira.example.com.',
      url_https: 'Die Basis-URL muss mit https:// beginnen.',
      url_dots: 'Die Basis-URL darf keine Pfadabschnitte „.“ oder „..“ enthalten.',
      url_extra: 'Die Basis-URL darf keinen Benutzernamen, kein Passwort, keine Abfrage (?) und kein Fragment (#) enthalten.',
      proxy_invalid: 'Geben Sie direct oder host:port ein, zum Beispiel proxy.example.com:8080: ohne http://, Benutzername oder Pfad.',
      default_taken: (alias, product) =>
        `${alias} ist bereits die Standardinstanz für ${product}. Fügen Sie diese Instanz ohne das Häkchen hinzu und wählen Sie dann in der Liste „Als Standard festlegen“.`,
    },
  },
  rules: {
    title: 'Regeln für alle Benutzer',
    intro:
      'Eine hier gesetzte Regel gilt für jeden Benutzer und jeden Agenten, und kein Benutzer kann sie aufheben. Sie können eine Anfrage ablehnen oder dafür sorgen, dass jedes Mal eine Person entscheidet; zulassen können Sie nichts. Die Liste zeigt nur die hier gesetzten Regeln: nie die eigenen Regeln der Benutzer und nie, welche Anfragen eine Regel entschieden hat.',
    loading: 'Die Regeln werden geladen…',
    load_failed: 'Die Regeln konnten nicht geladen werden.',
    none: 'Es ist keine Administrator-Regel gesetzt.',
    list_label: 'Administrator-Regeln',
    add_title: 'Regel hinzufügen',
    added: 'Die Regel wurde hinzugefügt. Sie gilt jetzt für alle Benutzer.',
    removed: 'Die Regel wurde entfernt. Sie gilt für niemanden mehr.',
    remove_confirm: (target, instance) =>
      `Die Regel für ${target} auf ${instance} entfernen? Sie gilt dann sofort für keinen Benutzer mehr.`,
    errors: {
      invalid:
        'Die Regel ist nicht gültig: Eine Administrator-Regel kann nur ablehnen oder immer nachfragen, der Schlüssel muss gültig sein und die Instanz muss es geben.',
      duplicate: 'Diese Regel gibt es bereits.',
      not_found: 'Diese Regel gibt es nicht (mehr).',
      uncertain:
        'Die Änderung ist gespeichert und gilt für neue Sitzungen; einige laufende Sitzungen konnten sie nicht bestätigen. Die Liste wurde neu geladen.',
      role: 'Nur für Administratoren.',
      failed: 'Die Änderung ist fehlgeschlagen. Versuchen Sie es erneut.',
    },
  },
  auditor: {
    title: 'Auditor',
    only: 'Nur für Auditoren.',
    intro:
      'Wählen Sie einen Benutzer, um seine Audit-Kette zu lesen. Jede Ansicht wird in Ihrer eigenen Audit-Kette festgehalten.',
    search: 'Nach Benutzername suchen',
    state: 'Status',
    state_all: 'Alle',
    state_active: 'Aktiv',
    state_deactivated: 'Deaktiviert',
    loading: 'Wird geladen…',
    load_failed: 'Die Benutzer konnten nicht geladen werden.',
    none: 'Kein Benutzer passt.',
    back: 'Zurück zu den Benutzern',
    users: 'Benutzer',
    recorded_view: 'Festgehaltene Ansicht',
    banner: (username) =>
      `Sie sehen die Audit-Kette von ${username}. Jede Ansicht wird in Ihrer eigenen Audit-Kette festgehalten.`,
  },
  export: {
    title: 'Export',
    intro:
      'Exportiert die Audit-Kette als tar-Archiv, das jeder offline mit atlas-duck verify-export prüfen kann.',
    range_all: 'Alle Datensätze',
    range_from: 'Ab Datum (UTC)',
    start: 'Export starten',
    starting: 'Wird gestartet…',
    running: (done, total) =>
      total > 0
        ? `Export läuft… ${formatNumber('de', done)} von ${formatNumber('de', total)} Datensätzen`
        : 'Export läuft…',
    done: 'Der Export ist bereit. Er lässt sich einmal herunterladen.',
    download: 'Herunterladen',
    manifest: 'SHA-256 des Manifests',
    anchor: 'Kopf-Anker',
    verify: 'Prüfen mit',
    copy: 'Kopieren',
    copy_label: (what) => `${what} kopieren`,
    copied: 'Kopiert.',
    copy_failed: 'Das Kopieren ist fehlgeschlagen; markieren Sie stattdessen den Text.',
    out_of_band:
      'Geben Sie dem Empfänger das SHA-256 des Manifests und den Kopf-Anker über einen anderen Kanal als das Archiv.',
    busy: 'Ein Export läuft bereits. Starten Sie erneut, wenn er beendet ist.',
    expired: 'Dieser Export ist nicht mehr verfügbar. Starten Sie einen neuen.',
    failed: 'Der Export ist fehlgeschlagen. Starten Sie einen neuen.',
    start_failed: 'Der Export konnte nicht gestartet werden. Versuchen Sie es erneut.',
    bad_date: 'Geben Sie ein Datum ein oder wählen Sie alle Datensätze.',
  },
};