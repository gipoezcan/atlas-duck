import type { Dict } from '../index';

/** M18: the rules editor in German; the page and section are named "Regeln". */
export const rules: Dict['rules'] = {
  title: 'Regeln',
  intro:
    'Eine Regel lässt atlas-duck einen Lesezugriff freigeben oder einen Schreibzugriff genehmigen, ohne zu fragen, oder ihn ohne Rückfrage ablehnen. Gilt für etwas keine Regel, fragt atlas-duck weiterhin Sie. Eine Regel zum Ablehnen gewinnt immer gegen eine Regel zum Erlauben.',
  unconfirmed:
    'Die Regeln wurden außerhalb von atlas-duck geändert. Regeln zum Erlauben bleiben ausgeschaltet, bis Sie sie hier bestätigen.',
  confirm: 'Regeln bestätigen',
  unreadable:
    'Die Regeln in config.toml konnten nicht gelesen werden; bis Sie sie korrigieren oder neu speichern, fragt atlas-duck bei jeder Anfrage nach.',
  loading: 'Die Regeln werden geladen',
  load_failed: 'Die Regeln konnten nicht geladen werden',
  retry: 'Erneut versuchen',
  admin_heading: 'Von Ihrem Administrator festgelegt',
  admin_note: 'Diese Regeln sind hier nur lesbar.',
  user_heading: 'Ihre Regeln',
  none: 'Sie haben noch keine Regeln.',
  none_hint:
    'Erlauben Sie zum Beispiel das Lesen eines Confluence-Bereichs, damit seine Seiten ohne Rückfrage bei Ihrem Agenten ankommen. Nutzen Sie dazu das Formular unten.',
  admin_list_label: 'Vom Administrator festgelegte Regeln',
  user_list_label: 'Ihre Regeln',
  col_instance: 'Instanz',
  col_target: 'Projekt oder Bereich',
  col_applies: 'Gilt für',
  col_effect: 'Wirkung',
  col_actions: 'Aktionen',
  kind: {
    jira: 'Jira-Projekt',
    confluence: 'Confluence-Bereich',
  },
  applies: {
    read: 'Lesen',
    write: 'Schreiben',
    read_write: 'Lesen & Schreiben',
  },
  effect: {
    allow: 'Erlauben',
    deny: 'Ablehnen',
    always_ask: 'Immer fragen',
  },
  unknown_instance: 'Unbekannte Instanz',
  unknown_instance_hint:
    'Keine Instanz hat diesen Alias, die Regel wirkt also erst, wenn eine solche Instanz hinzugefügt wird. Sie können sie trotzdem entfernen.',
  unknown_instance_hint_read_only:
    'Keine Instanz hat diesen Alias, die Regel wirkt also erst, wenn eine solche Instanz hinzugefügt wird.',
  remove: 'Entfernen',
  remove_label: (target, instance) => `Regel für ${target} auf ${instance} entfernen`,
  remove_title: (target, instance) => `Ihre Regel für ${target} auf ${instance} entfernen?`,
  remove_body: 'Anfragen, die diese Regel entschieden hat, werden wieder von Ihren anderen Regeln entschieden, oder Sie werden gefragt.',
  remove_button: 'Regel entfernen',
  add_heading: 'Regel hinzufügen',
  no_instances: 'Fügen Sie zuerst eine Instanz hinzu: Eine Regel braucht eine.',
  field_instance: 'Instanz',
  field_key: {
    jira: 'Projektschlüssel',
    confluence: 'Bereichsschlüssel',
  },
  field_applies: 'Gilt für',
  field_effect: 'Wirkung',
  add: 'Regel hinzufügen',
  key_required: 'Geben Sie einen Schlüssel ein.',
  key_invalid: {
    jira: 'Ein Jira-Projektschlüssel beginnt mit einem Buchstaben und enthält nur Buchstaben, Ziffern und Unterstriche.',
    confluence:
      'Ein Confluence-Bereichsschlüssel enthält nur Buchstaben, Ziffern und Unterstriche; ein persönlicher Bereich beginnt mit ~ und darf zusätzlich Punkt, Bindestrich und @ enthalten.',
  },
  duplicate: 'Diese Regel gibt es schon.',
  write_allow_warning: (target, instance) =>
    `Agenten ändern ${target} auf ${instance}, ohne Sie zu fragen: Jeder Schreibzugriff dort wird sofort genehmigt.`,
  write_allow_confirm: 'Schreiben ohne Rückfrage erlauben',
  write_allow_cancel: 'Abbrechen',
  added: 'Die Regel wurde hinzugefügt.',
  removed: 'Die Regel wurde entfernt.',
  confirmed: 'Die Regeln wurden bestätigt.',
  save_failed: 'Die Regeln konnten nicht gespeichert werden.',
  errors: {
    invalid: 'Die Regeln wurden zurückgewiesen: Ein Schlüssel, eine Wirkung oder eine doppelte Regel ist nicht erlaubt.',
    bad_instance: 'Eine Regel hat keine Instanz oder einen zu langen Instanznamen.',
    too_many: 'Es gibt zu viele Regeln.',
    read_only: 'config.toml ist schreibgeschützt, die Regeln lassen sich daher nicht ändern.',
    no_config_file: 'Es gibt keine config.toml, die Regeln lassen sich daher nicht speichern.',
    shutting_down: 'atlas-duck wird beendet; es wurde nichts geändert.',
    audit: 'Das Audit-Protokoll konnte die Änderung nicht aufzeichnen, daher wurde nichts geändert.',
    write_failed: 'config.toml konnte nicht geschrieben werden; die Regeln bleiben, wie sie waren.',
    not_recorded:
      'Die Änderung wurde vorgenommen, aber das Audit-Protokoll konnte den neuen Regelsatz nicht aufzeichnen. Er wird bei der nächsten Änderung oder beim nächsten Start aufgezeichnet.',
    unreadable:
      'Die Regeln wurden gespeichert, aber ein anderer Teil von config.toml ließ sich nicht lesen, daher gelten weiter die bisherigen Regeln. Korrigieren Sie config.toml und speichern Sie dann erneut.',
    other: 'Die Regeln konnten nicht gespeichert werden.',
  },
};
