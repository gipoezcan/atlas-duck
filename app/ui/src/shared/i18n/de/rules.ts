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
  field_unmasked: 'Ohne Maskierung freigeben',
  unmasked_badge: 'Unmaskiert',
  unmasked_off_hint: 'Der Server lässt keine unmaskierten Regeln zu, daher werden Lesezugriffe unter dieser Regel maskiert.',
  unmasked_release: 'Ohne Maskierung freigeben…',
  unmasked_release_label: (target, instance) => `Ohne Maskierung freigeben: Regel für ${target} auf ${instance}`,
  unmasked_mask: 'Wieder maskieren',
  unmasked_mask_label: (target, instance) => `Wieder maskieren: Regel für ${target} auf ${instance}`,
  unmasked_banner: (count, visibleToAdmins) => {
    const one = count === 1;
    const lead = one
      ? 'Eine Ihrer Regeln zum Erlauben gibt Lesezugriffe ohne Maskierung frei.'
      : `${count} Ihrer Regeln zum Erlauben geben Lesezugriffe ohne Maskierung frei.`;
    const data = `Agenten erhalten personenbezogene Daten aus ${one ? 'diesem Projekt oder Bereich' : 'diesen Projekten und Bereichen'} ungeschwärzt.`;
    const seen = visibleToAdmins ? ` Administratoren und Auditoren können ${one ? 'diese Regel' : 'diese Regeln'} sehen.` : '';
    return `${lead} ${data}${seen}`;
  },
  unmasked_banner_off: (count) =>
    `Der Server lässt keine unmaskierten Regeln zu. Lesezugriffe unter ${count === 1 ? 'Ihrer unmaskierten Regel werden' : `Ihren ${count} unmaskierten Regeln werden`} maskiert, solange das so ist.`,
  unmasked_title: (target, instance) => `Lesezugriffe auf ${target} auf ${instance} ohne Maskierung freigeben?`,
  unmasked_body:
    'Lesezugriffe, die diese Regel freigibt, werden unverändert weitergegeben: Die Erkennung für personenbezogene Daten wird nicht gefragt. Ist ein Lesezugriff einmal freigegeben, lässt sich das nicht zurücknehmen.',
  unmasked_ack:
    'Mir ist bewusst, dass personenbezogene Daten (Namen, Benutzernamen, E-Mail-Adressen und alles andere in diesem Projekt oder Bereich) ungeschwärzt bei Agents ankommen.',
  unmasked_ack_server:
    'Mir ist bewusst, dass personenbezogene Daten (Namen, Benutzernamen, E-Mail-Adressen und alles andere in diesem Projekt oder Bereich) ungeschwärzt bei Agents ankommen und dass Administratoren und Auditoren diese Regel sehen können.',
  unmasked_confirm: 'Ohne Maskierung freigeben',
  added: 'Die Regel wurde hinzugefügt.',
  removed: 'Die Regel wurde entfernt.',
  confirmed: 'Die Regeln wurden bestätigt.',
  unmasked_on: 'Die Regel gibt Lesezugriffe jetzt ohne Maskierung frei.',
  unmasked_off: 'Die Regel maskiert Lesezugriffe wieder.',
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
    unmasked_not_allowed:
      'Nur Ihre eigenen Regeln zum Erlauben, die für „Lesen“ oder „Lesen & Schreiben“ gelten, können Lesezugriffe ohne Maskierung freigeben.',
    unmasked_unacknowledged: 'Für die Freigabe ohne Maskierung ist Ihre Bestätigung nötig. Es wurde nichts geändert.',
    unmasked_disabled:
      'Dieser Server lässt keine unmaskierten Regeln zu, die Option lässt sich daher nicht einschalten. Es wurde nichts geändert.',
    other: 'Die Regeln konnten nicht gespeichert werden.',
  },
};
