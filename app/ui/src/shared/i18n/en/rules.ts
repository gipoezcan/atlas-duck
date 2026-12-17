/**
 * M18: the allow/deny rules editor, shared by the desktop's Settings and the server's rules page
 * (both modes load this namespace).
 */
export const rules = {
  title: 'Rules',
  intro:
    'A rule lets atlas-duck release a read or approve a write for one Jira project or Confluence space without asking, or refuse it without asking. Anything no rule covers still asks you. A deny rule always wins over an allow rule.',
  unconfirmed: 'Rules were changed outside atlas-duck. Allow rules stay off until you confirm them here.',
  confirm: 'Confirm the rules',
  unreadable:
    'The rules in config.toml could not be read; all requests ask until you fix or re-save them.',
  loading: 'Loading the rules',
  load_failed: 'Could not load the rules',
  retry: 'Try again',
  admin_heading: 'Set by your administrator',
  admin_note: 'These rules are read-only here.',
  user_heading: 'Your rules',
  none: 'You have no rules yet.',
  none_hint:
    'For example, allow reads of one Confluence space so its pages reach your agent without a question each time. Use the form below.',
  admin_list_label: 'Rules set by your administrator',
  user_list_label: 'Your rules',
  col_instance: 'Instance',
  col_target: 'Project or space',
  col_applies: 'Applies to',
  col_effect: 'Effect',
  col_actions: 'Actions',
  kind: {
    jira: 'Jira project',
    confluence: 'Confluence space',
  },
  applies: {
    read: 'Read',
    write: 'Write',
    read_write: 'Read & write',
  },
  effect: {
    allow: 'Allow',
    deny: 'Deny',
    always_ask: 'Always ask',
  },
  unknown_instance: 'Unknown instance',
  unknown_instance_hint:
    'No instance has this alias, so the rule has no effect until one is added. You can still remove it.',
  /** The same for a read-only (administrator) rule: the user cannot remove it. */
  unknown_instance_hint_read_only: 'No instance has this alias, so the rule has no effect until one is added.',
  remove: 'Remove',
  /** The accessible name of a row's remove button. */
  remove_label: (target: string, instance: string) => `Remove the rule for ${target} on ${instance}`,
  remove_title: (target: string, instance: string) => `Remove your rule for ${target} on ${instance}?`,
  remove_body: 'Requests this rule decided are decided by your other rules again, or ask you.',
  remove_button: 'Remove rule',
  add_heading: 'Add a rule',
  no_instances: 'Add an instance first: a rule needs one.',
  field_instance: 'Instance',
  field_key: {
    jira: 'Project key',
    confluence: 'Space key',
  },
  field_applies: 'Applies to',
  field_effect: 'Effect',
  add: 'Add rule',
  key_required: 'Enter a key.',
  key_invalid: {
    jira: 'A Jira project key starts with a letter and has only letters, digits and underscores.',
    confluence:
      'A Confluence space key has only letters, digits and underscores; a personal space starts with ~ and may also contain dots, dashes and @.',
  },
  duplicate: 'This rule exists already.',
  /** D7: an allow rule that covers writes; shown before it is saved. */
  write_allow_warning: (target: string, instance: string) =>
    `Agents will change ${target} on ${instance} without asking you: every write there is approved at once.`,
  write_allow_confirm: 'Allow writes without asking',
  write_allow_cancel: 'Cancel',
  /** ADR 0008: an allow rule that releases reads without PII masking. */
  field_unmasked: 'Release reads without masking',
  unmasked_badge: 'Unmasked',
  unmasked_off_hint: 'The server does not allow unmasked rules, so reads under this rule are masked.',
  unmasked_release: 'Release unmasked…',
  unmasked_release_label: (target: string, instance: string) => `Release unmasked: the rule for ${target} on ${instance}`,
  unmasked_mask: 'Mask reads again',
  unmasked_mask_label: (target: string, instance: string) => `Mask reads again: the rule for ${target} on ${instance}`,
  unmasked_banner: (count: number, visibleToAdmins: boolean) =>
    `${count === 1 ? 'One of your allow rules releases' : `${count} of your allow rules release`} reads without masking. Agents receive personal data from ${count === 1 ? 'this project or space' : 'these projects and spaces'} unmasked.${visibleToAdmins ? ' Admins and auditors can see these rules.' : ''}`,
  unmasked_banner_off: (count: number) =>
    `The server does not allow unmasked rules. Reads under your ${count === 1 ? 'unmasked rule are' : `${count} unmasked rules are`} masked until it does.`,
  unmasked_title: (target: string, instance: string) => `Release reads of ${target} on ${instance} without masking?`,
  unmasked_body:
    'Reads this rule releases are passed on as they are: the personal data detector is not asked. Once a read is released, nothing can take it back.',
  unmasked_ack:
    'I understand that personal data (names, user names, email addresses and anything else in this project or space) reaches agents unmasked.',
  unmasked_ack_server:
    'I understand that personal data (names, user names, email addresses and anything else in this project or space) reaches agents unmasked, and that admins and auditors can see this rule.',
  unmasked_confirm: 'Release unmasked',
  added: 'The rule was added.',
  removed: 'The rule was removed.',
  confirmed: 'The rules were confirmed.',
  unmasked_on: 'The rule now releases reads without masking.',
  unmasked_off: 'The rule masks reads again.',
  save_failed: 'The rules could not be saved.',
  /** The fixed text of a refused `rules_set`, keyed by Rust's error kind. */
  errors: {
    invalid: 'The rules were refused: a key, an effect or a repeated rule is not allowed.',
    bad_instance: 'A rule has no instance or an instance name that is too long.',
    too_many: 'There are too many rules.',
    read_only: 'config.toml is read-only, so the rules cannot be changed.',
    no_config_file: 'There is no config.toml, so the rules cannot be saved.',
    shutting_down: 'atlas-duck is shutting down; nothing was changed.',
    audit: 'The audit log could not record the change, so nothing was changed.',
    write_failed: 'config.toml could not be written; the rules stay as they were.',
    not_recorded:
      'The change was made, but the audit log could not record the new rule set. It is recorded with the next change or the next start.',
    unreadable:
      'The rules were saved, but another part of config.toml could not be read, so the rules in force did not change. Fix config.toml, then save again.',
    unmasked_not_allowed: 'Only your own allow rules that apply to Read or Read & write can release reads without masking.',
    unmasked_unacknowledged: 'Releasing reads without masking needs your acknowledgement. Nothing was changed.',
    unmasked_disabled: 'This server does not allow unmasked rules, so the option cannot be turned on. Nothing was changed.',
    other: 'The rules could not be saved.',
  },
} as const;
