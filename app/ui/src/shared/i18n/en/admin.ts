/** The server admin, auditor and export pages (M15 T9): the former ADMIN_TEXT, AUDITOR_TEXT, USER_AUDIT_TEXT and EXPORT_TEXT. */
export const admin = {
  /** The admin instances page (SM-4.1, SM-2.5). */
  instances: {
    title: 'Instances',
    admins_only: 'Admins only.',
    intro: 'Every user sees these instances and enters their own token for each.',
    load_failed: 'The instances could not be loaded.',
    loading: 'Loading…',
    none: 'No instance is configured.',
    add_title: 'Add an instance',
    alias: 'Alias',
    product: 'Product',
    base_url: 'Base URL',
    proxy: 'Proxy (optional: direct, system or a proxy URL)',
    org_ca: 'Use the organisation CA bundle',
    is_default: 'Default instance for this product',
    add: 'Add instance',
    added: (alias: string) => `Instance ${alias} added.`,
    remove: 'Remove',
    remove_confirm: (alias: string) =>
      `Remove the instance ${alias}? Every user's token for this instance will be deleted.`,
    removed: (alias: string) => `Instance ${alias} removed.`,
    col_url: 'URL',
    col_proxy: 'Proxy',
    col_org_ca: 'Org CA',
    col_default: 'Default',
    col_actions: 'Actions',
    none_value: '—',
    yes: 'yes',
    no: 'no',
    errors: {
      invalid:
        'The instance is not valid: check the alias (letters, digits, - and _), the product, an https:// base URL, the proxy and that the product has only one default.',
      exists: 'An instance with this alias exists already.',
      unknown: 'This instance no longer exists.',
      role: 'Admins only.',
      failed: 'The change failed. Try again.',
    },
  },
  /** The administrator rules section of the admin page (M18): deny and always-ask, for every user. */
  rules: {
    title: 'Rules for all users',
    intro:
      'A rule set here binds every user and every agent, and a user cannot override it. You can deny a request or make a person decide every time; you cannot allow one. This list shows only the rules set here: it never shows users’ own rules or which requests a rule decided.',
    loading: 'Loading the rules…',
    load_failed: 'The rules could not be loaded.',
    none: 'No administrator rule is set.',
    list_label: 'Administrator rules',
    add_title: 'Add a rule',
    added: 'The rule was added. It applies to every user now.',
    removed: 'The rule was removed. It no longer applies to anyone.',
    remove_confirm: (target: string, instance: string) =>
      `Remove the rule for ${target} on ${instance}? It stops applying to every user at once.`,
    errors: {
      invalid:
        'The rule is not valid: an administrator rule can only deny or always ask, the key must be valid and the instance must exist.',
      duplicate: 'This rule exists already.',
      not_found: 'This rule does not exist (any more).',
      uncertain:
        'The change is saved and applies to new sessions; some running sessions could not confirm it. The list was read again.',
      role: 'Admins only.',
      failed: 'The change failed. Try again.',
    },
  },
  /** The auditor page (SM-6.4, PD-257) and the banner over a user's chain. */
  auditor: {
    title: 'Auditor',
    only: 'Auditors only.',
    intro: 'Choose a user to read their audit chain. Every view is recorded in your own audit chain.',
    search: 'Search by username',
    state: 'State',
    state_all: 'All',
    state_active: 'Active',
    state_deactivated: 'Deactivated',
    loading: 'Loading…',
    load_failed: 'The users could not be loaded.',
    none: 'No user matches.',
    back: 'Back to the users',
    users: 'Users',
    recorded_view: 'Recorded view',
    banner: (username: string) =>
      `You are viewing ${username}'s audit chain. This view is recorded in your own audit chain.`,
    col_user: 'User',
    col_display_name: 'Display name',
    col_state: 'State',
    col_head: 'Latest record',
    head_none: 'none',
    shown: (shown: number, total: number) => `${shown} of ${total} users`,
  },
  /** The export panel (M14 PD-254..PD-256). */
  export: {
    title: 'Export',
    intro:
      'Exports the audit chain as a tar archive that anyone can verify offline with atlas-duck verify-export.',
    range_all: 'All records',
    range_from: 'From date (UTC)',
    start: 'Start export',
    starting: 'Starting…',
    running: (done: number, total: number) =>
      total > 0 ? `Exporting… ${done} of ${total} records` : 'Exporting…',
    done: 'The export is ready.',
    lifetime: (until: string) =>
      `The server keeps the archive until ${until} and deletes it after the first complete download.`,
    download: 'Download archive',
    downloading:
      'The download has started. When the archive has arrived completely, the server deletes it.',
    downloaded:
      'Downloaded. The server has deleted the archive. Keep the values below for the recipient; to download again, start a new export.',
    downloaded_earlier: 'This export was already downloaded and the server has deleted it. Start a new export to download again.',
    new_export: 'Start new export',
    values: 'Verification values',
    date_placeholder: 'YYYY-MM-DD',
    manifest: 'Manifest SHA-256',
    anchor: 'Anchor head',
    verify: 'Verify with',
    copy: 'Copy',
    copy_label: (what: string) => `Copy ${what}`,
    copied: 'Copied.',
    copy_failed: 'Copying failed; select the text instead.',
    out_of_band:
      'Give the recipient the manifest SHA-256 and the anchor head by another channel than the archive.',
    busy: 'An export is already running. Start again when it has finished.',
    expired: 'This export is no longer available. Start a new one.',
    failed: 'The export failed. Start a new one.',
    start_failed: 'The export could not be started. Try again.',
    bad_date: 'Enter the date as YYYY-MM-DD, or choose all records.',
  },
} as const;
