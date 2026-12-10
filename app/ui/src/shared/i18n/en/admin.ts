/** The server admin, auditor and export pages (M15 T9): the former ADMIN_TEXT, AUDITOR_TEXT, USER_AUDIT_TEXT and EXPORT_TEXT. */
export const admin = {
  /** The admin instances page (SM-4.1, SM-2.5). */
  instances: {
    title: 'Instances',
    admins_only: 'Admins only.',
    section_title: 'Jira and Confluence instances',
    intro: 'Every user sees these instances and enters their own token for each.',
    list_label: 'Configured instances',
    product_name: {
      jira: 'Jira',
      confluence: 'Confluence',
    },
    load_failed: 'The instances could not be loaded.',
    loading: 'Loading…',
    none: 'No instance is configured.',
    add_title: 'Add an instance',
    alias: 'Alias',
    product: 'Product',
    base_url: 'Base URL',
    alias_hint: 'Up to 64 characters: letters, digits, dot, dash and underscore. Users and agents see it.',
    base_url_hint: 'The https:// address users open in the browser, including a context path if there is one.',
    base_url_placeholder: {
      jira: 'https://jira.example.com',
      confluence: 'https://confluence.example.com/wiki',
    },
    proxy: 'Proxy (optional)',
    proxy_hint: 'Empty: the server’s proxy setting. direct: no proxy. Otherwise host:port.',
    proxy_placeholder: 'proxy.example.com:8080',
    no_test:
      'atlas-duck does not test the connection when you add an instance. It is first used when a user stores a token for it.',
    org_ca: 'Use the organisation CA bundle',
    is_default: 'Default instance for this product',
    add: 'Add instance',
    added: (alias: string) => `Instance ${alias} added.`,
    remove: 'Remove',
    /** Starts with the visible text (WCAG 2.5.3). */
    remove_label: (alias: string) => `Remove: ${alias}`,
    remove_confirm: (alias: string) =>
      `Remove the instance ${alias}? Every user's token for this instance will be deleted.`,
    removed: (alias: string) => `Instance ${alias} removed.`,
    col_url: 'URL',
    col_proxy: 'Proxy',
    col_org_ca: 'Org CA',
    col_default: 'Default for product',
    make_default: 'Make default',
    make_default_label: (alias: string, product: string) => `Make default: ${alias} (${product})`,
    default_set: (alias: string, product: string) =>
      `${alias} is now the default ${product} instance. Users’ tokens are unchanged.`,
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
      alias_required: 'Enter an alias.',
      alias_invalid: 'An alias has 1 to 64 characters: letters, digits, dot, dash and underscore.',
      url_required: 'Enter the base URL.',
      url_invalid: 'Enter a full address, for example https://jira.example.com.',
      url_https: 'The base URL must start with https://.',
      url_dots: 'The base URL takes no “.” or “..” path segments.',
      url_extra: 'The base URL takes no user name, password, query (?) or fragment (#).',
      proxy_invalid: 'Enter direct or host:port, for example proxy.example.com:8080: no http://, user name or path.',
      default_taken: (alias: string, product: string) =>
        `${alias} is already the default ${product} instance. Add this one without ticking the default box, then choose Make default in the list.`,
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
      `You are viewing ${username}'s audit chain. Every view is recorded in your own audit chain.`,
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
    done: 'The export is ready. It can be downloaded once.',
    download: 'Download',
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
    bad_date: 'Enter a date, or choose all records.',
  },
} as const;
