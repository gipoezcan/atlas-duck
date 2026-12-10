import { describe, expect, it } from 'vitest';

import { de, en } from './dict';

describe('the row button labels', () => {
  for (const [lang, d] of [
    ['en', en],
    ['de', de],
  ] as const) {
    it(`${lang}_labels_name_their_row_and_contain_the_visible_text`, () => {
      const cases: [string, string, string, boolean?][] = [
        [d.server.api_keys.revoke, d.server.api_keys.revoke_label('K1'), 'K1'],
        [d.server.connected_apps.revoke, d.server.connected_apps.revoke_label('App1'), 'App1'],
        [d.server.credentials.add, d.server.credentials.add_label('al1'), 'al1'],
        [d.server.credentials.replace, d.server.credentials.replace_label('al1'), 'al1'],
        [d.server.credentials.remove, d.server.credentials.remove_label('al1'), 'al1'],
        [d.admin.instances.remove, d.admin.instances.remove_label('al1'), 'al1'],
        // The rule tables (the user's page and the admin page share this label); the verb may differ in case.
        [d.rules.remove, d.rules.remove_label('jira_project:ABC', 'al1'), 'jira_project:ABC', true],
        [d.rules.remove, d.rules.remove_label('jira_project:ABC', 'al1'), 'al1', true],
      ];
      for (const [visible, label, row, ignoreCase] of cases) {
        if (ignoreCase === true) expect(label.toLowerCase()).toContain(visible.toLowerCase());
        else expect(label).toContain(visible);
        expect(label).toContain(row);
        expect(label).not.toBe(visible);
      }
    });
  }
});
