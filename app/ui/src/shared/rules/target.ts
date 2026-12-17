import type { Dict } from '../i18n';

/** What a rule's target names: a Jira project or a Confluence space (decided by the instance's product). */
export type Kind = 'jira' | 'confluence';

export const PREFIX: Record<Kind, string> = { jira: 'jira_project:', confluence: 'confluence_space:' };

/**
 * The keys core accepts (after upper-casing a-z). A personal space key (`~user`) also takes the
 * characters of a user name: `.`, `-` and `@`.
 */
export const KEY_OK: Record<Kind, RegExp> = {
  jira: /^[A-Z][A-Z0-9_]*$/,
  confluence: /^(?:[A-Z0-9_]+|~[A-Z0-9_.@-]+)$/,
};

/**
 * Uppercases a-z only, like core's `to_ascii_uppercase`: `toUpperCase` would also turn `ß` into
 * `SS` and fold `ı`, so a key core refuses would pass the check here.
 */
export const asciiUpper = (s: string): string => s.replace(/[a-z]/g, (c) => c.toUpperCase());

/** `jira_project:ABC` is a Jira project `ABC`; anything else counts as a Confluence space. */
export function splitTarget(target: string): { kind: Kind; key: string } {
  return target.startsWith(PREFIX.jira)
    ? { kind: 'jira', key: target.slice(PREFIX.jira.length) }
    : { kind: 'confluence', key: target.replace(/^confluence_space:/, '') };
}

/** The status line after a saved change of the user's rules, by what the change did (M18 D14/D16). */
export function rulesNoticeText(t: Dict, change: 'add' | 'remove' | 'confirm' | 'unmask' | 'mask'): string {
  switch (change) {
    case 'add':
      return t.rules.added;
    case 'remove':
      return t.rules.removed;
    case 'confirm':
      return t.rules.confirmed;
    case 'unmask':
      return t.rules.unmasked_on;
    case 'mask':
      return t.rules.unmasked_off;
  }
}
