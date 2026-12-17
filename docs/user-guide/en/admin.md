---
id: admin
title: Administration
mode: server
order: 90
---

## Users and roles {#users-and-roles}

The server has three roles: user, admin and auditor. atlas-duck does not keep passwords of its own. A person signs in with their directory account, and the groups of that account decide the role. Your operator has linked one directory group to each role (`GROUP_USERS`, `GROUP_ADMINS`, `GROUP_AUDITORS`). The operator can also let every account of the directory sign in (`GROUP_USERS=*`) and name admins by username (`ATLAS_DUCK_ADMIN_USERS`). To give or take a role, change the group membership in the directory, or ask the operator to change the list of admin names. A person who is not a user cannot sign in. A role change takes effect at the person's next sign-in.

| Role | Can |
| --- | --- |
| User | Use the approval queue, store their own tokens, create API keys and read their own audit log. |
| Admin | Everything a user can, and manage the instances on the "Admin" page. They also see which users have unmasked allow rules, see [Unmasked allow rules](admin#unmasked-rules). |
| Auditor | Read the audit log of any user, see [The auditor role](auditor#auditor-role). Also sees the list of unmasked allow rules. |

Admins have no access to other users' audit logs. An admin also does not see anyone's stored token; nobody does, because atlas-duck never shows a stored token.

**Deactivating a user.** When someone leaves the organisation, the operator deactivates the account with `admin users deactivate <username>`. There is no button for this on the web pages. Deactivating is final and does the following at once: the person's sessions end, their API keys and OAuth grants are revoked, and their stored tokens are deleted. The revocation of the keys and of the OAuth grants and the deletion of the tokens are recorded in the person's audit log, and the final state of that log is anchored in the anchor chain as the user's deactivation. A deactivated person cannot sign in again, even if the directory still lists them. `admin users list` shows every user with roles, last login and state: active, deactivated or deleted.

Whether the server notices departed users by itself depends on how your operator set it up. Without a read-only directory account, the server refuses a disabled account only at its next login, and until then the person's API keys keep working. Deactivating by hand on the day someone leaves is then an operator duty. Ask your operator which case applies to you.

## Manage instances {#instances-admin}

As an admin you define the Jira and Confluence instances for everybody. Open "Admin" in the header. The page "Instances" says: "Every user sees these instances and enters their own token for each." Users do not add instances themselves, see [Instances and tokens](instances-and-tokens).

The table lists each instance with URL, Proxy, "Org CA" and "Default". To add one, fill in "Add an instance":

| Field | Meaning |
| --- | --- |
| Alias | The short name that users and agents use. Letters, digits, `-` and `_`. |
| Product | Jira or Confluence. |
| Base URL | The address of the server. It must start with `https://`. |
| Proxy (optional: direct, system or a proxy URL) | How atlas-duck reaches the server. |
| Use the organisation CA bundle | Check the server certificate against the organisation's certificate authority, which your operator has installed. Use this for servers with an internal certificate. |
| Default instance for this product | Marks the default instance of its product. A product can have only one default. |

Choose "Add instance". The messages tell you what is wrong: the alias exists already, the instance is not valid, or the change failed.

"Remove" removes an instance for everybody. atlas-duck asks first: "Remove the instance ALIAS? Every user's token for this instance will be deleted." Each user must then store a new token if the instance comes back. Removing is recorded in the audit log of each affected user.

Instances can also be managed from the command line inside the server container with `admin instances list`, `add` and `remove`.

On the same page, "Rules for all users" lets you deny a Jira project or Confluence space for everybody, or make every user decide for it; see [Rules for all users](rules#admin-rules).

## Unmasked allow rules {#unmasked-rules}

A user can let one of their allow rules release reads without masking personal data, see [Release reads without masking](rules#unmasked). Because that hands personal data to agents without a person or the detector looking at it, admins and auditors can see which rules do this. On the page "Admin", the section "Unmasked allow rules" lists them in a table: user, instance, project or space, what the rule applies to, and since when it has been unmasked. If there are none, the page says so.

The list shows nothing else: no other rule of the user, no request, and never what a rule released. Deactivated users are not listed. There are no notifications; the list is something you open. On the command line inside the server container, `rules unmasked` prints the same list.

**Viewing is recorded.** Every time you open the list, atlas-duck writes a record about it (the event `UNMASKED_RULES_LISTED`, with your role and the number of rules) in your own audit chain and an entry in the server's anchor chain. If either cannot be written, the server refuses the request and shows nothing, see `audit/read_not_recorded` in the [Error reference](error-reference#err-audit-read-not-recorded).

**What you can do.** You cannot change or remove a user's rule. To stop agents reading a project or space, set a rule for all users that denies it or always asks, see [Rules for all users](rules#admin-rules): it wins over the user's allow rule. Your operator can also switch the feature off for the whole server; the rules then stay in place but their reads are masked, see the operations documents.

## Maintenance {#maintenance}

Some work needs the server to stand still, for example restoring a backup. The operator switches the server into maintenance mode with `admin maintenance on`. While it is on, every page and request except the health probes and the metrics answers with 503, and the pages say "The server is in maintenance." Nothing is lost; try again later. The operator switches maintenance off after the work.

What the operator does is described in the operations documents that come with the server: backup and restore, rotating the master key, offboarding and the daily retention sweep. They need access to the server container and are not part of the web pages. If maintenance takes longer than expected, ask your operator.
