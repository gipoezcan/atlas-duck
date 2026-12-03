# atlas-duck

atlas-duck lets AI agents work with Jira and Confluence Data Center without ever holding your credentials. An agent reads issues and pages, and proposes changes. Nothing is written until you approve it, and every action is recorded in a tamper-evident audit log.

- **The agent asks, you decide.** Every write waits for your yes or no. An agent can never approve anything.
- **It always acts as you.** atlas-duck uses your own personal access token, so an agent can do no more than you can.
- **Everything is recorded.** Each request, decision and result goes into your personal audit chain.

**Docs:** the user guide is served by the internal server at <https://atlas-duck.dux.intern.gipmbh.de/docs/en/> (German: [/docs/de/](https://atlas-duck.dux.intern.gipmbh.de/docs/de/)). Its sources are in [docs/user-guide](docs/user-guide).

---

## 1. Getting started

There are two ways to use atlas-duck. Most people should use the **internal server**: nothing to install, you sign in with your normal domain account.

| | Internal server (recommended) | Desktop app |
| --- | --- | --- |
| Install | Nothing, you use it in a browser | Installer per OS |
| Sign in | Your domain username and password | No sign-in, it runs on your machine |
| Agents connect | Over the network, `https://…/mcp` | Locally, `atlas-duck mcp` |
| Approve requests | Approvals page in the browser | Approvals window from the tray |

### Use the internal server

**Address: <https://atlas-duck.dux.intern.gipmbh.de>**

1. **Sign in.** Open the address and sign in with your domain username and password, the same ones you use for Windows. Every enabled domain account can sign in. atlas-duck checks the password against the directory and never stores it.

2. **Store your Jira or Confluence token.** In Jira or Confluence, open your profile, then *Personal Access Tokens*, and create a token. In atlas-duck, open **Credentials**, choose **Add token** next to the instance, paste the token and choose **Check and save**. atlas-duck tests the token before it keeps it.
   If no instance is listed, the instances are not set up yet: ask the administrator.

3. **Create an API key for your agent.** Open **API keys**, enter a name (for example `claude-code-laptop`), tick the scopes the agent needs (`read`, `propose_write`, `scripts`), pick an expiry of 1 to 90 days and choose **Create key**. Copy the key at once: it is shown only once and starts with `adk_`.

4. **Connect your agent.** For Claude Code, run:

   ```sh
   claude mcp add --transport http atlas-duck https://atlas-duck.dux.intern.gipmbh.de/mcp \
     --header "Authorization: Bearer adk_YOUR_KEY"
   ```

   Other MCP clients take the same values in their settings file:

   ```json
   {
     "mcpServers": {
       "atlas-duck": {
         "type": "http",
         "url": "https://atlas-duck.dux.intern.gipmbh.de/mcp",
         "headers": { "Authorization": "Bearer adk_YOUR_KEY" }
       }
     }
   }
   ```

   You can skip the API key if your client supports OAuth. Add the server without the header, then sign in when the client asks: in Claude Code, run `/mcp` and choose *Authenticate*. atlas-duck shows a page "Allow an app to use atlas-duck?" where you pick the scopes. You can revoke the app later under **Connected apps**.

5. **Approve what the agent asks for.** Keep the **Approvals** page open. Each request shows what the agent wants to do and why. You approve a write, release a read result to the agent, or deny. Choose **Enable notifications** on that page to get a browser notification when something is waiting.

That is all. When something goes wrong, see [Troubleshooting](https://atlas-duck.dux.intern.gipmbh.de/docs/en/troubleshooting). The full walkthrough is [Getting started (server)](https://atlas-duck.dux.intern.gipmbh.de/docs/en/getting-started-server).

### Use the desktop app

The desktop app runs the same approval flow on your own machine, for people who cannot or do not want to use the server. It runs in the system tray. Agents on the same machine reach it with the `atlas-duck` command, which also acts as a local MCP server.

| System | Versions | Package |
| --- | --- | --- |
| Windows | Windows 10 22H2 and later, Windows 11 (x86_64) | NSIS installer |
| macOS | macOS 13 and later (arm64 and x86_64) | `.dmg` |
| Ubuntu | 22.04 and later | `.deb`, AppImage |
| Fedora | 40 and later | `.rpm`, AppImage |

Signed installers are not published yet: code signing and the v1 release checklist are still open ([docs/release/release-checklist.md](docs/release/release-checklist.md)). Unsigned test builds are attached to the latest green [`bundle` run on GitHub](https://github.com/gipoezcan/atlas-duck/actions/workflows/bundle.yml). Because they are unsigned, Windows SmartScreen and macOS Gatekeeper warn on first start. [TESTING.md](TESTING.md) shows how to get past those warnings.

After installing:

1. Start atlas-duck. The setup window walks you through the data folder, a recovery passphrase and your first Jira or Confluence instance.
2. Add your personal access token in **Settings**.
3. Choose **Install CLI to PATH** so agents can find the `atlas-duck` command.
4. Register it with your agent as a local MCP server:

   ```sh
   claude mcp add atlas-duck -- atlas-duck mcp
   ```

The **Onboarding** window has ready-made instructions to paste into your project's `CLAUDE.md` or `AGENTS.md`. See [Getting started (desktop)](https://atlas-duck.dux.intern.gipmbh.de/docs/en/getting-started-desktop) and [Agents (desktop)](https://atlas-duck.dux.intern.gipmbh.de/docs/en/agents-desktop). Installing, upgrading and removing the app is covered in [docs/user/install-and-uninstall.md](docs/user/install-and-uninstall.md).

---

## 2. Advanced features

| Feature | What it does | Read more |
| --- | --- | --- |
| **Edit and redact before deciding** | Change a proposed write before you approve it, or blank out parts of a read result before the agent sees it. The agent is told what was changed. | [Approvals: editing and redacting](https://atlas-duck.dux.intern.gipmbh.de/docs/en/approvals#edit-and-redact) |
| **Batch decisions** | Approve or deny several requests at once, with safeguards against approving something you have not opened. | [Approvals: batch decisions](https://atlas-duck.dux.intern.gipmbh.de/docs/en/approvals#batch-decisions) |
| **Rules** | Per Jira project or Confluence space: *allow* (decide without asking), *deny* (refuse at once) or *always ask*. Admins can add deny and always-ask rules for everyone, which no user can override. | [Rules](https://atlas-duck.dux.intern.gipmbh.de/docs/en/rules) |
| **Personal data masking** | When an allow rule releases a read that nobody looked at, names, emails, phone numbers, secrets and similar data are masked first by the internal detector (duck-detective). If masking fails, the read waits for you. | [Rules: personal data](https://atlas-duck.dux.intern.gipmbh.de/docs/en/rules#pii) |
| **Scripts** | An agent can run many reads as one read-only JavaScript script in an OS-confined sandbox (no writes, no files, no network) and you release only the final result. Always try a dry run first. | [Scripts](https://atlas-duck.dux.intern.gipmbh.de/docs/en/scripts) |
| **Connected apps (OAuth)** | MCP clients can sign in through your browser instead of an API key. Each grant has scopes, lasts at most 90 days and can be revoked. | [Agents (server)](https://atlas-duck.dux.intern.gipmbh.de/docs/en/agents-server#connected-apps) |
| **Audit log and export** | Verify your chain, export it, and check an export offline with `atlas-duck verify-export`. | [Audit log](https://atlas-duck.dux.intern.gipmbh.de/docs/en/audit) |
| **Auditor role** | Auditors read and export every user's chain. Each such read is itself recorded. | [Auditor](https://atlas-duck.dux.intern.gipmbh.de/docs/en/auditor) |
| **Administration** | Instances, users, roles, admin rules and maintenance. Admins never see users' tokens or audit contents. | [Administration](https://atlas-duck.dux.intern.gipmbh.de/docs/en/admin) |
| **Language and notifications** | English and German UI, browser notifications and attention settings. | [Settings](https://atlas-duck.dux.intern.gipmbh.de/docs/en/settings) |
| **Desktop backup and restore** | Back up the local audit log and settings, and restore them on a new machine with the recovery passphrase. | [Settings: backup](https://atlas-duck.dux.intern.gipmbh.de/docs/en/settings#backup) |

---

## 3. For developers and agents

### If you are an agent using atlas-duck

You reach atlas-duck over MCP: the server at `https://atlas-duck.dux.intern.gipmbh.de/mcp`, or `atlas-duck mcp` on a desktop. How it works:

- **Find operations first.** `ops_list` lists every Jira and Confluence operation and `ops_describe <op-id>` gives its parameters. `instances_list` names the instances you can use.
- **Always pass `reason`.** The human reads it when deciding. Name things the way a human would ("issue PROJ-123, field Summary"), not by internal ids.
- **`pending` means wait, not retry.** Every write, and every read not covered by a rule, waits for a human. Call `request_await` with the request id. Never submit the same request again. Use `request_list` to find an id you lost.
- **Read the answer's metadata.** `redacted`, `edited` and `meta.redactions` tell you what the human or a rule changed. Page through long results only with `meta.page.next_start`.
- **Decide on `status`, `error.code` and `error.retryable`.** Each code is explained in the [Error reference](https://atlas-duck.dux.intern.gipmbh.de/docs/en/error-reference). `needs_token`, `locked` and `denied` need the human, so do not loop on them.
- **Batch reads into a script.** `script_run` (scope `scripts`) runs many reads in the sandbox, behind a single approval. Do a dry run first. See [Scripts](https://atlas-duck.dux.intern.gipmbh.de/docs/en/scripts#running-scripts).

Full reference: [Agents (server)](https://atlas-duck.dux.intern.gipmbh.de/docs/en/agents-server#mcp-endpoint), [Agents (desktop)](https://atlas-duck.dux.intern.gipmbh.de/docs/en/agents-desktop) (CLI, MCP options and the response envelope).

### If you work on the code

atlas-duck is a Rust workspace (edition 2024, toolchain pinned in [rust-toolchain.toml](rust-toolchain.toml)) with a React/TypeScript UI. The same core runs in two front ends: a Tauri desktop app and an axum web server.

| Path | What it is |
| --- | --- |
| `crates/core` | Request lifecycle, approvals, rules, PII masking hook |
| `crates/atlassian`, `crates/registry` | Jira/Confluence Data Center adapters and the operation registry |
| `crates/convert`, `crates/preview` | Markdown ↔ storage format conversion, write previews |
| `crates/audit` | Tamper-evident audit chain, export, verification |
| `crates/ipc`, `crates/cli` | Local IPC and the `atlas-duck` CLI / stdio MCP server (desktop) |
| `crates/mcp-tools` | MCP tool definitions shared by desktop and server |
| `crates/sandbox-host`, `crates/sandbox-worker`, `crates/script-glue` | Script sandbox, per-OS confinement |
| `crates/server`, `crates/server-e2e` | Server mode (LDAPS login, API keys, OAuth, HTTP MCP) and its end-to-end tests |
| `crates/docgen` | Builds the user guide from `docs/user-guide` |
| `app/src-tauri`, `app/ui` | Desktop app shell and the shared web UI |
| `chart/`, `deployment/` | Helm chart and production values |
| `ci/` | CI checks and scripts used by both pipelines |

**Build and test.** `cargo test --workspace` runs the Rust tests. The UI lives in `app/ui` (`npm ci`, then `npm test` and `npm run build`). To run the server locally against a fake directory, follow [docs/server/local-run.md](docs/server/local-run.md).

**CI and deployment.** GitLab (`origin`, [.gitlab-ci.yml](.gitlab-ci.yml)) builds the server image and chart. Every pipeline on `master` deploys production. A branch that touches server paths gets its own review environment. A `server-vX.Y.Z` tag publishes the image and chart to the release repositories. GitHub Actions ([.github/workflows](.github/workflows)) builds and tests the desktop packages on Windows, macOS and Linux.

**Read before you change things:**

- [CONTEXT.md](CONTEXT.md): the domain vocabulary. Use these terms in code, docs and commits.
- [docs/adr](docs/adr): architecture decisions (each user's own PAT, master key, single-replica SQLite on NFS, rule exceptions, PII masking).
- [docs/superpowers/specs](docs/superpowers/specs): the design specs. The [master plan](docs/superpowers/plans/2026-10-07-atlas-duck-master-plan.md) lists the milestones and the open items.
- [docs/server](docs/server): deployment, operations runbook, backup and restore, master key rotation, OAuth, offboarding, threat model.
- [docs/user](docs/user): desktop install details, leftover paths, offboarding, threat-model limits.
- [docs/release](docs/release): the desktop release checklist and go/no-go record.

**Agents working in this repository.** Follow the vocabulary in CONTEXT.md and the existing ADRs. When you change behaviour a user can see, update the user guide in both `docs/user-guide/en` and `docs/user-guide/de`: `ci/check-user-guide.mjs` and `ci/check-i18n.mjs` fail on gaps. New tests must fail by assertion or timeout, never by hanging. Never commit secrets: `ci/check-no-secret-material.sh` runs in every pipeline.
