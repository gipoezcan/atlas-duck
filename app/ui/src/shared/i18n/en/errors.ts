import type { CmdErrorKind, DecisionErrorKind, EnvelopeErrorCode } from '../errors';
import type { ServerErrorCode } from '../../../server/http';

/** Texts for the closed error-code sets of Rust (checked by ci/check-i18n.mjs). */
export const errors = {
  /** `ErrorCode::ALL` (crates/ipc/src/envelope.rs). */
  envelope: {
    usage: 'The request was not valid.',
    validation: 'The request did not pass validation.',
    markdown_placeholders: 'The text contains placeholders that cannot be sent as written.',
    op_unsupported_by_instance: 'This instance does not support the operation.',
    internal: 'An internal error occurred.',
    audit_failure: 'The audit log could not be written, so nothing was done.',
    audit_storage_low: 'Storage for the audit log is almost full.',
    busy: 'Another operation is running. Try again in a moment.',
    unreachable: 'The command line could not reach the app.',
    server_identity: 'The program that answered is not the app of your user.',
    protocol_mismatch: 'The command line and the app speak protocol versions that do not fit.',
    upstream_http: 'The instance answered with an error.',
    upstream_network: 'The connection to the instance failed.',
    upstream_unavailable: 'The instance is not available right now.',
    upstream_unknown_outcome: 'It is not known whether the instance carried out the request.',
    result_too_large: 'The result is too large to return.',
    needs_token: 'A token is needed for this instance.',
    locked: 'The app is locked.',
    not_configured: 'This instance is not set up yet.',
    script_syntax: 'The script has a syntax error.',
    script_limit: 'The script hit a limit and was stopped.',
    sandbox_unavailable: 'The script sandbox is not available.',
    result_evicted: 'The result is no longer stored.',
    denied: 'The request was denied.',
    denied_by_rule: 'Denied by a rule.',
    resolution_failed: 'The request could not be resolved.',
    expired: 'The request expired.',
    cancelled: 'The request was cancelled.',
    abandoned: 'The request was abandoned.',
    unknown_request: 'There is no such request.',
    protocol_error: 'The app and the command line tool could not agree on a message.',
  },
  /** `CmdError` kinds (crates/server/src/cmd.rs). */
  cmd: {
    invalid_argument: 'The request contains an invalid value.',
    not_found: 'Not found.',
    release_blocked: 'This request cannot be released.',
    unknown_command: 'Unknown command.',
    not_ready: 'The store is not ready yet.',
    audit_unreadable: 'An audit entry could not be read.',
    audit_failed: 'The audit log could not be read.',
    internal: 'An internal error occurred.',
  },
  /** `DecisionError` kinds (crates/core/src/decision/mod.rs); the window keeps its fixed action texts. */
  decision: {
    stale: 'The request changed in the meantime. Re-read the queue.',
    invalid: 'The decision is not allowed for this request.',
    edit_rejected: 'The edit was refused.',
    audit: 'The decision could not be recorded in the audit log, so nothing was done.',
    batch_rejected: 'The batch was rejected and nothing was decided.',
    cancelled: 'The decision was cancelled.',
    not_decidable: 'The request is not waiting for a decision.',
  },
  /** `ApiError` codes (crates/server/src/errors.rs). */
  server: {
    'auth/invalid_credentials': 'The username or password is wrong.',
    'auth/empty_password': 'Enter a password.',
    'auth/directory_unavailable': 'The directory cannot be reached. Try again later.',
    'auth/not_permitted': 'This account may not use atlas-duck.',
    'auth/no_session': 'Sign in first.',
    'auth/session_expired': 'The session expired. Sign in again.',
    'auth/csrf_mismatch': 'The request token does not match the session. Reload the page.',
    'auth/origin_mismatch': 'The request comes from another origin.',
    'auth/role_required': 'This needs a role the account does not have.',
    'auth/bearer_not_accepted': 'API keys cannot be used here.',
    'auth/api_key_invalid': 'The API key is not valid.',
    'auth/scope_missing': 'The API key lacks the scope this needs.',
    'auth/rate_limited': 'Too many failed sign-ins. Try again later.',
    'api/bad_request': 'The request is malformed.',
    'api/not_found': 'Not found.',
    'api/unknown_command': 'Unknown command.',
    'api/body_too_large': 'The request body is too large.',
    'api/too_many_streams': 'Too many open event streams.',
    'instance/invalid': 'The instance is not valid.',
    'instance/exists': 'An instance with this alias exists.',
    'instance/unknown': 'No instance has this alias.',
    'pat/check_failed': 'The token was refused by the instance.',
    'pat/instance_unreachable': 'The instance cannot be reached.',
    'api_key/limit_reached': 'You already have the maximum of 25 active keys. Revoke one first.',
    'api_key/expiry_out_of_range': 'The expiry must be a whole number of days from 1 to 90.',
    'api_key/name_invalid': 'The name must be 1 to 64 characters, without control characters.',
    'api_key/scope_invalid': 'Choose at least one scope.',
    'rules/invalid': 'The rules were refused: a key, an effect or a repeated rule is not allowed.',
    'rules/duplicate': 'This rule exists already.',
    'rules/not_found': 'This rule does not exist (any more).',
    'rules/read_only': 'The rules cannot be changed right now.',
    'rules/not_recorded':
      'The rules were changed, but the change could not be recorded yet. It is recorded with the next change or the next start.',
    'rules/uncertain':
      'The change could not be confirmed and may take effect later. Reload to see the saved rules.',
    'rules/unmasked_unacknowledged':
      'Releasing reads without masking needs your acknowledgement. Nothing was changed.',
    'store/unavailable': 'The store is not available.',
    'oauth/disabled': 'OAuth is not enabled on this server.',
    'oauth/request_unknown': 'This authorization request is unknown.',
    'oauth/request_expired': 'This authorization request expired. Start again from the app.',
    'oauth/grant_unknown': 'No such connected app.',
    'audit/user_unknown': 'No such user.',
    'audit/read_not_recorded': 'The read could not be recorded, so nothing was read. Try again later.',
    'audit/export_busy': 'An export is already running. Try again when it has finished.',
    'audit/export_unknown': 'No such export.',
    'audit/export_expired': 'This export is no longer available. Start a new one.',
    'audit/export_failed': 'The export failed. Start a new one.',
    'server/maintenance': 'The server is in maintenance.',
    internal: 'An internal error occurred.',
  },
  /** Shown for a code this version does not know (a newer server); `''` when there is none. */
  generic: (code: string) => (code === '' ? 'Something went wrong.' : `Something went wrong (${code}).`),
} as const satisfies {
  envelope: Record<EnvelopeErrorCode, string>;
  cmd: Record<CmdErrorKind, string>;
  decision: Record<DecisionErrorKind, string>;
  server: Record<ServerErrorCode, string>;
  generic: (code: string) => string;
};
