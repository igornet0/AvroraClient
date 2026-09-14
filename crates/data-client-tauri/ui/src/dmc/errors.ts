import type { DmcFrontendError } from '../api'

export type FrontendErrorCode = DmcFrontendError['code']

export type UiError = {
  code: FrontendErrorCode | 'Unknown'
  message: string
}

const HINTS: Record<FrontendErrorCode, string> = {
  NotConnected: 'Connect to a database first.',
  AuthenticationFailed: 'Login failed — check identity and password.',
  SessionInvalid: 'Session expired — please authenticate again.',
  VaultLocked: 'Vault is locked — unlock to run SQL.',
  UnlockFailed: 'Unlock failed — check KeyPass password.',
  AuthorizationDenied: 'Permission denied for this statement.',
  InvalidSql: 'SQL error — check the statement.',
  TransactionConflict: 'Transaction conflict — retry or rollback.',
  TransportError: 'Transport error — reconnect and reconcile.',
  BackupInvalid: 'Backup artifact is invalid — restore rejected.',
  BackupTargetNotEmpty: 'Restore target is not empty.',
  RecoveryNotReady: 'Recovery is not ready for SQL.',
  BackupNotFound: 'Backup or restore target not found.',
  InternalError: 'Something went wrong. Try again.',
}

export function uxHint(code: FrontendErrorCode | 'Unknown'): string {
  if (code === 'Unknown') return 'Unexpected error.'
  return HINTS[code]
}

/** Parse Tauri invoke rejection into stable FrontendErrorCode — never raw Rust. */
export function mapInvokeError(err: unknown): UiError {
  if (err && typeof err === 'object') {
    const o = err as Record<string, unknown>
    if (typeof o.code === 'string' && typeof o.message === 'string') {
      return {
        code: (o.code as FrontendErrorCode) || 'Unknown',
        message: sanitizeMessage(String(o.message)),
      }
    }
    // Tauri sometimes wraps as { error: FrontendError }
    if (o.error && typeof o.error === 'object') {
      return mapInvokeError(o.error)
    }
  }
  if (typeof err === 'string') {
    try {
      return mapInvokeError(JSON.parse(err))
    } catch {
      return { code: 'Unknown', message: sanitizeMessage(err) }
    }
  }
  return { code: 'InternalError', message: 'internal error' }
}

function sanitizeMessage(message: string): string {
  const lower = message.toLowerCase()
  if (
    lower.includes('master_key') ||
    lower.includes('unlockmaterial') ||
    lower.includes('binding') ||
    lower.includes('dek') ||
    lower.includes('kek')
  ) {
    return 'internal error'
  }
  return message
}
