/**
 * Phase 7.7.8 — UI cache of dmc-client state.
 *
 * This is NOT a security authority. Core remains the source of truth.
 * Reconcile after startup / reconnect / auth / logout / vault / transport errors.
 *
 * NEVER store: Master Key, DEK, KEK, UnlockMaterial, UnlockBlob, binding key, password.
 */

import type { Dispatch, SetStateAction } from 'react'
import {
  type DmcBackupCreateResult,
  type DmcBackupInfo,
  type DmcBackupRecoverResult,
  type DmcBackupRestoreResult,
  type DmcBackupStatusResult,
  type DmcBackupVerifyResult,
  type DmcClientUiState,
  type DmcConnectRequest,
  type DmcFrontendError,
  type DmcQueryResult,
  type DmcSessionInfo,
  type DmcVaultStatusUi,
  dmcAuthenticate,
  dmcBackupCreate,
  dmcBackupList,
  dmcBackupRecover,
  dmcBackupRestore,
  dmcBackupStatus,
  dmcBackupVerify,
  dmcClientState,
  dmcConnect,
  dmcDisconnect,
  dmcInstallKeypass,
  dmcLogout,
  dmcReconcile,
  dmcReconnect,
  dmcSqlExecute,
  dmcSqlQuery,
  dmcVaultLock,
  dmcVaultStatus,
  dmcVaultUnlock,
} from '../api'
import { type UiError, mapInvokeError, uxHint } from './errors'

export type ClientState = {
  connection: 'disconnected' | 'connected'
  authenticated: boolean
  /** null = unknown (never invent locked on disconnect) */
  vault: 'locked' | 'unlocked' | null
}

export const emptyClientState = (): ClientState => ({
  connection: 'disconnected',
  authenticated: false,
  vault: null,
})

export function fromBridge(s: DmcClientUiState): ClientState {
  return {
    connection: s.connection,
    authenticated: s.authenticated,
    vault: s.vault,
  }
}

export type DmcSession = {
  state: ClientState
  session: DmcSessionInfo | null
  lastError: UiError | null
  lastHint: string | null
  queryResult: DmcQueryResult | null
  /** Last backup list / op DTOs — display only; Core decides validity. */
  backups: DmcBackupInfo[] | null
  lastBackupOp:
    | DmcBackupCreateResult
    | DmcBackupVerifyResult
    | DmcBackupRestoreResult
    | DmcBackupRecoverResult
    | DmcBackupStatusResult
    | null
  busy: boolean
}

export function initialSession(): DmcSession {
  return {
    state: emptyClientState(),
    session: null,
    lastError: null,
    lastHint: null,
    queryResult: null,
    backups: null,
    lastBackupOp: null,
    busy: false,
  }
}

type SetSession = Dispatch<SetStateAction<DmcSession>>

function applyErr(prev: DmcSession, err: unknown): DmcSession {
  const mapped = mapInvokeError(err)
  return {
    ...prev,
    lastError: mapped,
    lastHint: uxHint(mapped.code),
    busy: false,
  }
}

async function withBusy(
  set: SetSession,
  work: () => Promise<(prev: DmcSession) => DmcSession>,
) {
  set((prev) => ({ ...prev, busy: true, lastError: null, lastHint: null }))
  try {
    const patch = await work()
    set((prev) => {
      const next = patch(prev)
      return { ...next, busy: false, lastError: null, lastHint: null }
    })
  } catch (e) {
    set((prev) => applyErr(prev, e))
  }
}

export const dmcActions = {
  async reconcile(set: SetSession) {
    await withBusy(set, async () => {
      const state = fromBridge(await dmcReconcile())
      return (prev) => ({ ...prev, state })
    })
  },

  async refreshCache(set: SetSession) {
    await withBusy(set, async () => {
      const state = fromBridge(await dmcClientState())
      return (prev) => ({ ...prev, state })
    })
  },

  async connect(set: SetSession, request: DmcConnectRequest, keypassDir?: string) {
    await withBusy(set, async () => {
      if (keypassDir?.trim()) {
        await dmcInstallKeypass(keypassDir.trim())
      }
      const state = fromBridge(await dmcConnect(request))
      return (prev) => ({ ...prev, state, session: null, queryResult: null })
    })
  },

  async disconnect(set: SetSession) {
    await withBusy(set, async () => {
      const state = fromBridge(await dmcDisconnect())
      return (prev) => ({ ...prev, state, session: null, queryResult: null })
    })
  },

  async reconnect(set: SetSession) {
    await withBusy(set, async () => {
      // Contract: disconnect ≠ vault lock / logout. Re-auth + vault_status next.
      const state = fromBridge(await dmcReconnect())
      return (prev) => ({ ...prev, state, session: null, queryResult: null })
    })
  },

  async authenticate(set: SetSession, identityName: string, password: string) {
    await withBusy(set, async () => {
      const session = await dmcAuthenticate(identityName, password)
      let vault: DmcVaultStatusUi | null = null
      try {
        vault = await dmcVaultStatus()
      } catch {
        /* reconcile later */
      }
      const state: ClientState = {
        connection: 'connected',
        authenticated: true,
        vault,
      }
      return (prev) => ({ ...prev, state, session })
    })
  },

  async logout(set: SetSession) {
    await withBusy(set, async () => {
      const state = fromBridge(await dmcLogout())
      return (prev) => ({ ...prev, state, session: null, queryResult: null })
    })
  },

  async vaultUnlock(set: SetSession, password: string) {
    await withBusy(set, async () => {
      const vault = await dmcVaultUnlock(password)
      return (prev) => ({ ...prev, state: { ...prev.state, vault } })
    })
  },

  async vaultLock(set: SetSession) {
    await withBusy(set, async () => {
      const vault = await dmcVaultLock()
      return (prev) => ({ ...prev, state: { ...prev.state, vault } })
    })
  },

  async sqlExecute(set: SetSession, sql: string) {
    await withBusy(set, async () => {
      await dmcSqlExecute(sql)
      return (prev) => ({ ...prev, queryResult: null })
    })
  },

  async sqlQuery(set: SetSession, sql: string) {
    await withBusy(set, async () => {
      const queryResult = await dmcSqlQuery(sql)
      return (prev) => ({ ...prev, queryResult })
    })
  },

  async backupCreate(set: SetSession, backupId: string, includeRowstore = false) {
    await withBusy(set, async () => {
      const lastBackupOp = await dmcBackupCreate(backupId, includeRowstore)
      return (prev) => ({ ...prev, lastBackupOp })
    })
  },

  async backupVerify(set: SetSession, backupId: string) {
    await withBusy(set, async () => {
      const lastBackupOp = await dmcBackupVerify(backupId)
      return (prev) => ({ ...prev, lastBackupOp })
    })
  },

  async backupList(set: SetSession) {
    await withBusy(set, async () => {
      const backups = await dmcBackupList()
      return (prev) => ({ ...prev, backups })
    })
  },

  async backupRestore(set: SetSession, backupId: string, targetId: string) {
    await withBusy(set, async () => {
      const lastBackupOp = await dmcBackupRestore(backupId, targetId)
      return (prev) => ({ ...prev, lastBackupOp })
    })
  },

  async backupRecover(set: SetSession, targetId: string) {
    await withBusy(set, async () => {
      const lastBackupOp = await dmcBackupRecover(targetId)
      return (prev) => ({ ...prev, lastBackupOp })
    })
  },

  async backupStatus(set: SetSession, targetId: string) {
    await withBusy(set, async () => {
      const lastBackupOp = await dmcBackupStatus(targetId)
      return (prev) => ({ ...prev, lastBackupOp })
    })
  },
}

/** Dev/test helper: assert no forbidden keys in a plain object tree. */
export function assertNoSecretsInUiState(value: unknown): string[] {
  const forbidden = [
    'master_key',
    'masterKey',
    'unlockMaterial',
    'UnlockMaterial',
    'unlock_blob',
    'binding_key',
    'bindingKey',
    'dek',
    'kek',
    'keyTree',
    'KeyTree',
  ]
  const found: string[] = []
  const walk = (v: unknown, path: string) => {
    if (v == null) return
    if (typeof v === 'string') {
      const lower = v.toLowerCase()
      for (const f of forbidden) {
        if (f.length > 3 && lower.includes(f.toLowerCase())) {
          found.push(`${path}:string:${f}`)
        }
      }
      return
    }
    if (Array.isArray(v)) {
      v.forEach((item, i) => walk(item, `${path}[${i}]`))
      return
    }
    if (typeof v === 'object') {
      for (const [k, child] of Object.entries(v as Record<string, unknown>)) {
        if (forbidden.some((f) => k.toLowerCase() === f.toLowerCase())) {
          found.push(`${path}.${k}`)
        }
        walk(child, `${path}.${k}`)
      }
    }
  }
  walk(value, 'root')
  return found
}

export type { DmcFrontendError, UiError }
