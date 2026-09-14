/**
 * ADR-024 backup via SQL Core — dev console only (no UI screen per ADR-023).
 *
 * After Connect → Authenticate → Vault unlock in Core Data Client:
 *
 *   await __dmc.backup.create('daily-01')
 *   await __dmc.backup.verify('daily-01')
 *   await __dmc.backup.list()
 */
import {
  dmcBackupCreate,
  dmcBackupList,
  dmcBackupRecover,
  dmcBackupRestore,
  dmcBackupStatus,
  dmcBackupVerify,
  dmcClientState,
  dmcSqlExecute,
  dmcSqlQuery,
  dmcVaultStatus,
} from '../api'

declare global {
  interface Window {
    __dmc?: {
      backup: {
        create: typeof dmcBackupCreate
        verify: typeof dmcBackupVerify
        list: typeof dmcBackupList
        restore: typeof dmcBackupRestore
        recover: typeof dmcBackupRecover
        status: typeof dmcBackupStatus
      }
      sql: {
        execute: typeof dmcSqlExecute
        query: typeof dmcSqlQuery
      }
      state: typeof dmcClientState
      vaultStatus: typeof dmcVaultStatus
    }
  }
}

export function installDmcDevConsole() {
  if (typeof window === 'undefined') return
  window.__dmc = {
    backup: {
      create: dmcBackupCreate,
      verify: dmcBackupVerify,
      list: dmcBackupList,
      restore: dmcBackupRestore,
      recover: dmcBackupRecover,
      status: dmcBackupStatus,
    },
    sql: {
      execute: dmcSqlExecute,
      query: dmcSqlQuery,
    },
    state: dmcClientState,
    vaultStatus: dmcVaultStatus,
  }
  console.info(
    '[dmc] ADR-024 backup: Connect → Auth → Unlock, then __dmc.backup.create("daily-01")',
  )
}
