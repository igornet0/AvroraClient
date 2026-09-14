import { useEffect, useState } from 'react'
import AuthenticationScreen from './screens/Authentication'
import ConnectionScreen from './screens/Connection'
import SqlConsole from './screens/SqlConsole'
import VaultScreen from './screens/Vault'
import { installDmcDevConsole } from './devConsole'
import { dmcActions, initialSession, type DmcSession } from './state'

export default function CoreApp({ onLegacy }: { onLegacy: () => void }) {
  const [session, setSession] = useState<DmcSession>(initialSession)

  useEffect(() => {
    installDmcDevConsole()
    void dmcActions.reconcile(setSession)
  }, [])

  const { state, lastError, lastHint, busy, queryResult } = session

  return (
    <div className="core-flow">
      <div className="status-strip">
        <span>
          <i className={`dot ${state.connection === 'connected' ? 'ok' : ''}`} />
          {state.connection}
        </span>
        <span>
          <i className={`dot ${state.authenticated ? 'ok' : ''}`} />
          {state.authenticated ? 'authenticated' : 'anonymous'}
        </span>
        <span>
          <i
            className={`dot ${
              state.vault === 'unlocked' ? 'ok' : state.vault === 'locked' ? 'warn' : ''
            }`}
          />
          vault {state.vault ?? 'unknown'}
        </span>
        <button
          type="button"
          className="back"
          onClick={() => void dmcActions.reconcile(setSession)}
          disabled={busy}
        >
          Reconcile
        </button>
      </div>

      <ol className="flow-steps">
        <li className={state.connection === 'connected' ? 'ok' : 'on'}>Connect</li>
        <li
          className={
            state.authenticated ? 'ok' : state.connection === 'connected' ? 'on' : ''
          }
        >
          Authenticate
        </li>
        <li
          className={
            state.vault === 'unlocked' ? 'ok' : state.authenticated ? 'on' : ''
          }
        >
          Vault
        </li>
        <li className={state.vault === 'unlocked' ? 'on' : ''}>SQL</li>
      </ol>

      {lastError && (
        <p className="error" role="alert">
          <strong>{lastError.code}</strong>
          {lastHint ? ` — ${lastHint}` : ''}
          {lastError.message && lastError.message !== 'internal error' ? (
            <span className="meta"> ({lastError.message})</span>
          ) : null}
        </p>
      )}

      <ConnectionScreen
        state={state}
        busy={busy}
        onConnect={(request, keypassDir) =>
          void dmcActions.connect(setSession, request, keypassDir)
        }
        onDisconnect={() => void dmcActions.disconnect(setSession)}
        onReconnect={() => void dmcActions.reconnect(setSession)}
      />

      <AuthenticationScreen
        state={state}
        session={session.session}
        busy={busy}
        onLogin={(id, pw) => void dmcActions.authenticate(setSession, id, pw)}
        onLogout={() => void dmcActions.logout(setSession)}
      />

      <VaultScreen
        state={state}
        busy={busy}
        onUnlock={(pw) => void dmcActions.vaultUnlock(setSession, pw)}
        onLock={() => void dmcActions.vaultLock(setSession)}
      />

      <SqlConsole
        state={state}
        busy={busy}
        result={queryResult}
        onExecute={(sql) => void dmcActions.sqlExecute(setSession, sql)}
        onQuery={(sql) => void dmcActions.sqlQuery(setSession, sql)}
      />

      <p className="meta" style={{ marginTop: 28 }}>
        Backup (ADR-024): dev console only — <code>__dmc.backup.create(&apos;daily-01&apos;)</code>{' '}
        after vault unlock. Requires SQL Core (<code>dmc serve</code>), not avrora serve.
      </p>

      <p className="meta" style={{ marginTop: 8 }}>
        <button type="button" className="back" onClick={onLegacy}>
          Legacy invite connections
        </button>
      </p>
    </div>
  )
}
