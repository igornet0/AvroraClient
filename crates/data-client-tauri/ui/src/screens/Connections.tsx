import { useState } from 'react'
import {
  type ConnectionSummary,
  type LocalServerStatus,
  localStart,
  localStop,
} from '../api'

export default function Connections({
  connections,
  local,
  onLocalInit,
  onRemote,
  onOpen,
  onRefresh,
}: {
  connections: ConnectionSummary[]
  local: LocalServerStatus | null
  onLocalInit: () => void
  onRemote: () => void
  onOpen: (id: string) => void
  onRefresh: () => Promise<void>
}) {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const localConn = connections.find((c) => c.kind === 'local')

  async function run(fn: () => Promise<unknown>) {
    setBusy(true)
    setError(null)
    try {
      await fn()
      await onRefresh()
    } catch (e) {
      setError(String(e))
    } finally {
      setBusy(false)
    }
  }

  return (
    <section>
      <div className="panel">
        <p className="kicker">Connections</p>
        <div className="row">
          <div>
            <h2 className="title">
              <span className={`dot ${local?.running ? 'ok' : local?.initialized ? 'warn' : ''}`} />
              Local Avrora
            </h2>
            <p className="meta mono">localhost:{local?.control_port ?? 17432}</p>
            <p className="meta">
              {local?.running
                ? 'Server running'
                : local?.initialized
                  ? 'Initialized, stopped'
                  : 'Not initialized'}
              {localConn?.enrolled ? ' · enrolled' : ''}
            </p>
          </div>
          <div className="actions">
            {!local?.initialized && (
              <button className="btn primary" onClick={onLocalInit}>
                Initialize Local Database
              </button>
            )}
            {local?.initialized && !local.running && (
              <button className="btn" disabled={busy} onClick={() => void run(localStart)}>
                Start
              </button>
            )}
            {local?.running && (
              <button className="btn" disabled={busy} onClick={() => void run(localStop)}>
                Stop
              </button>
            )}
            {localConn && (
              <button className="btn primary" onClick={() => onOpen(localConn.id)}>
                Open
              </button>
            )}
            {local?.initialized && !localConn && (
              <button className="btn primary" onClick={onLocalInit}>
                Connect
              </button>
            )}
          </div>
        </div>
      </div>

      {connections
        .filter((c) => c.kind === 'remote')
        .map((c) => (
          <div className="panel" key={c.id}>
            <div className="row">
              <div>
                <h2 className="title">{c.label}</h2>
                <p className="meta mono">{c.endpoint}</p>
                <p className="meta">
                  {c.enrolled ? 'Enrolled' : 'Not enrolled'}
                  {c.authenticated ? ' · authenticated' : ''}
                </p>
              </div>
              <button className="btn primary" onClick={() => onOpen(c.id)}>
                Open
              </button>
            </div>
          </div>
        ))}

      <div className="panel">
        <button className="btn connect-add" onClick={onRemote}>
          + Connect to server
        </button>
      </div>
      {error && <p className="error">{error}</p>}
    </section>
  )
}
