import { useEffect, useState } from 'react'
import type { DmcConnectRequest } from '../../api'
import { dmcDefaultSocket } from '../../api'
import type { ClientState } from '../state'

type Props = {
  state: ClientState
  busy: boolean
  onConnect: (request: DmcConnectRequest, keypassDir?: string) => void
  onDisconnect: () => void
  onReconnect: () => void
}

export default function ConnectionScreen({
  state,
  busy,
  onConnect,
  onDisconnect,
  onReconnect,
}: Props) {
  const [mode, setMode] = useState<'local' | 'remote'>('local')
  const [socket, setSocket] = useState('')
  const [host, setHost] = useState('127.0.0.1')
  const [port, setPort] = useState('7443')
  const [caPem, setCaPem] = useState('')
  const [serverName, setServerName] = useState('127.0.0.1')
  const [development, setDevelopment] = useState(true)
  const [keypassDir, setKeypassDir] = useState('')

  useEffect(() => {
    void dmcDefaultSocket().then(setSocket).catch(() => setSocket('/tmp/avrora/avrora.sock'))
  }, [])

  function submit() {
    if (mode === 'local') {
      onConnect({ mode: 'local', socket: socket.trim() }, keypassDir)
      return
    }
    onConnect(
      {
        mode: 'remote',
        host: host.trim(),
        port: Number(port) || 0,
        ca_pem: caPem,
        server_name: serverName.trim() || undefined,
        development,
      },
      keypassDir,
    )
  }

  const connected = state.connection === 'connected'

  return (
    <section className="panel">
      <p className="kicker">Connection</p>
      <h2 className="title">{connected ? 'Connected' : 'Connect'}</h2>
      <p className="meta">
        Local IPC or remote TLS — same client API afterward. UI cache is not Core security state.
      </p>

      {!connected && (
        <div className="stack" style={{ marginTop: 16 }}>
          <div className="actions">
            <button
              type="button"
              className={`btn ${mode === 'local' ? 'primary' : ''}`}
              onClick={() => setMode('local')}
            >
              Local
            </button>
            <button
              type="button"
              className={`btn ${mode === 'remote' ? 'primary' : ''}`}
              onClick={() => setMode('remote')}
            >
              Remote
            </button>
          </div>

          {mode === 'local' ? (
            <>
              <label htmlFor="socket">Unix socket path</label>
              <input
                id="socket"
                className="mono"
                value={socket}
                onChange={(e) => setSocket(e.target.value)}
                autoComplete="off"
              />
            </>
          ) : (
            <>
              <label htmlFor="host">Host</label>
              <input
                id="host"
                value={host}
                onChange={(e) => setHost(e.target.value)}
                autoComplete="off"
              />
              <label htmlFor="port">Port</label>
              <input
                id="port"
                value={port}
                onChange={(e) => setPort(e.target.value)}
                autoComplete="off"
              />
              <label htmlFor="serverName">TLS server name</label>
              <input
                id="serverName"
                value={serverName}
                onChange={(e) => setServerName(e.target.value)}
                autoComplete="off"
              />
              <label htmlFor="ca">CA PEM</label>
              <textarea
                id="ca"
                value={caPem}
                onChange={(e) => setCaPem(e.target.value)}
                placeholder="-----BEGIN CERTIFICATE-----"
                spellCheck={false}
              />
              <label className="check-row">
                <input
                  type="checkbox"
                  checked={development}
                  onChange={(e) => setDevelopment(e.target.checked)}
                />
                Development TLS policy
              </label>
            </>
          )}

          <label htmlFor="keypass">KeyPass directory (optional, sealed bundle on disk)</label>
          <input
            id="keypass"
            className="mono"
            value={keypassDir}
            onChange={(e) => setKeypassDir(e.target.value)}
            placeholder="/path/to/db.keypass"
            autoComplete="off"
          />

          <div className="actions">
            <button type="button" className="btn primary" disabled={busy} onClick={submit}>
              Connect
            </button>
          </div>
        </div>
      )}

      {connected && (
        <div className="actions">
          <button type="button" className="btn" disabled={busy} onClick={onReconnect}>
            Reconnect
          </button>
          <button type="button" className="btn" disabled={busy} onClick={onDisconnect}>
            Disconnect
          </button>
        </div>
      )}
    </section>
  )
}
