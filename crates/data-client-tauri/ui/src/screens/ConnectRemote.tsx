import { useState } from 'react'
import {
  type InviteV1,
  connectWithInvite,
  formatFingerprint,
  pickInviteFile,
  previewInvite,
} from '../api'

function buildInviteFromFields(fields: {
  server: string
  port: string
  token: string
  fingerprint: string
  caPem: string
}): string {
  return JSON.stringify(
    {
      version: 1,
      server: fields.server.trim(),
      port: Number(fields.port),
      bootstrap_token: fields.token.trim(),
      ca_pem: fields.caPem.trim(),
      server_fingerprint: fields.fingerprint.trim().toLowerCase(),
    },
    null,
    2,
  )
}

export default function ConnectRemote({ onDone }: { onDone: (id: string) => void }) {
  const [mode, setMode] = useState<'json' | 'fields'>('json')
  const [raw, setRaw] = useState('')
  const [server, setServer] = useState('127.0.0.1')
  const [port, setPort] = useState('7432')
  const [token, setToken] = useState('')
  const [fingerprint, setFingerprint] = useState('')
  const [caPem, setCaPem] = useState('')
  const [invite, setInvite] = useState<InviteV1 | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  function currentJson() {
    if (mode === 'json') return raw
    return buildInviteFromFields({ server, port, token, fingerprint, caPem })
  }

  async function validate() {
    setBusy(true)
    setError(null)
    try {
      const json = currentJson()
      if (mode === 'fields') setRaw(json)
      setInvite(await previewInvite(json))
    } catch (e) {
      setInvite(null)
      setError(String(e))
    } finally {
      setBusy(false)
    }
  }

  async function openFile() {
    setError(null)
    try {
      const text = await pickInviteFile()
      if (!text) return
      setMode('json')
      setRaw(text)
      setInvite(await previewInvite(text))
    } catch (e) {
      setError(String(e))
    }
  }

  async function connect() {
    setBusy(true)
    setError(null)
    try {
      const conn = await connectWithInvite(currentJson())
      onDone(conn.id)
    } catch (e) {
      setError(String(e))
    } finally {
      setBusy(false)
    }
  }

  return (
    <section>
      <p className="kicker">Remote / make up</p>
      <h2 className="title">Connect to Server</h2>
      <p className="meta">
        Bootstrap token is part of the Invite JSON (<span className="mono">bootstrap_token</span>
        ). After <span className="mono">make init</span> / <span className="mono">make invite</span>,
        paste the whole JSON or fill the fields below. Token is one-shot.
      </p>

      <div className="actions">
        <button
          className={`btn ${mode === 'json' ? 'primary' : ''}`}
          onClick={() => setMode('json')}
        >
          Invite JSON
        </button>
        <button
          className={`btn ${mode === 'fields' ? 'primary' : ''}`}
          onClick={() => setMode('fields')}
        >
          Server + token fields
        </button>
      </div>

      {mode === 'json' ? (
        <>
          <label htmlFor="invite">Invite JSON (includes bootstrap_token)</label>
          <textarea
            id="invite"
            value={raw}
            onChange={(e) => {
              setRaw(e.target.value)
              setInvite(null)
            }}
            placeholder={
              '{\n  "version": 1,\n  "server": "127.0.0.1",\n  "port": 7432,\n  "bootstrap_token": "AVR-…",\n  "ca_pem": "-----BEGIN CERTIFICATE-----\\n…",\n  "server_fingerprint": "…"\n}'
            }
          />
        </>
      ) : (
        <div className="stack">
          <label htmlFor="host">Server</label>
          <input id="host" value={server} onChange={(e) => setServer(e.target.value)} />
          <label htmlFor="port">Port</label>
          <input id="port" value={port} onChange={(e) => setPort(e.target.value)} />
          <label htmlFor="token">Bootstrap token</label>
          <input
            id="token"
            className="mono"
            value={token}
            onChange={(e) => setToken(e.target.value)}
            placeholder="AVR-…"
          />
          <label htmlFor="fp">Server fingerprint (SHA-256 hex)</label>
          <input
            id="fp"
            className="mono"
            value={fingerprint}
            onChange={(e) => setFingerprint(e.target.value)}
          />
          <label htmlFor="ca">CA certificate PEM</label>
          <textarea
            id="ca"
            value={caPem}
            onChange={(e) => setCaPem(e.target.value)}
            placeholder="-----BEGIN CERTIFICATE-----"
          />
        </div>
      )}

      <div className="actions">
        <button className="btn" onClick={() => void openFile()}>
          Open invite.json file
        </button>
        <button className="btn" disabled={busy} onClick={() => void validate()}>
          Validate
        </button>
      </div>

      {invite && (
        <div className="panel">
          <p className="kicker">Verified invite</p>
          <p className="title">
            {invite.server}:{invite.port}
          </p>
          <p className="meta">Bootstrap token</p>
          <p className="fp mono">{invite.bootstrap_token}</p>
          <p className="meta">TLS fingerprint</p>
          <p className="fp mono">{formatFingerprint(invite.server_fingerprint)}</p>
          <p className="fp mono">{invite.server_fingerprint}</p>
          <div className="actions">
            <button className="btn primary" disabled={busy} onClick={() => void connect()}>
              {busy ? 'Connecting…' : 'Connect'}
            </button>
          </div>
        </div>
      )}
      {error && <p className="error">{error}</p>}
    </section>
  )
}
