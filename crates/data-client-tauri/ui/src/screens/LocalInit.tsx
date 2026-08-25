import { useState } from 'react'
import { localConnect } from '../api'

export default function LocalInit({ onDone }: { onDone: (id: string) => void }) {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [endpoint, setEndpoint] = useState('127.0.0.1:17432')

  async function initialize() {
    setBusy(true)
    setError(null)
    try {
      const conn = await localConnect()
      setEndpoint(conn.endpoint)
      onDone(conn.id)
    } catch (e) {
      setError(String(e))
    } finally {
      setBusy(false)
    }
  }

  return (
    <section>
      <p className="kicker">Local database</p>
      <h2 className="title">Initialize Local Avrora</h2>
      <p className="meta">
        Starts a separate Avrora on dedicated ports (default :17432), enrolls this device, then opens
        Security (KeyPass → 2FA → vault). This is independent of <span className="mono">make up</span>{' '}
        (:7432).
      </p>
      <div className="steps">
        <span className="on">1 Init</span>
        <span>2 Connect</span>
        <span>3 Auth &amp; KeyPass</span>
      </div>
      <p className="meta mono">{endpoint}</p>
      <div className="actions">
        <button className="btn primary" disabled={busy} onClick={() => void initialize()}>
          {busy ? 'Working…' : 'Initialize and connect'}
        </button>
      </div>
      {error && <p className="error">{error}</p>}
    </section>
  )
}
