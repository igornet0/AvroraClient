import { useState, type FormEvent } from 'react'
import type { ClientState } from '../state'

type Props = {
  state: ClientState
  busy: boolean
  onUnlock: (password: string) => void
  onLock: () => void
}

/**
 * Unlock UI: password → Tauri → Rust KeyPassHandle → UnlockBlob → Core.
 * Password must never enter Redux, localStorage, URL, or logs.
 */
export default function VaultScreen({ state, busy, onUnlock, onLock }: Props) {
  const [password, setPassword] = useState('')

  if (!state.authenticated) {
    return null
  }

  function submit(e: FormEvent) {
    e.preventDefault()
    const pw = password
    setPassword('')
    onUnlock(pw)
  }

  const unlocked = state.vault === 'unlocked'

  return (
    <section className="panel">
      <p className="kicker">Vault</p>
      <h2 className="title">
        {state.vault === null && 'Vault status unknown'}
        {state.vault === 'locked' && 'Locked'}
        {state.vault === 'unlocked' && 'Unlocked'}
      </h2>
      <p className="meta">
        Vault axis is independent of AuthSession. Lock does not log you out.
      </p>

      {unlocked ? (
        <div className="actions">
          <button type="button" className="btn" disabled={busy} onClick={onLock}>
            Lock vault
          </button>
        </div>
      ) : (
        <form className="stack" style={{ marginTop: 12 }} onSubmit={submit}>
          <label htmlFor="vault-password">KeyPass password</label>
          <input
            id="vault-password"
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoComplete="off"
            data-lpignore="true"
          />
          <div className="actions">
            <button type="submit" className="btn primary" disabled={busy || !password}>
              Unlock
            </button>
          </div>
        </form>
      )}
    </section>
  )
}
