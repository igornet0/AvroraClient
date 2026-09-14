import { useState, type FormEvent } from 'react'
import type { ClientState } from '../state'
import type { DmcSessionInfo } from '../../api'

type Props = {
  state: ClientState
  session: DmcSessionInfo | null
  busy: boolean
  onLogin: (identity: string, password: string) => void
  onLogout: () => void
}

export default function AuthenticationScreen({
  state,
  session,
  busy,
  onLogin,
  onLogout,
}: Props) {
  const [identity, setIdentity] = useState('analyst')
  const [password, setPassword] = useState('')

  if (state.connection !== 'connected') {
    return null
  }

  function submit(e: FormEvent) {
    e.preventDefault()
    const pw = password
    setPassword('')
    onLogin(identity.trim(), pw)
  }

  return (
    <section className="panel">
      <p className="kicker">Authentication</p>
      <h2 className="title">{state.authenticated ? 'Signed in' : 'Login'}</h2>
      <p className="meta">AuthSession only — does not unlock the vault.</p>

      {state.authenticated ? (
        <div className="stack" style={{ marginTop: 12 }}>
          {session && (
            <p className="meta mono">
              identity {session.identity_id}
              <br />
              session {session.session_id}
            </p>
          )}
          <div className="actions">
            <button type="button" className="btn" disabled={busy} onClick={onLogout}>
              Logout
            </button>
          </div>
        </div>
      ) : (
        <form className="stack" style={{ marginTop: 12 }} onSubmit={submit}>
          <label htmlFor="identity">Identity</label>
          <input
            id="identity"
            value={identity}
            onChange={(e) => setIdentity(e.target.value)}
            autoComplete="username"
          />
          <label htmlFor="auth-password">Password</label>
          <input
            id="auth-password"
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoComplete="current-password"
          />
          <div className="actions">
            <button type="submit" className="btn primary" disabled={busy || !identity.trim()}>
              Authenticate
            </button>
          </div>
        </form>
      )}
    </section>
  )
}
