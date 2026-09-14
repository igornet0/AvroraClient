import { useEffect, useMemo, useState } from 'react'
import {
  type AuthSetupInfo,
  type AvroraBackupItem,
  type SecurityStatus,
  authLogin,
  authSetupBegin,
  authSetupConfirm,
  avroraBackupCreate,
  avroraBackupList,
  avroraBackupRecover,
  avroraBackupRestore,
  avroraBackupVerify,
  dbCreate,
  disconnect,
  formatFingerprint,
  listUsbMounts,
  lock,
  securityStatus,
  unlock,
} from '../api'

type Step = 'keypass' | 'auth' | 'vault'

export default function Security({ id, onBack }: { id: string; onBack: () => void }) {
  const [status, setStatus] = useState<SecurityStatus | null>(null)
  const [usb, setUsb] = useState<string[]>([])
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  const [usbConfirmed, setUsbConfirmed] = useState(false)
  const [accessKey, setAccessKey] = useState('')
  const [totp, setTotp] = useState('')
  const [setup, setSetup] = useState<AuthSetupInfo | null>(null)
  const [usbPath, setUsbPath] = useState('')
  const [password, setPassword] = useState('')
  const [withDemo, setWithDemo] = useState(true)
  const [backupId, setBackupId] = useState('daily-01')
  const [targetId, setTargetId] = useState('restore-01')
  const [backups, setBackups] = useState<AvroraBackupItem[]>([])
  const [backupMsg, setBackupMsg] = useState<string | null>(null)

  async function reload() {
    const [st, mounts] = await Promise.all([securityStatus(id), listUsbMounts()])
    setStatus(st)
    setUsb(mounts)
    if (!usbPath && mounts[0]) setUsbPath(mounts[0])
  }

  useEffect(() => {
    reload().catch((e: unknown) => setError(String(e)))
  }, [id])

  useEffect(() => {
    if (status?.master_unlocked && status.session_active) {
      avroraBackupList(id)
        .then(setBackups)
        .catch(() => setBackups([]))
    }
  }, [id, status?.master_unlocked, status?.session_active])

  async function run(fn: () => Promise<unknown>) {
    setBusy(true)
    setError(null)
    try {
      await fn()
      await reload()
      setPassword('')
      setTotp('')
    } catch (e) {
      setError(String(e))
    } finally {
      setBusy(false)
    }
  }

  const step: Step = useMemo(() => {
    if (!usbConfirmed || !usbPath.trim()) return 'keypass'
    if (!status?.session_active) return 'auth'
    return 'vault'
  }, [usbConfirmed, usbPath, status?.session_active])

  if (!status) {
    return <p className="meta">Loading security…</p>
  }

  const conn = status.connection
  const db = conn.db_status

  return (
    <section>
      <p className="kicker">Security</p>
      <h2 className="title">{conn.label}</h2>
      <p className="meta mono">{conn.endpoint}</p>

      <div className="steps">
        <span className={step === 'keypass' ? 'on' : usbConfirmed ? 'ok' : ''}>1 KeyPass USB</span>
        <span className={step === 'auth' ? 'on' : status.session_active ? 'ok' : ''}>2 2FA</span>
        <span className={step === 'vault' ? 'on' : ''}>3 Vault</span>
      </div>

      <div className="panel">
        <p className="kicker">Identity</p>
        <p>Client: {status.device_id || '—'}</p>
        <p className="meta">
          {status.enrolled ? 'Active' : 'Not enrolled'}
          {status.session_active ? ' · session live' : ''}
        </p>
        <p className="meta fp mono">SHA256 {formatFingerprint(conn.server_fingerprint)}</p>
      </div>

      {step === 'keypass' && (
        <div className="panel">
          <p className="kicker">1 · USB KeyPass</p>
          <p className="meta">
            Insert the KeyPass flash drive first. Connection to the vault continues only after the
            USB path is confirmed. Access Key / TOTP come next.
          </p>
          <label htmlFor="usb">USB KeyPass mount</label>
          <select id="usb" value={usbPath} onChange={(e) => setUsbPath(e.target.value)}>
            <option value="">Select volume…</option>
            {usb.map((p) => (
              <option key={p} value={p}>
                {p}
              </option>
            ))}
          </select>
          <label htmlFor="usb-path">Or folder path</label>
          <input
            id="usb-path"
            value={usbPath}
            onChange={(e) => {
              setUsbPath(e.target.value)
              setUsbConfirmed(false)
            }}
            placeholder="/Volumes/KEY or ~/avrora-keypass"
          />
          <p className="meta">{status.keypass_hint}</p>
          <div className="actions">
            <button
              className="btn"
              disabled={busy}
              onClick={() => void run(async () => reload())}
            >
              Refresh mounts
            </button>
            <button
              className="btn primary"
              disabled={busy || !usbPath.trim()}
              onClick={() => setUsbConfirmed(true)}
            >
              Continue with this KeyPass
            </button>
          </div>
        </div>
      )}

      {step === 'auth' && (
        <div className="panel">
          <p className="kicker">2 · Authentication (2FA)</p>
          <p className="meta">
            KeyPass: <span className="mono">{usbPath}</span>. Now sign in with Access Key + TOTP.
          </p>
          <label htmlFor="ak">Access Key</label>
          <input
            id="ak"
            type="password"
            autoComplete="off"
            value={accessKey}
            onChange={(e) => setAccessKey(e.target.value)}
          />
          {setup && (
            <div className="stack">
              <p className="meta">Scan or enter TOTP secret</p>
              {setup.qr_png_base64 && (
                <img
                  className="qr"
                  alt="TOTP QR"
                  src={`data:image/png;base64,${setup.qr_png_base64}`}
                />
              )}
              <p className="fp mono">{setup.totp_secret}</p>
            </div>
          )}
          <label htmlFor="totp">TOTP code</label>
          <input
            id="totp"
            inputMode="numeric"
            autoComplete="one-time-code"
            value={totp}
            onChange={(e) => setTotp(e.target.value)}
          />
          <div className="actions">
            <button className="btn" disabled={busy} onClick={() => setUsbConfirmed(false)}>
              Back to KeyPass
            </button>
            <button
              className="btn"
              disabled={busy || accessKey.length < 8}
              onClick={() =>
                void run(async () => {
                  setSetup(await authSetupBegin(id, accessKey))
                })
              }
            >
              Setup TOTP
            </button>
            {setup && (
              <button
                className="btn primary"
                disabled={busy || totp.length < 6}
                onClick={() => void run(() => authSetupConfirm(id, accessKey, totp))}
              >
                Confirm setup
              </button>
            )}
            <button
              className="btn primary"
              disabled={busy || accessKey.length < 8 || totp.length < 6}
              onClick={() => void run(() => authLogin(id, accessKey, totp))}
            >
              Login
            </button>
          </div>
        </div>
      )}

      {step === 'vault' && (
        <div className="panel">
          <p className="kicker">3 · Vault</p>
          <p>
            <span className={`dot ${status.master_unlocked ? 'ok' : 'warn'}`} />
            Master Key {status.master_unlocked ? 'Unlocked' : 'Locked'}
          </p>
          <p className="meta">
            KeyPass: <span className="mono">{usbPath}</span> · Database: {db}
          </p>

          {(db === 'empty' || db === 'unknown' || db === 'locked') && (
            <>
              <label htmlFor="mp">Master Password</label>
              <input
                id="mp"
                type="password"
                autoComplete="off"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
              <p className="meta">
                Master Password unwraps the Master Key on the USB KeyPass. It is never sent to the
                server.
              </p>
            </>
          )}

          <div className="actions">
            {db === 'empty' || db === 'unknown' ? (
              <>
                <label htmlFor="demo" style={{ margin: 0 }}>
                  <input
                    id="demo"
                    type="checkbox"
                    checked={withDemo}
                    onChange={(e) => setWithDemo(e.target.checked)}
                    style={{ width: 'auto', marginRight: 8 }}
                  />
                  Include demo data
                </label>
                <button
                  className="btn primary"
                  disabled={busy || !usbPath || !password}
                  onClick={() => void run(() => dbCreate(id, usbPath, password, withDemo))}
                >
                  Create database
                </button>
              </>
            ) : db === 'locked' ? (
              <button
                className="btn primary"
                disabled={busy || !usbPath || !password}
                onClick={() => void run(() => unlock(id, usbPath, password))}
              >
                Unlock
              </button>
            ) : (
              <button className="btn" disabled={busy} onClick={() => void run(() => lock(id))}>
                Lock
              </button>
            )}
            <button className="btn" disabled={busy} onClick={() => setUsbConfirmed(false)}>
              Change KeyPass
            </button>
          </div>
        </div>
      )}

      {status.session_active && status.master_unlocked && (
        <div className="panel">
          <p className="kicker">Backup (avrora serve)</p>
          <p className="meta">
            Artifacts: {'{data_root}'}/backups/backup-{'{id}'}/. After recover: re-auth → unlock.
          </p>
          <label htmlFor="bid">Backup ID</label>
          <input id="bid" value={backupId} onChange={(e) => setBackupId(e.target.value)} />
          <label htmlFor="tid">Restore target</label>
          <input id="tid" value={targetId} onChange={(e) => setTargetId(e.target.value)} />
          <div className="actions">
            <button
              className="btn primary"
              disabled={busy}
              onClick={() =>
                void run(async () => {
                  const r = await avroraBackupCreate(id, backupId)
                  setBackupMsg(`created seq=${r[1]}`)
                  setBackups(await avroraBackupList(id))
                })
              }
            >
              Create
            </button>
            <button
              className="btn"
              disabled={busy}
              onClick={() =>
                void run(async () => {
                  const [, valid] = await avroraBackupVerify(id, backupId)
                  setBackupMsg(valid ? 'verify ok' : 'verify failed')
                })
              }
            >
              Verify
            </button>
            <button
              className="btn"
              disabled={busy}
              onClick={() =>
                void run(async () => {
                  const seq = await avroraBackupRestore(id, backupId, targetId)
                  setBackupMsg(`restored seq=${seq}`)
                })
              }
            >
              Restore
            </button>
            <button
              className="btn warn"
              disabled={busy}
              onClick={() =>
                void run(async () => {
                  await lock(id)
                  const seq = await avroraBackupRecover(id, targetId)
                  setBackupMsg(`recovered seq=${seq}; login + unlock again`)
                  await reload()
                })
              }
            >
              Recover
            </button>
          </div>
          {backupMsg && <p className="meta">{backupMsg}</p>}
          <ul>
            {backups.map((b) => (
              <li key={b.backup_id}>
                {b.backup_id} seq={b.checkpoint_sequence} valid={String(b.valid)}
              </li>
            ))}
          </ul>
        </div>
      )}

      <div className="actions">
        <button
          className="btn"
          disabled={busy}
          onClick={() =>
            void run(async () => {
              await disconnect(id)
              onBack()
            })
          }
        >
          Disconnect
        </button>
      </div>
      {error && <p className="error">{error}</p>}
    </section>
  )
}
