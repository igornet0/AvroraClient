import { useState } from 'react'
import type { DmcQueryResult } from '../../api'
import type { ClientState } from '../state'

type Props = {
  state: ClientState
  busy: boolean
  result: DmcQueryResult | null
  onExecute: (sql: string) => void
  onQuery: (sql: string) => void
}

/**
 * SQL only via dmcSqlExecute / dmcSqlQuery — never HTTP or server crates.
 * UI convenience ≠ AuthZ: Core still returns VaultLocked / AuthorizationDenied.
 */
export default function SqlConsole({ state, busy, result, onExecute, onQuery }: Props) {
  const [sql, setSql] = useState(
    "CREATE TABLE items (id BIGINT PRIMARY KEY, name TEXT);\nINSERT INTO items (id, name) VALUES (1, 'a');\nSELECT id, name FROM items;",
  )

  if (!state.authenticated || state.vault !== 'unlocked') {
    return null
  }

  function runQuery() {
    onQuery(sql.trim())
  }

  function runExecute() {
    onExecute(sql.trim())
  }

  return (
    <section className="panel">
      <p className="kicker">Database</p>
      <h2 className="title">SQL Console</h2>
      <p className="meta">Statements go through dmc-client only. No RowStore / Journal in the UI.</p>

      <label htmlFor="sql">SQL</label>
      <textarea
        id="sql"
        value={sql}
        onChange={(e) => setSql(e.target.value)}
        spellCheck={false}
      />

      <div className="actions">
        <button type="button" className="btn primary" disabled={busy || !sql.trim()} onClick={runQuery}>
          Query
        </button>
        <button type="button" className="btn" disabled={busy || !sql.trim()} onClick={runExecute}>
          Execute
        </button>
      </div>

      {result && (
        <div className="result-table-wrap">
          <p className="kicker" style={{ marginTop: 20 }}>
            Query result
          </p>
          <table className="result-table">
            <thead>
              <tr>
                {result.columns.map((c) => (
                  <th key={c}>{c}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {result.rows.map((row, i) => (
                <tr key={i}>
                  {row.cells.map((cell, j) => (
                    <td key={j} className="mono">
                      {cell.is_null ? 'NULL' : cell.value}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
          {result.rows.length === 0 && <p className="meta">No rows.</p>}
        </div>
      )}
    </section>
  )
}
