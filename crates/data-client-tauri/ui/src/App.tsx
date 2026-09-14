import { useCallback, useEffect, useState } from 'react'
import CoreApp from './dmc/CoreApp'
import ConnectRemote from './screens/ConnectRemote'
import Connections from './screens/Connections'
import LocalInit from './screens/LocalInit'
import Security from './screens/Security'
import {
  type ConnectionSummary,
  type LocalServerStatus,
  listConnections,
  localStatus,
} from './api'

type LegacyView =
  | { name: 'home' }
  | { name: 'local' }
  | { name: 'remote' }
  | { name: 'security'; id: string }

export default function App() {
  const [mode, setMode] = useState<'core' | 'legacy'>('core')
  const [view, setView] = useState<LegacyView>({ name: 'home' })
  const [connections, setConnections] = useState<ConnectionSummary[]>([])
  const [local, setLocal] = useState<LocalServerStatus | null>(null)
  const [error, setError] = useState<string | null>(null)

  const refresh = useCallback(async () => {
    const [conns, status] = await Promise.all([listConnections(), localStatus()])
    setConnections(conns)
    setLocal(status)
  }, [])

  useEffect(() => {
    if (mode !== 'legacy') return
    refresh().catch((e: unknown) => setError(String(e)))
  }, [refresh, mode])

  return (
    <div className="app">
      <header className="top">
        <div>
          <h1 className="brand-name">Avrora</h1>
          <p className="tagline">
            {mode === 'core' ? 'Core Data Client' : 'Legacy Connection Manager'}
          </p>
        </div>
        {mode === 'legacy' && view.name !== 'home' && (
          <button className="back" onClick={() => setView({ name: 'home' })}>
            All connections
          </button>
        )}
        {mode === 'legacy' && view.name === 'home' && (
          <button className="back" onClick={() => setMode('core')}>
            Core Data Client
          </button>
        )}
      </header>

      {mode === 'core' && <CoreApp onLegacy={() => setMode('legacy')} />}

      {mode === 'legacy' && (
        <>
          {error && <p className="error">{error}</p>}
          {view.name === 'home' && (
            <Connections
              connections={connections}
              local={local}
              onLocalInit={() => setView({ name: 'local' })}
              onRemote={() => setView({ name: 'remote' })}
              onOpen={(id) => setView({ name: 'security', id })}
              onRefresh={refresh}
            />
          )}
          {view.name === 'local' && (
            <LocalInit
              onDone={(id) => {
                void refresh()
                setView({ name: 'security', id })
              }}
            />
          )}
          {view.name === 'remote' && (
            <ConnectRemote
              onDone={(id) => {
                void refresh()
                setView({ name: 'security', id })
              }}
            />
          )}
          {view.name === 'security' && (
            <Security id={view.id} onBack={() => setView({ name: 'home' })} />
          )}
        </>
      )}
    </div>
  )
}
