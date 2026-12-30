import { useState } from 'react'
import type { Backend } from './api'
import type { ScanSummary } from './types'

interface Props {
  scans: ScanSummary[]
  backend: Backend
  onOpen(id: string): void
  onRemoved(id: string): Promise<void>
}

export function HistoryView({ scans, backend, onOpen, onRemoved }: Props) {
  const [confirming, setConfirming] = useState('')
  const [error, setError] = useState('')
  const remove = async (id: string) => {
    try {
      await backend.remove(id)
      await onRemoved(id)
    } catch (problem) {
      setError((problem as Error).message)
    }
  }
  return (
    <section className="band">
      <h1>History</h1>
      {error && (
        <p className="error" role="alert">
          {error}
        </p>
      )}
      <ul className="history">
        {scans.map((s) => (
          <li key={s.id}>
            <span className="points">{s.score.value}</span>
            <button className="link" onClick={() => onOpen(s.id)}>
              {s.name}
            </button>
            <span className="quiet">
              {new Date(s.created_at).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })},{' '}
              {s.resource_count} resources, {s.score.counts.critical} critical, {s.score.counts.high} high
            </span>
            {!backend.demo &&
              (confirming === s.id ? (
                <span className="row">
                  <button className="danger" onClick={() => void remove(s.id)}>
                    Delete this scan
                  </button>
                  <button onClick={() => setConfirming('')}>Keep</button>
                </span>
              ) : (
                <button aria-label={`Delete ${s.name}`} onClick={() => setConfirming(s.id)}>
                  Delete
                </button>
              ))}
          </li>
        ))}
      </ul>
    </section>
  )
}
