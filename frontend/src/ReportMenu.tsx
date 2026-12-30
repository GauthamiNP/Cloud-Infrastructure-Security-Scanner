import { useState } from 'react'
import { type Backend, download } from './api'
import type { ReportKind } from './types'

const KINDS: Record<ReportKind, string> = { pdf: 'PDF', md: 'Markdown', json: 'JSON', sarif: 'SARIF' }

interface Props {
  backend: Backend
  id: string
  name: string
  baseline?: string
}

export function ReportMenu({ backend, id, name, baseline }: Props) {
  const [message, setMessage] = useState('')
  const save = async (kind: ReportKind) => {
    setMessage('')
    const slug = name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'scan'
    try {
      await download(backend.report(id, kind, baseline), `security-report-${slug}.${kind}`)
    } catch (problem) {
      setMessage((problem as Error).message || 'The report was not saved.')
    }
  }
  return (
    <div className="report" role="group" aria-label="Download report">
      <span>Download report</span>
      {(Object.keys(KINDS) as ReportKind[]).map((kind) => (
        <button key={kind} onClick={() => void save(kind)}>
          {KINDS[kind]}
        </button>
      ))}
      {message && (
        <p className="error" role="alert">
          {message}
        </p>
      )}
    </div>
  )
}
