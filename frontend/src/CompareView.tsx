import { useEffect, useState } from 'react'
import type { Backend } from './api'
import { ReportMenu } from './ReportMenu'
import { type Comparison, type Finding, type ScanSummary, SEVERITIES } from './types'

const PREVIEW = 10

interface Props {
  scans: ScanSummary[]
  current: string | null
  backend: Backend
}

export function CompareView({ scans, current, backend }: Props) {
  // Scans are listed newest first. By default the open scan is compared with the one before it.
  const index = Math.max(0, scans.findIndex((s) => s.id === current))
  const start = index === scans.length - 1 ? Math.max(0, index - 1) : index
  const [after, setAfter] = useState(scans[start]!.id)
  const [before, setBefore] = useState(scans[start + 1]?.id ?? '')
  const [result, setResult] = useState<Comparison | null>(null)
  const [error, setError] = useState('')

  useEffect(() => {
    let live = true
    setError('')
    if (!before || before === after) setResult(null)
    else
      backend.compare(before, after).then(
        (r) => live && setResult(r),
        (problem: Error) => live && setError(problem.message),
      )
    return () => {
      live = false
    }
  }, [backend, before, after])

  if (scans.length < 2)
    return (
      <section className="band">
        <h1>Nothing to compare yet</h1>
        <p className="quiet">Fix some findings, scan the code again, and the two scores appear here side by side.</p>
      </section>
    )
  const picker = (label: string, id: string, value: string, set: (id: string) => void) => (
    <label className="field">
      {label}
      <select id={id} value={value} onChange={(e) => set(e.target.value)}>
        {scans.map((s) => (
          <option key={s.id} value={s.id}>
            {s.name} ({s.score.value})
          </option>
        ))}
      </select>
    </label>
  )
  return (
    <>
      <section className="band pickers">
        {picker('Before', 'before', before, setBefore)}
        {picker('After', 'after', after, setAfter)}
      </section>
      {before === after && <p className="band quiet">Choose two different scans.</p>}
      {error && (
        <p className="band error" role="alert">
          {error}
        </p>
      )}
      {result && <Change result={result} backend={backend} />}
    </>
  )
}

function headline(change: number): string {
  if (!change) return 'The score did not change'
  const points = Math.abs(change) === 1 ? 'point' : 'points'
  return `The score ${change > 0 ? 'rose' : 'fell'} by ${Math.abs(change)} ${points}`
}

function Change({ result, backend }: { result: Comparison; backend: Backend }) {
  const { before, after } = result
  const most = Math.max(1, ...SEVERITIES.flatMap((s) => [before.score.counts[s], after.score.counts[s]]))
  return (
    <>
      <section className="band change">
        <div>
          <h1>{headline(result.score_change)}</h1>
          <div className="scores">
            <p className="score old">
              {before.score.value}
              <span>before</span>
            </p>
            <p className="score">
              {after.score.value}
              <span>after</span>
            </p>
          </div>
          <ReportMenu backend={backend} id={after.id} name={after.name} baseline={before.id} />
        </div>
        <table className="bars">
          <thead>
            <tr>
              <th scope="col">Findings</th>
              <th scope="col">Before</th>
              <th scope="col">After</th>
            </tr>
          </thead>
          <tbody>
            {SEVERITIES.map((s) => (
              <tr key={s}>
                <th scope="row">{s}</th>
                {[before, after].map((scan, i) => (
                  <td key={i}>
                    <div className="bar">
                      <i className={s} style={{ width: `${(scan.score.counts[s] / most) * 80}%` }} />
                      {scan.score.counts[s]}
                    </div>
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </section>
      <section className="band lists">
        <Group title="Fixed" findings={result.fixed} none="Nothing was fixed." />
        <Group title="Still open" findings={result.remaining} none="Nothing from before is still open." />
        <Group title="New" findings={result.new} none="No new findings." />
      </section>
    </>
  )
}

function Group({ title, findings, none }: { title: string; findings: Finding[]; none: string }) {
  const [all, setAll] = useState(false)
  const shown = all ? findings : findings.slice(0, PREVIEW)
  return (
    <div>
      <h2>
        {title} <span className="quiet">{findings.length}</span>
      </h2>
      {!findings.length && <p className="quiet">{none}</p>}
      <ul>
        {shown.map((f, i) => (
          <li key={i}>
            <span className={`tag ${f.severity}`}>
              <i /> {f.severity}
            </span>
            <b>{f.title}</b>
            <span className="where">{f.resource}</span>
          </li>
        ))}
      </ul>
      {shown.length < findings.length && <button onClick={() => setAll(true)}>Show all {findings.length}</button>}
    </div>
  )
}
