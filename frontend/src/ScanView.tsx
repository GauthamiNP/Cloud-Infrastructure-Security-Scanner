import { useEffect, useMemo, useState } from 'react'
import { type Backend } from './api'
import { CodeMap } from './CodeMap'
import { CodePane } from './CodePane'
import { FindingList } from './FindingList'
import { ReportMenu } from './ReportMenu'
import { CATEGORIES, type Category, type Finding, type Scan, type ScanSummary, SEVERITIES, type Severity } from './types'

interface Props {
  id: string
  scans: ScanSummary[]
  backend: Backend
  onOpen(id: string): void
}

export function ScanView({ id, scans, backend, onOpen }: Props) {
  const [scan, setScan] = useState<Scan | null>(null)
  const [error, setError] = useState('')
  useEffect(() => {
    let live = true
    backend.get(id).then(
      (result) => live && setScan(result),
      (problem: Error) => live && setError(problem.message),
    )
    return () => {
      live = false
    }
  }, [backend, id])

  if (error)
    return (
      <p className="band error" role="alert">
        {error}
      </p>
    )
  if (!scan) return <p className="band quiet">Loading results…</p>
  return <Results scan={scan} scans={scans} backend={backend} onOpen={onOpen} />
}

function headline({ score, findings }: Scan): string {
  const worst = SEVERITIES.find((s) => score.counts[s] > 0)
  if (!findings.length) return 'No problems found'
  if (worst === 'info') return 'Nothing to fix, only suggestions'
  const count = score.counts[worst!]
  if (worst === 'low') return `Only ${count} low severity ${count === 1 ? 'problem' : 'problems'} left`
  return `${count} ${worst} ${count === 1 ? 'problem' : 'problems'} to fix before you deploy`
}

function Results({ scan, scans, backend, onOpen }: Omit<Props, 'id'> & { scan: Scan }) {
  const [hidden, setHidden] = useState<ReadonlySet<Severity>>(new Set(['info']))
  const [category, setCategory] = useState<Category | ''>('')
  const [query, setQuery] = useState('')
  const [selected, setSelected] = useState<Finding | null>(scan.findings[0] ?? null)
  const [file, setFile] = useState(selected?.file ?? scan.files[0]!.path)

  const shown = useMemo(() => {
    const words = query.toLowerCase().split(/\s+/).filter(Boolean)
    return scan.findings.filter((f) => {
      const text = `${f.title} ${f.resource} ${f.file} ${f.rule_id} ${f.also_flagged_by.join(' ')}`.toLowerCase()
      return !hidden.has(f.severity) && (!category || f.category === category) && words.every((w) => text.includes(w))
    })
  }, [scan, hidden, category, query])
  const categories = (Object.keys(CATEGORIES) as Category[]).filter((c) => scan.findings.some((f) => f.category === c))

  const select = (finding: Finding | null) => {
    setSelected(finding)
    if (finding) setFile(finding.file)
  }
  const toggle = (severity: Severity) => {
    const next = new Set(hidden)
    if (!next.delete(severity)) next.add(severity)
    setHidden(next)
  }

  return (
    <>
      <section className="band summary">
        <div className="verdict">
          <label className="picker">
            <span className="sr">Scan</span>
            <select id="scan" value={scan.id} onChange={(e) => onOpen(e.target.value)}>
              {scans.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.name}
                </option>
              ))}
            </select>
          </label>
          <p className="score">
            {scan.score.value}
            <span>out of 100</span>
          </p>
          <h1>{headline(scan)}</h1>
          <p className="quiet">
            {scan.resource_count} resources in {scan.files.length} {scan.files.length === 1 ? 'file' : 'files'}.{' '}
            {scan.passed_checks} Checkov checks passed.
            {scan.suppressed_checks > 0 && ` ${scan.suppressed_checks} were skipped by comments in the code.`}
            {scan.score.capped_by && ` The score is capped while a ${scan.score.capped_by} problem is open.`}
          </p>
          <ReportMenu backend={backend} id={scan.id} name={scan.name} />
        </div>
        <CodeMap scan={scan} findings={shown} selected={selected} onSelect={select} />
      </section>

      {scan.warnings.map((warning) => (
        <p key={warning} className="band notice" role="status">
          {warning}
        </p>
      ))}

      <section className="band filters" aria-label="Filters">
        <div className="chips">
          {SEVERITIES.map((s) => (
            <button key={s} className={`chip ${s}`} aria-pressed={!hidden.has(s)} onClick={() => toggle(s)}>
              <i /> {scan.score.counts[s]} {s}
            </button>
          ))}
        </div>
        <select
          id="category"
          aria-label="Category"
          value={category}
          onChange={(e) => setCategory(e.target.value as Category | '')}
        >
          <option value="">All categories</option>
          {categories.map((c) => (
            <option key={c} value={c}>
              {CATEGORIES[c]}
            </option>
          ))}
        </select>
        <input
          id="search"
          type="search"
          aria-label="Search findings"
          placeholder="Search findings"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
      </section>

      <section className="band work">
        <FindingList findings={shown} total={scan.findings.length} selected={selected} onSelect={select} />
        <CodePane scan={scan} file={file} selected={selected} onFile={setFile} onSelect={select} />
      </section>
    </>
  )
}
