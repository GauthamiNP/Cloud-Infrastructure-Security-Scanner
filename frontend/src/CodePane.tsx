import { useEffect, useMemo, useRef } from 'react'
import { tokenize } from './hcl'
import { type Finding, type Scan, SEVERITIES } from './types'

interface Props {
  scan: Scan
  file: string
  selected: Finding | null
  onFile(path: string): void
  onSelect(finding: Finding): void
}

export function CodePane({ scan, file, selected, onFile, onSelect }: Props) {
  const pane = useRef<HTMLDivElement>(null)
  const source = scan.files.find((f) => f.path === file) ?? scan.files[0]!
  const lines = useMemo(() => source.content.trimEnd().split('\n').map(tokenize), [source])
  const worst = useMemo(() => {
    const byLine = new Map<number, Finding>()
    for (const f of scan.findings) {
      const other = byLine.get(f.line)
      if (f.file === source.path && (!other || SEVERITIES.indexOf(f.severity) < SEVERITIES.indexOf(other.severity)))
        byLine.set(f.line, f)
    }
    return byLine
  }, [scan, source])
  const active = selected?.file === source.path ? selected : null

  useEffect(() => {
    const box = pane.current
    const line = active && box?.querySelector<HTMLElement>(`[data-line="${active.line}"]`)
    if (box && line) box.scrollTop = line.offsetTop - box.clientHeight / 3
  }, [active, source])

  return (
    <div className="code">
      <div className="files" role="group" aria-label="Files">
        {scan.files.map((f) => (
          <button key={f.path} aria-pressed={f.path === source.path} onClick={() => onFile(f.path)}>
            {f.path}
          </button>
        ))}
      </div>
      <div className="source" ref={pane} tabIndex={0} aria-label={`Source of ${source.path}`}>
        <ol>
          {lines.map((tokens, i) => {
            const number = i + 1
            const finding = worst.get(number)
            const here = active?.line === number
            const inside = active && number >= active.start_line && number <= active.end_line
            const state = here ? `here ${active.severity}` : inside ? 'inside' : ''
            return (
              <li key={number} data-line={number} className={state}>
                {finding ? (
                  <button
                    className={`gutter ${finding.severity}`}
                    title={finding.title}
                    aria-label={`Line ${number}, ${finding.severity}: ${finding.title}`}
                    onClick={() => onSelect(finding)}
                  >
                    {number}
                  </button>
                ) : (
                  <span className="gutter">{number}</span>
                )}
                <code>
                  {tokens.map((t, n) => (
                    <span key={n} className={`t-${t.kind}`}>
                      {t.text}
                    </span>
                  ))}
                </code>
              </li>
            )
          })}
        </ol>
      </div>
    </div>
  )
}
