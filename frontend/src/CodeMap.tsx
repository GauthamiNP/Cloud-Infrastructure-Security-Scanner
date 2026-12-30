import { useMemo, useState } from 'react'
import { type Finding, type Scan, SEVERITIES } from './types'

const MAX_FILES = 8
const WIDTH = 100
const LINE = 4

interface Props {
  scan: Scan
  findings: Finding[]
  selected: Finding | null
  onSelect(finding: Finding): void
}

/** Every file drawn as a column of its own lines, with a mark on each line that has a problem. */
export function CodeMap({ scan, findings, selected, onSelect }: Props) {
  const [hover, setHover] = useState<Finding | null>(null)
  const files = useMemo(() => {
    const count = new Map<string, number>()
    for (const f of scan.findings) count.set(f.file, (count.get(f.file) ?? 0) + 1)
    return scan.files
      .map((f) => ({ path: f.path, lines: f.content.trimEnd().split('\n'), count: count.get(f.path) ?? 0 }))
      .sort((a, b) => b.count - a.count)
      .slice(0, MAX_FILES)
  }, [scan])
  const tallest = Math.max(...files.map((f) => f.lines.length))
  // Draw the least severe first, so that a worse problem on the same line stays on top.
  const marks = findings.toSorted((a, b) => SEVERITIES.indexOf(b.severity) - SEVERITIES.indexOf(a.severity))
  const left = scan.files.length - files.length
  const label = hover ?? selected

  return (
    <figure className="map">
      <div className="columns">
        {files.map(({ path, lines }) => (
          <div key={path} className="column">
            <svg
              viewBox={`0 0 ${WIDTH} ${tallest * LINE}`}
              preserveAspectRatio="none"
              role="img"
              aria-label={`${path}: ${marks.filter((f) => f.file === path).length} problems shown`}
            >
              <path className="code-lines" d={outline(lines)} />
              {marks
                .filter((f) => f.file === path)
                .map((f) => (
                  <g
                    key={`${f.rule_id}:${f.resource}:${f.line}`}
                    className={`mark ${f.severity}${f === selected ? ' selected' : ''}`}
                    onClick={() => onSelect(f)}
                    onMouseEnter={() => setHover(f)}
                    onMouseLeave={() => setHover(null)}
                  >
                    <rect className="hit" x={0} y={(f.line - 2.5) * LINE} width={WIDTH} height={LINE * 4} />
                    <rect x={0} y={(f.line - 1.25) * LINE} width={WIDTH} height={LINE * 1.5} />
                  </g>
                ))}
            </svg>
            <span title={path}>{path.split('/').at(-1)}</span>
          </div>
        ))}
      </div>
      <figcaption>
        {label ? (
          <>
            <span className={`tag ${label.severity}`}>
              <i /> {label.severity}
            </span>{' '}
            {label.title}, {label.file} line {label.line}
          </>
        ) : (
          'Each column is a file. Marks show the lines with problems.'
        )}
        {left > 0 && ` ${left} more files are not drawn.`}
      </figcaption>
    </figure>
  )
}

function outline(lines: string[]): string {
  return lines
    .slice(0, 4000)
    .map((line, i) => {
      const text = line.trim()
      if (!text) return ''
      const start = (line.length - line.trimStart().length) * 1.6 + 2
      const end = Math.min(start + text.length * 1.3, WIDTH - 2)
      return end > start ? `M${start.toFixed(1)} ${i * LINE + 2}H${end.toFixed(1)}` : ''
    })
    .join('')
}
