import { useEffect, useRef, useState } from 'react'
import { CATEGORIES, type Finding } from './types'

interface Props {
  findings: Finding[]
  total: number
  selected: Finding | null
  onSelect(finding: Finding | null): void
}

export function FindingList({ findings, total, selected, onSelect }: Props) {
  const open = useRef<HTMLLIElement>(null)
  useEffect(() => {
    // Keep the open finding in view when it was picked on the map or in the code.
    const list = open.current?.parentElement
    if (!list || !open.current || list.scrollHeight <= list.clientHeight) return
    const top = open.current.offsetTop - list.offsetTop
    if (top < list.scrollTop || top > list.scrollTop + list.clientHeight - 120) list.scrollTop = top
  }, [selected])

  if (!findings.length)
    return <p className="quiet none">{total ? 'No findings match these filters.' : 'Both engines found nothing to report.'}</p>
  return (
    <ul className="findings">
      {findings.map((f) => {
        const active = f === selected
        return (
          <li key={`${f.rule_id}:${f.file}:${f.resource}:${f.line}`} ref={active ? open : undefined} className={f.severity}>
            <button aria-expanded={active} onClick={() => onSelect(active ? null : f)}>
              <span className={`tag ${f.severity}`}>
                <i /> {f.severity}
              </span>
              <b>{f.title}</b>
              <span className="where">
                {f.resource} <span>{`${f.file}:${f.line}`}</span>
              </span>
            </button>
            {active && <Details finding={f} />}
          </li>
        )
      })}
    </ul>
  )
}

function Details({ finding }: { finding: Finding }) {
  const [copied, setCopied] = useState(false)
  const copy = () =>
    navigator.clipboard.writeText(finding.fix_code).then(
      () => setCopied(true),
      () => setCopied(false),
    )
  return (
    <div className="details">
      {finding.why && <p>{finding.why}</p>}
      <h3>How to fix it</h3>
      <p>{finding.fix}</p>
      {finding.fix_code && (
        <div className="fix">
          <pre>
            <code>{finding.fix_code}</code>
          </pre>
          <button onClick={() => void copy()}>{copied ? 'Copied' : 'Copy'}</button>
        </div>
      )}
      <p className="quiet small">
        {CATEGORIES[finding.category]}. Found by {finding.engine === 'custom' ? 'custom rule' : 'Checkov'}{' '}
        {finding.rule_id}
        {finding.also_flagged_by.length > 0 && ` and Checkov ${finding.also_flagged_by.join(', ')}`}.
      </p>
    </div>
  )
}
