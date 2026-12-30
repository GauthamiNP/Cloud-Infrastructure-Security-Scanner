import { useCallback, useEffect, useState } from 'react'
import type { Backend } from './api'
import { CompareView } from './CompareView'
import { HistoryView } from './HistoryView'
import { NewScan } from './NewScan'
import { ScanView } from './ScanView'
import type { ScanSummary } from './types'

type Tab = 'scan' | 'compare' | 'history'
const TABS: Record<Tab, string> = { scan: 'Findings', compare: 'Compare', history: 'History' }

function tabFromHash(): Tab {
  const name = location.hash.slice(1)
  return name in TABS ? (name as Tab) : 'scan'
}

export function App({ backend }: { backend: Backend }) {
  const [scans, setScans] = useState<ScanSummary[] | null>(null)
  const [current, setCurrent] = useState<string | null>(null)
  const [tab, setTab] = useState<Tab>(tabFromHash)
  const [adding, setAdding] = useState(false)
  const [error, setError] = useState('')

  const load = useCallback(async () => {
    try {
      const list = await backend.list()
      setScans(list)
      setError('')
      return list
    } catch (problem) {
      setError((problem as Error).message)
      return null
    }
  }, [backend])

  useEffect(() => {
    // The demo opens on the scan with problems, a real install on the latest one.
    void load().then((list) => list && setCurrent((backend.demo ? list.at(-1) : list[0])?.id ?? null))
  }, [backend, load])

  useEffect(() => {
    const follow = () => setTab(tabFromHash())
    addEventListener('hashchange', follow)
    return () => removeEventListener('hashchange', follow)
  }, [])

  const show = (next: Tab) => {
    location.hash = next
    setTab(next)
  }
  const open = (id: string) => {
    setCurrent(id)
    show('scan')
  }
  const finished = async (id: string) => {
    await load()
    setAdding(false)
    open(id)
  }
  const removed = async (id: string) => {
    const list = await load()
    if (list && id === current) setCurrent(list[0]?.id ?? null)
  }

  const empty = scans?.length === 0
  return (
    <>
      <header className="top">
        <strong>Terraform security scanner</strong>
        {scans && !empty && (
          <nav aria-label="Views">
            {(Object.keys(TABS) as Tab[]).map((name) => (
              <a key={name} href={`#${name}`} aria-current={tab === name ? 'page' : undefined}>
                {TABS[name]}
              </a>
            ))}
          </nav>
        )}
        {scans && !empty && (
          <button className="primary" onClick={() => setAdding(true)}>
            {backend.demo ? 'Scan your own code' : 'New scan'}
          </button>
        )}
      </header>
      <main>
        {error && (
          <div className="notice band" role="alert">
            {error} <button onClick={() => void load()}>Try again</button>
          </div>
        )}
        {!scans && !error && <p className="band quiet">Loading scans…</p>}
        {empty && (
          <section className="band welcome">
            <h1>Check your Terraform before you deploy it</h1>
            <NewScan backend={backend} onDone={finished} />
          </section>
        )}
        {scans && !empty && tab === 'scan' && current && (
          <ScanView key={current} id={current} scans={scans} backend={backend} onOpen={open} />
        )}
        {scans && !empty && tab === 'compare' && <CompareView scans={scans} current={current} backend={backend} />}
        {scans && !empty && tab === 'history' && (
          <HistoryView scans={scans} backend={backend} onOpen={open} onRemoved={removed} />
        )}
      </main>
      {adding && <NewScan backend={backend} onDone={finished} onClose={() => setAdding(false)} />}
    </>
  )
}
