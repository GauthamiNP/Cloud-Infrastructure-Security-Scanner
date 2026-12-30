import type { Comparison, ReportKind, Scan, ScanSummary } from './types'

/** Where scans come from: the local API, or the files of the public demo. */
export interface Backend {
  demo: boolean
  list(): Promise<ScanSummary[]>
  get(id: string): Promise<Scan>
  compare(before: string, after: string): Promise<Comparison>
  report(id: string, kind: ReportKind, baseline?: string): string
  upload(files: File[], name: string): Promise<Scan>
  scanSample(sample: 'insecure' | 'secure'): Promise<Scan>
  remove(id: string): Promise<void>
}

async function request(url: string, init?: RequestInit): Promise<Response> {
  let response: Response
  try {
    response = await fetch(url, init)
  } catch {
    throw new Error('The scanner is not responding. Check that it is still running, then try again.')
  }
  if (!response.ok) {
    const detail = await response.json().then((body) => body.detail, () => null)
    throw new Error(typeof detail === 'string' ? detail : `The request failed (${response.status}).`)
  }
  return response
}

const json = <T,>(url: string, init?: RequestInit): Promise<T> => request(url, init).then((r) => r.json())

export const live: Backend = {
  demo: false,
  list: () => json('/api/scans'),
  get: (id) => json(`/api/scans/${id}`),
  compare: (before, after) => json(`/api/compare?before=${before}&after=${after}`),
  report: (id, kind, baseline) => `/api/scans/${id}/report.${kind}${baseline ? `?baseline=${baseline}` : ''}`,
  upload: (files, name) => {
    const form = new FormData()
    form.append('name', name)
    // The path keeps modules in a folder upload apart.
    for (const file of files) form.append('files', file, file.webkitRelativePath || file.name)
    return json('/api/scans', { method: 'POST', body: form })
  },
  scanSample: (sample) => json(`/api/samples/${sample}/scan`, { method: 'POST' }),
  remove: (id) => request(`/api/scans/${id}`, { method: 'DELETE' }).then(() => undefined),
}

const readOnly = () => Promise.reject(new Error('The demo only shows sample results.'))

export const demo: Backend = {
  demo: true,
  list: () => json('./demo/scans.json'),
  get: (id) => json(`./demo/scan-${id}.json`),
  compare: (before, after) => json(`./demo/compare-${before}-${after}.json`),
  report: (id, kind, baseline) => `./demo/report-${id}${baseline ? `-since-${baseline}` : ''}.${kind}`,
  upload: readOnly,
  scanSample: readOnly,
  remove: readOnly,
}

interface HostedPage {
  use(name: 'downloads'): Promise<{ save(file: { filename: string; data: Blob }): Promise<unknown> } | null>
}

/** Save a report. A page hosted on claude.ai has to go through its own download call. */
export async function download(url: string, filename: string): Promise<void> {
  const blob = await (await request(url)).blob()
  const host = (window as { claude?: HostedPage }).claude
  if (host?.use) {
    const downloads = await host.use('downloads')
    if (!downloads) throw new Error('Downloads are not available on this page.')
    await downloads.save({ filename, data: blob })
    return
  }
  const link = document.createElement('a')
  link.href = URL.createObjectURL(blob)
  link.download = filename
  link.click()
  setTimeout(() => URL.revokeObjectURL(link.href), 10_000)
}
