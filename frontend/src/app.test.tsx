import { cleanup, render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, expect, test, vi } from 'vitest'
import type { Backend } from './api'
import { App } from './App'
import { tokenize } from './hcl'
import type { Finding, Scan, Severity } from './types'

const finding = (severity: Severity, title: string, line: number): Finding => ({
  rule_id: `R-${line}`,
  title,
  severity,
  category: 'network',
  engine: 'custom',
  resource: `aws_thing.n${line}`,
  file: 'main.tf',
  line,
  start_line: line,
  end_line: line,
  why: `Why ${title}`,
  fix: `Fix ${title}`,
  fix_code: '',
  also_flagged_by: [],
})
const counts = { critical: 1, high: 0, medium: 0, low: 1, info: 1 }
const scan: Scan = {
  id: 'a',
  name: 'First',
  created_at: '2026-01-01T00:00:00+00:00',
  resource_count: 3,
  passed_checks: 4,
  suppressed_checks: 0,
  checkov_version: '3',
  warnings: [],
  score: { value: 42, capped_by: null, counts },
  findings: [finding('critical', 'Open door', 1), finding('low', 'Dusty floor', 2), finding('info', 'Old paint', 3)],
  files: [{ path: 'main.tf', content: 'a = 1\nb = "<img src=x onerror=alert(1)>"\nc = 3\n' }],
}
const { findings: _f, files: _s, ...rest } = scan
const summary = { ...rest, file_count: 1 }

function backend(over: Partial<Backend> = {}): Backend {
  return {
    demo: false,
    list: async () => [summary],
    get: async () => scan,
    compare: vi.fn(),
    report: () => '',
    upload: vi.fn(async () => scan),
    scanSample: vi.fn(async () => scan),
    remove: vi.fn(async () => undefined),
    ...over,
  }
}

beforeEach(() => {
  location.hash = ''
})
afterEach(cleanup)

test('shows the score and explains the worst finding first', async () => {
  render(<App backend={backend()} />)
  expect(await screen.findByText('1 critical problem to fix before you deploy')).toBeTruthy()
  expect(screen.getByText('Fix Open door')).toBeTruthy()
  // Suggestions are hidden until asked for.
  expect(screen.queryByText('Old paint')).toBeNull()
})

test('filters by severity and search', async () => {
  const user = userEvent.setup()
  render(<App backend={backend()} />)
  await user.click(await screen.findByRole('button', { name: '1 info' }))
  expect(screen.getByText('Old paint')).toBeTruthy()
  await user.type(screen.getByRole('searchbox'), 'dusty')
  const list = screen.getByRole('button', { name: /Dusty floor/, expanded: false }).closest('ul')!
  expect(within(list).getAllByRole('listitem')).toHaveLength(1)
})

test('source code is shown as text, never as markup', async () => {
  render(<App backend={backend()} />)
  expect(await screen.findByText('"<img src=x onerror=alert(1)>"')).toBeTruthy()
  expect(document.querySelector('img')).toBeNull()
})

test('first run offers an upload and shows why it failed', async () => {
  const user = userEvent.setup()
  const upload = vi.fn(async () => Promise.reject(new Error('main.tf could not be read as Terraform.')))
  render(<App backend={backend({ list: async () => [], upload })} />)
  await user.click(await screen.findByRole('button', { name: 'Paste code' }))
  await user.type(screen.getByRole('textbox', { name: 'Terraform code' }), 'oops')
  await user.click(screen.getByRole('button', { name: 'Scan' }))
  expect((await screen.findByRole('alert')).textContent).toContain('could not be read')
  expect(upload).toHaveBeenCalledOnce()
})

test('deleting a scan asks first', async () => {
  const user = userEvent.setup()
  const remove = vi.fn(async () => undefined)
  location.hash = 'history'
  render(<App backend={backend({ remove })} />)
  await user.click(await screen.findByRole('button', { name: 'Delete First' }))
  expect(remove).not.toHaveBeenCalled()
  await user.click(screen.getByRole('button', { name: 'Delete this scan' }))
  expect(remove).toHaveBeenCalledWith('a')
})

test('a server that is down can be retried', async () => {
  const user = userEvent.setup()
  const list = vi.fn().mockRejectedValueOnce(new Error('Not responding.')).mockResolvedValue([])
  render(<App backend={backend({ list })} />)
  await user.click(await screen.findByRole('button', { name: 'Try again' }))
  expect(await screen.findByText('Check your Terraform before you deploy it')).toBeTruthy()
})

test.each(['resource "a" "b" { # c', '  policy = "${jsonencode({ a = "x" })}"', 'x = "unterminated', '', '\t// é 100%'])(
  'tokens add up to the line: %s',
  (line) => {
    expect(tokenize(line).map((t) => t.text).join('')).toBe(line)
  },
)
