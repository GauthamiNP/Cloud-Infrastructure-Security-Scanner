export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const
export type Severity = (typeof SEVERITIES)[number]

export const CATEGORIES = {
  iam: 'IAM',
  storage: 'Storage',
  network: 'Network',
  secrets: 'Secrets',
  logging: 'Logging',
  resilience: 'Resilience',
  other: 'Other',
} as const
export type Category = keyof typeof CATEGORIES

export interface Finding {
  rule_id: string
  title: string
  severity: Severity
  category: Category
  engine: 'custom' | 'checkov'
  resource: string
  file: string
  line: number
  start_line: number
  end_line: number
  why: string
  fix: string
  fix_code: string
  also_flagged_by: string[]
}

export interface Score {
  value: number
  capped_by: Severity | null
  counts: Record<Severity, number>
}

export interface ScanSummary {
  id: string
  name: string
  created_at: string
  resource_count: number
  file_count: number
  score: Score
}

export interface SourceFile {
  path: string
  content: string
}

export interface Scan extends Omit<ScanSummary, 'file_count'> {
  passed_checks: number
  suppressed_checks: number
  checkov_version: string | null
  warnings: string[]
  findings: Finding[]
  files: SourceFile[]
}

export interface Comparison {
  before: ScanSummary
  after: ScanSummary
  score_change: number
  fixed: Finding[]
  remaining: Finding[]
  new: Finding[]
}

export type ReportKind = 'pdf' | 'md' | 'json' | 'sarif'
