export type TokenKind = 'comment' | 'string' | 'keyword' | 'name' | 'number' | 'plain'
export interface Token {
  kind: TokenKind
  text: string
}

const PATTERN =
  /(#.*|\/\/.*)|("(?:\\.|\$\{[^}]*\}|[^"\\])*"?)|\b(resource|data|variable|locals|module|provider|output|terraform|dynamic|true|false|null)\b|([A-Za-z_][\w-]*)(?=\s*=(?!=))|\b(\d+)\b/g
const KINDS: TokenKind[] = ['comment', 'string', 'keyword', 'name', 'number']

/** Split one line of Terraform into coloured pieces. Joined together, they are the line. */
export function tokenize(line: string): Token[] {
  const tokens: Token[] = []
  let end = 0
  for (const match of line.matchAll(PATTERN)) {
    if (match.index > end) tokens.push({ kind: 'plain', text: line.slice(end, match.index) })
    const group = match.slice(1).findIndex((g) => g !== undefined)
    tokens.push({ kind: KINDS[group] ?? 'plain', text: match[0] })
    end = match.index + match[0].length
  }
  if (end < line.length) tokens.push({ kind: 'plain', text: line.slice(end) })
  return tokens
}
