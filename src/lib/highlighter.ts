import type { Highlighter, ThemedToken } from 'shiki'

let highlighterPromise: Promise<Highlighter> | null = null

export function getHighlighter(): Promise<Highlighter> {
  if (!highlighterPromise) {
    // Dynamic import keeps Shiki (and its language grammars) out of the initial
    // bundle; it is fetched on first highlight and then cached by the browser.
    highlighterPromise = import('shiki').then(({ createHighlighter }) =>
      createHighlighter({
        themes: ['vesper'],
        langs: [
          'go',
          'php',
          'java',
          'javascript',
          'typescript',
          'python',
          'rust',
          'csharp',
          'kotlin',
          'swift',
          'c',
          'cpp',
        ],
      }),
    )
  }
  return highlighterPromise
}

export async function tokenizeCode(
  code: string,
  lang: string,
): Promise<ThemedToken[][]> {
  const highlighter = await getHighlighter()
  const result = highlighter.codeToTokens(code, {
    lang: lang as Parameters<Highlighter['codeToTokens']>[1]['lang'],
    theme: 'vesper',
  })
  return result.tokens
}
