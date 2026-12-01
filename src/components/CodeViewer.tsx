import { useEffect, useState } from 'react'
import type { ThemedToken } from 'shiki'
import { tokenizeCode } from '../lib/highlighter'

interface CodeViewerProps {
  code: string
  language: string
  languageLabel?: string
  interactive?: boolean
  selectedLines?: number[]
  onChangeSelectedLines?: (lines: number[]) => void
  revealedVulnerableLines?: number[]
  showReveal?: boolean
  fontSize?: 'sm' | 'base'
}

export function CodeViewer({
  code,
  language,
  languageLabel,
  interactive = false,
  selectedLines = [],
  onChangeSelectedLines,
  revealedVulnerableLines = [],
  showReveal = false,
  fontSize = 'base',
}: CodeViewerProps) {
  const [tokenized, setTokenized] = useState<{
    key: string
    lines: ThemedToken[][]
  } | null>(null)
  const [lastClickedLine, setLastClickedLine] = useState<number | null>(null)
  const [copied, setCopied] = useState(false)

  const tokenKey = `${language}\0${code}`
  const tokens = tokenized?.key === tokenKey ? tokenized.lines : null

  useEffect(() => {
    let active = true
    tokenizeCode(code, language)
      .then((res) => {
        if (active) setTokenized({ key: tokenKey, lines: res })
      })
      .catch(() => {
        if (active) setTokenized(null)
      })
    return () => {
      active = false
    }
  }, [code, language, tokenKey])

  useEffect(() => {
    if (!interactive || !onChangeSelectedLines || showReveal) return
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && selectedLines.length > 0) {
        onChangeSelectedLines([])
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [interactive, onChangeSelectedLines, showReveal, selectedLines.length])

  const rawLines = code.split('\n')
  const selectedSet = new Set(selectedLines)
  const vulnSet = new Set(revealedVulnerableLines)

  const handleLineClick = (lineNumber: number, shiftKey: boolean) => {
    if (!interactive || !onChangeSelectedLines || showReveal) return

    const next = new Set(selectedLines)

    if (shiftKey && lastClickedLine !== null) {
      const start = Math.min(lastClickedLine, lineNumber)
      const end = Math.max(lastClickedLine, lineNumber)
      for (let i = start; i <= end; i += 1) {
        next.add(i)
      }
    } else if (next.has(lineNumber)) {
      next.delete(lineNumber)
    } else {
      next.add(lineNumber)
    }

    setLastClickedLine(lineNumber)
    onChangeSelectedLines(Array.from(next).sort((a, b) => a - b))
  }

  const textSizeClass =
    fontSize === 'base' ? 'text-[14px] leading-6' : 'text-[13px] leading-[1.45rem]'

  const handleCopy = async () => {
    let textToCopy = code
    if (selectedLines.length > 0) {
      textToCopy = [...selectedLines]
        .sort((a, b) => a - b)
        .map((line) => rawLines[line - 1] ?? '')
        .join('\n')
    } else if (!interactive || showReveal) {
      const browserSelection = window.getSelection()?.toString()
      if (browserSelection && browserSelection.trim().length > 0) {
        textToCopy = browserSelection
      }
    }

    try {
      await navigator.clipboard.writeText(textToCopy)
    } catch {
      const ta = document.createElement('textarea')
      ta.value = textToCopy
      ta.style.position = 'fixed'
      ta.style.opacity = '0'
      document.body.appendChild(ta)
      ta.select()
      document.execCommand('copy')
      document.body.removeChild(ta)
    }

    setCopied(true)
    window.setTimeout(() => setCopied(false), 1600)
  }

  return (
    <div className="border border-[#242424] bg-[#101010] font-mono">
      <div
        role={interactive && !showReveal ? 'listbox' : undefined}
        aria-multiselectable={interactive && !showReveal ? true : undefined}
        aria-label={
          interactive && !showReveal
            ? 'Строки исходного кода для выбора уязвимости'
            : undefined
        }
        className={`overflow-x-auto py-3 ${textSizeClass}`}
      >
        <div className="min-w-max">
          {rawLines.map((rawLine, idx) => {
            const lineNumber = idx + 1
            const isSelected = selectedSet.has(lineNumber)
            const isVuln = vulnSet.has(lineNumber)

            let rowClass = 'border-l-2 border-transparent hover:bg-[#181818]'
            let gutterClass = 'text-[#505050]'
            let marker = ''

            if (showReveal) {
              if (isSelected && isVuln) {
                rowClass = 'border-l-2 border-[#99FFE4] bg-[#99FFE4]/10'
                gutterClass = 'text-[#99FFE4] font-semibold'
                marker = '+'
              } else if (!isSelected && isVuln) {
                rowClass = 'border-l-2 border-[#FF8080] bg-[#FF8080]/10'
                gutterClass = 'text-[#FF8080] font-semibold'
                marker = '!'
              } else if (isSelected && !isVuln) {
                rowClass = 'border-l-2 border-[#FFC799] bg-[#FFC799]/10'
                gutterClass = 'text-[#FFC799]'
                marker = '×'
              }
            } else if (isSelected) {
              rowClass = 'border-l-2 border-[#FFC799] bg-[#FFC799]/10'
              gutterClass = 'text-[#FFC799] font-semibold'
            }

            const lineTokens = tokens?.[idx]
            const isInteractiveRow = interactive && !showReveal

            return (
              <div
                key={lineNumber}
                role={isInteractiveRow ? 'option' : undefined}
                aria-selected={isInteractiveRow ? isSelected : undefined}
                tabIndex={isInteractiveRow ? 0 : undefined}
                onClick={(e) => handleLineClick(lineNumber, e.shiftKey)}
                onKeyDown={(e) => {
                  if (!isInteractiveRow) return
                  if (e.key === ' ' || e.key === 'Enter') {
                    e.preventDefault()
                    handleLineClick(lineNumber, e.shiftKey)
                  }
                }}
                className={`flex items-start px-3 transition-colors focus:outline-none focus:ring-1 focus:ring-inset focus:ring-[#FFC799]/60 ${
                  isInteractiveRow
                    ? 'cursor-pointer select-none'
                    : 'cursor-default'
                } ${rowClass}`}
              >
                <span
                  className={`mr-5 inline-flex w-11 shrink-0 cursor-default justify-end gap-1.5 select-none tabular-nums ${gutterClass}`}
                >
                  {marker && <span>{marker}</span>}
                  <span>{lineNumber}</span>
                </span>
                <span
                  className={`whitespace-pre text-[#FFFFFF] ${
                    interactive && !showReveal
                      ? 'select-none'
                      : 'select-text cursor-text'
                  }`}
                >
                  {lineTokens ? (
                    lineTokens.length > 0 ? (
                      lineTokens.map((token, tIdx) => (
                        <span key={tIdx} style={{ color: token.color }}>
                          {token.content}
                        </span>
                      ))
                    ) : (
                      ' '
                    )
                  ) : (
                    rawLine || ' '
                  )}
                </span>
              </div>
            )
          })}
        </div>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[#242424] bg-[#141414] px-3 py-1.5 text-[11px] text-[#7E7E7E] tabular-nums">
        <div className="flex flex-wrap items-center gap-4">
          <span className="uppercase tracking-wider text-[#A0A0A0]">
            {languageLabel ?? language}
          </span>
          <span>{rawLines.length} строк</span>
          {interactive &&
            (selectedLines.length > 0 ? (
              <span className="text-[#FFC799]">
                Отмечено: {selectedLines.map((l) => `L${l}`).join(', ')}
              </span>
            ) : (
              <span>Клик — отметить строку · Shift+клик — диапазон</span>
            ))}
        </div>

        <div className="flex items-center gap-3">
          {interactive && !showReveal && selectedLines.length > 0 && onChangeSelectedLines && (
            <button
              type="button"
              onClick={() => onChangeSelectedLines([])}
              className="text-[#A0A0A0] underline decoration-[#343434] underline-offset-4 hover:text-[#FFFFFF]"
            >
              Снять выделение (Esc)
            </button>
          )}
          <button
            type="button"
            onClick={handleCopy}
            aria-label={
              selectedLines.length > 0
                ? `Копировать выделенные строки (${selectedLines.length})`
                : 'Копировать весь код'
            }
            aria-live="polite"
            className={`border px-2 py-0.5 text-[11px] transition ${
              copied
                ? 'border-[#99FFE4]/50 bg-[#99FFE4]/10 text-[#99FFE4]'
                : 'border-[#343434] bg-[#101010] text-[#EBEBEB] hover:border-[#FFC799] hover:text-[#FFC799]'
            }`}
          >
            {copied
              ? 'Скопировано'
              : selectedLines.length > 0
                ? `Копировать выделенное (${selectedLines.length})`
                : 'Копировать код'}
          </button>
        </div>
      </div>
    </div>
  )
}
