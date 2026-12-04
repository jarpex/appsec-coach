import { useEffect, useMemo, useRef, useState } from 'react'
import type { ThemedToken } from 'shiki'
import { tokenizeCode } from '../lib/highlighter'

interface JsonCodeEditorProps {
  value: string
  onChange: (value: string) => void
  placeholder?: string
  ariaLabel?: string
  rows?: number
}

export function JsonCodeEditor({
  value,
  onChange,
  placeholder = 'Вставьте JSON-массив сниппетов…',
  ariaLabel = 'Редактор JSON сниппетов',
  rows = 12,
}: JsonCodeEditorProps) {
  const [tokens, setTokens] = useState<ThemedToken[][] | null>(null)
  const preRef = useRef<HTMLPreElement | null>(null)
  const textareaRef = useRef<HTMLTextAreaElement | null>(null)

  useEffect(() => {
    let active = true
    if (!value) {
      setTokens(null)
      return
    }
    tokenizeCode(value, 'json')
      .then((res) => {
        if (active) setTokens(res)
      })
      .catch(() => {
        if (active) setTokens(null)
      })
    return () => {
      active = false
    }
  }, [value])

  const jsonCheck = useMemo(() => {
    const trimmed = value.trim()
    if (!trimmed) return { status: 'empty' as const, message: 'Ожидание ввода JSON' }
    try {
      JSON.parse(trimmed)
      return { status: 'valid' as const, message: 'Синтаксис JSON валиден' }
    } catch (err) {
      return {
        status: 'invalid' as const,
        message: err instanceof Error ? err.message : 'Ошибка синтаксиса JSON',
      }
    }
  }, [value])

  const rawLines = useMemo(() => (value ? value.split('\n') : ['']), [value])
  const minHeightPx = rows * 24 + 28

  const syncScroll = () => {
    if (!preRef.current || !textareaRef.current) return
    preRef.current.scrollTop = textareaRef.current.scrollTop
    preRef.current.scrollLeft = textareaRef.current.scrollLeft
  }

  const handleFormat = () => {
    try {
      const parsed = JSON.parse(value)
      onChange(JSON.stringify(parsed, null, 2))
    } catch {
      // invalid JSON cannot be formatted
    }
  }

  return (
    <div className="border border-line bg-surface-2 focus-within:border-accent">
      <div className="relative overflow-hidden bg-canvas" style={{ height: minHeightPx }}>
        <pre
          ref={preRef}
          aria-hidden="true"
          className="pointer-events-none m-0 h-full w-full overflow-hidden p-3.5 font-mono text-[13px] leading-6 whitespace-pre select-none"
        >
          {value ? (
            rawLines.map((rawLine, idx) => {
              const lineTokens = tokens?.[idx]
              return (
                <div key={idx} className="min-h-[24px]">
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
                    <span className="text-fg-soft">{rawLine || ' '}</span>
                  )}
                </div>
              )
            })
          ) : (
            <span className="text-faint">{placeholder}</span>
          )}
        </pre>

        <textarea
          ref={textareaRef}
          value={value}
          onChange={(e) => onChange(e.target.value)}
          onScroll={syncScroll}
          aria-label={ariaLabel}
          aria-invalid={jsonCheck.status === 'invalid'}
          spellCheck={false}
          wrap="off"
          className="absolute inset-0 h-full w-full resize-none overflow-auto bg-transparent p-3.5 font-mono text-[13px] leading-6 whitespace-pre text-transparent caret-accent outline-none selection:bg-accent/25"
        />
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-line bg-surface-2 px-3 py-1.5 font-mono text-[11px] tabular-nums">
        <div
          role="status"
          aria-live="polite"
          className={
            jsonCheck.status === 'valid'
              ? 'text-mint'
              : jsonCheck.status === 'invalid'
                ? 'truncate max-w-[460px] text-coral'
                : 'text-dim'
          }
          title={jsonCheck.message}
        >
          {jsonCheck.message}
        </div>

        <div className="flex items-center gap-3 text-dim">
          <span>{rawLines.length} строк</span>
          {jsonCheck.status === 'valid' && (
            <button
              type="button"
              onClick={handleFormat}
              className="border border-line-strong bg-canvas px-2 py-0.5 text-[11px] text-fg-soft transition hover:border-accent hover:text-accent"
            >
              Форматировать JSON
            </button>
          )}
        </div>
      </div>
    </div>
  )
}
