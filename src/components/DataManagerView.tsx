import { useState } from 'react'
import { LANGUAGES } from '../data/categories'
import { useT } from '../i18n'
import { useAppStore } from '../store/useAppStore'
import { JsonCodeEditor } from './JsonCodeEditor'

const SNIPPET_TEMPLATE = `[
  {
    "id": "go-sqli-order-01",
    "title": "Sorting in GORM without a whitelist",
    "language": "go",
    "category": "sqli",
    "difficulty": "middle",
    "tags": ["p0-track", "gorm"],
    "isVulnerable": true,
    "vulnerableLines": [4],
    "code": "func ListAds(db *gorm.DB, sortBy string) ([]Ad, error) {\\n\\tvar ads []Ad\\n\\t// Unsafe column substitution\\n\\terr := db.Order(sortBy).Find(&ads).Error\\n\\treturn ads, err\\n}",
    "hints": ["Look at the db.Order(...) argument"],
    "explanation": {
      "rootCause": "GORM Order() does not parameterize column names or sort direction.",
      "exploitation": "Passing a payload in sortBy allows blind SQLi.",
      "fixCode": "allowed := map[string]string{\\"price\\": \\"price asc\\", \\"date\\": \\"created_at desc\\"}\\norderExpr, ok := allowed[sortBy]\\nif !ok { orderExpr = \\"created_at desc\\" }\\ndb.Order(orderExpr).Find(&ads)",
      "fixNotes": "Use a strict whitelist (map) of allowed sort values.",
      "interviewChecklist": ["Explain why prepare statements do not work for column names", "Propose a whitelist"]
    }
  }
]`

export function DataManagerView() {
  const { t } = useT()
  const progress = useAppStore((s) => s.progress)
  const mockHistory = useAppStore((s) => s.mockHistory)
  const customSnippets = useAppStore((s) => s.customSnippets)
  const importCustomSnippets = useAppStore((s) => s.importCustomSnippets)
  const removeCustomSnippet = useAppStore((s) => s.removeCustomSnippet)
  const exportBackup = useAppStore((s) => s.exportBackup)
  const importBackup = useAppStore((s) => s.importBackup)
  const resetAllProgress = useAppStore((s) => s.resetAllProgress)

  const [snippetJson, setSnippetJson] = useState('')
  const [snippetStatus, setSnippetStatus] = useState<{
    ok: boolean
    text: string
  } | null>(null)
  const [backupStatus, setBackupStatus] = useState<{
    ok: boolean
    text: string
  } | null>(null)
  const [confirmReset, setConfirmReset] = useState(false)
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null)

  const handleImportSnippets = () => {
    const res = importCustomSnippets(snippetJson)
    if (res.error) {
      setSnippetStatus({ ok: false, text: `${t.dataManager.schemaError}: ${res.error}` })
    } else {
      setSnippetStatus({
        ok: true,
        text: `${t.dataManager.addedUpdated}: ${res.added}, ${t.dataManager.updated}: ${res.updated}.`,
      })
      setSnippetJson('')
    }
  }

  const handleDownloadBackup = () => {
    const data = exportBackup()
    const blob = new Blob([data], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `appsec-coach-backup-${new Date().toISOString().slice(0, 10)}.json`
    a.click()
    URL.revokeObjectURL(url)
  }

  const handleUploadBackup = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    if (!file) return
    const reader = new FileReader()
    reader.onload = () => {
      const res = importBackup(String(reader.result ?? ''))
      setBackupStatus(
        res.ok
          ? { ok: true, text: t.dataManager.restored }
          : { ok: false, text: `${t.dataManager.importError}: ${res.error}` },
      )
    }
    reader.readAsText(file)
    e.target.value = ''
  }

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 lg:divide-x lg:divide-line">
      {/* Left: Custom Snippets JSON Importer */}
      <div className="divide-y divide-line lg:col-span-7">
        <div className="p-6 space-y-4">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <div className="font-mono text-[11px] uppercase tracking-wider text-dim">
                {t.dataManager.importSubtitle}
              </div>
              <h1 className="mt-1 text-lg font-semibold tracking-tight text-fg">
                {t.dataManager.importTitle}
              </h1>
              <p className="mt-1 text-xs text-dim">
                {t.dataManager.schemaNote}
              </p>
            </div>
            <button
              type="button"
              onClick={() => setSnippetJson(SNIPPET_TEMPLATE)}
              className="border border-line-strong bg-surface px-3 py-1.5 text-xs text-fg-soft hover:border-accent"
            >
              {t.dataManager.insertTemplate}
            </button>
          </div>

          <JsonCodeEditor
            rows={12}
            value={snippetJson}
            onChange={setSnippetJson}
            placeholder={t.dataManager.snippetJsonPlaceholder}
            ariaLabel={t.dataManager.snippetJsonAria}
          />

          <div className="flex flex-wrap items-center justify-between gap-3">
            <button
              type="button"
              onClick={handleImportSnippets}
              disabled={!snippetJson.trim()}
              className="bg-accent px-5 py-2 text-xs font-semibold uppercase tracking-wider text-canvas hover:bg-accent-hover disabled:bg-line disabled:text-faint"
            >
              {t.dataManager.checkAndAdd}
            </button>

            {snippetStatus && (
              <span
                role="status"
                aria-live="polite"
                className={`font-mono text-xs ${
                  snippetStatus.ok ? 'text-mint' : 'text-coral'
                }`}
              >
                {snippetStatus.text}
              </span>
            )}
          </div>
        </div>

        {/* Uploaded Snippets Table */}
        <div>
          <div className="bg-surface-2 px-6 py-2.5 font-mono text-[11px] uppercase tracking-wider text-dim tabular-nums">
            {t.dataManager.customSnippets} ({customSnippets.length})
          </div>
          {customSnippets.length === 0 ? (
            <div className="px-6 py-6 text-xs text-faint">
              {t.dataManager.onlyBuiltin}
            </div>
          ) : (
            <div className="divide-y divide-line">
              {customSnippets.map((s) => (
                <div
                  key={s.id}
                  className="grid grid-cols-12 items-center px-6 py-3 text-xs"
                >
                  <div className="col-span-2">
                    <span
                      className={`border px-1.5 py-0.5 font-mono text-[10px] ${
                        LANGUAGES[s.language].badgeClass
                      }`}
                    >
                      {LANGUAGES[s.language].shortLabel}
                    </span>
                  </div>
                  <div className="col-span-5 truncate pr-2 font-medium text-fg">
                    {s.title}
                  </div>
                  <div className="col-span-4 truncate font-mono text-[11px] text-faint">
                    {s.id}
                  </div>
                  <div className="col-span-1 text-right">
                    {confirmDeleteId === s.id ? (
                      <div className="inline-flex items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() => {
                            removeCustomSnippet(s.id)
                            setConfirmDeleteId(null)
                          }}
                          className="font-mono text-[11px] font-semibold text-coral hover:underline"
                          aria-label={`${t.common.yes} — ${s.title}`}
                        >
                          {t.common.yes}
                        </button>
                        <button
                          type="button"
                          onClick={() => setConfirmDeleteId(null)}
                          className="font-mono text-[11px] text-dim hover:text-fg"
                          aria-label={t.common.cancel}
                        >
                          {t.common.no}
                        </button>
                      </div>
                    ) : (
                      <button
                        type="button"
                        onClick={() => setConfirmDeleteId(s.id)}
                        className="text-xs text-coral hover:underline"
                        aria-label={`${t.common.delete} — ${s.title}`}
                      >
                        {t.common.delete}
                      </button>
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Right: LocalStorage & Backup */}
      <div className="divide-y divide-line lg:col-span-5">
        <div className="p-6 space-y-4">
          <div className="font-mono text-[11px] uppercase tracking-wider text-dim">
            {t.dataManager.localStorageState}
          </div>

          <div className="border border-line divide-y divide-line font-mono text-xs tabular-nums">
            <div className="flex items-center justify-between px-3.5 py-2.5">
              <span className="text-muted">{t.dataManager.studiedInProgress}</span>
              <span className="text-fg">
                {Object.keys(progress).length}
              </span>
            </div>
            <div className="flex items-center justify-between px-3.5 py-2.5">
              <span className="text-muted">{t.dataManager.loadedManually}</span>
              <span className="text-fg">{customSnippets.length}</span>
            </div>
            <div className="flex items-center justify-between px-3.5 py-2.5">
              <span className="text-muted">{t.dataManager.examRecords}</span>
              <span className="text-fg">{mockHistory.length}</span>
            </div>
          </div>
        </div>

        <div className="p-6 space-y-3">
          <div className="font-mono text-[11px] uppercase tracking-wider text-dim">
            {t.dataManager.backup}
          </div>
          <p className="text-xs leading-relaxed text-dim">
            {t.dataManager.backupDesc}
          </p>

          <div className="grid grid-cols-1 gap-2.5 pt-1 sm:grid-cols-2">
            <button
              type="button"
              onClick={handleDownloadBackup}
              className="border border-line-strong bg-surface px-4 py-2.5 text-xs font-medium text-fg transition hover:border-accent"
            >
              {t.dataManager.exportJson}
            </button>

            <label className="flex cursor-pointer items-center justify-center border border-line-strong bg-surface px-4 py-2.5 text-xs font-medium text-accent transition hover:border-accent">
              {t.dataManager.importJson}
              <input
                type="file"
                accept=".json,application/json"
                onChange={handleUploadBackup}
                className="hidden"
              />
            </label>
          </div>

          {backupStatus && (
            <div
              role="status"
              aria-live="polite"
              className={`border px-3 py-2 font-mono text-xs ${
                backupStatus.ok
                  ? 'border-mint/40 bg-mint/10 text-mint'
                  : 'border-coral/40 bg-coral/10 text-coral'
              }`}
            >
              {backupStatus.text}
            </div>
          )}
        </div>

        <div className="p-6 space-y-3">
          <div className="font-mono text-[11px] uppercase tracking-wider text-coral">
            {t.dataManager.resetData}
          </div>
          {!confirmReset ? (
            <button
              type="button"
              onClick={() => setConfirmReset(true)}
              className="border border-coral/40 bg-canvas px-4 py-2 text-xs text-coral hover:bg-coral/10"
            >
              {t.dataManager.clearProgress}
            </button>
          ) : (
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => {
                  resetAllProgress()
                  setConfirmReset(false)
                }}
                className="bg-coral px-4 py-2 text-xs font-semibold text-canvas"
              >
                {t.dataManager.confirmReset}
              </button>
              <button
                type="button"
                onClick={() => setConfirmReset(false)}
                className="border border-line-strong px-3 py-2 text-xs text-muted hover:text-fg"
              >
                {t.common.cancel}
              </button>
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
