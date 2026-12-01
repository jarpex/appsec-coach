import { useState } from 'react'
import { LANGUAGES } from '../data/categories'
import { useAppStore } from '../store/useAppStore'
import { JsonCodeEditor } from './JsonCodeEditor'

const SNIPPET_TEMPLATE = `[
  {
    "id": "go-sqli-order-01",
    "title": "Сортировка в GORM без белого списка",
    "language": "go",
    "category": "sqli",
    "difficulty": "middle",
    "tags": ["p0-track", "gorm"],
    "isVulnerable": true,
    "vulnerableLines": [4],
    "code": "func ListAds(db *gorm.DB, sortBy string) ([]Ad, error) {\\n\\tvar ads []Ad\\n\\t// Небезопасная подстановка колонки\\n\\terr := db.Order(sortBy).Find(&ads).Error\\n\\treturn ads, err\\n}",
    "hints": ["Обратите внимание на аргумент db.Order(...)"],
    "explanation": {
      "rootCause": "GORM Order() не параметризует имена колонок и направление сортировки.",
      "exploitation": "Передача payload в sortBy позволяет выполнить blind SQLi.",
      "fixCode": "allowed := map[string]string{\\"price\\": \\"price asc\\", \\"date\\": \\"created_at desc\\"}\\norderExpr, ok := allowed[sortBy]\\nif !ok { orderExpr = \\"created_at desc\\" }\\ndb.Order(orderExpr).Find(&ads)",
      "fixNotes": "Используйте строгий whitelist (map) допустимых значений сортировки.",
      "interviewChecklist": ["Объяснить, почему prepare statements не работают для имён колонок", "Предложить whitelist"]
    }
  }
]`

export function DataManagerView() {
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
      setSnippetStatus({ ok: false, text: `Ошибка схемы: ${res.error}` })
    } else {
      setSnippetStatus({
        ok: true,
        text: `Добавлено: ${res.added}, обновлено: ${res.updated}.`,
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
          ? { ok: true, text: 'Данные восстановлены в localStorage.' }
          : { ok: false, text: `Ошибка импорта: ${res.error}` },
      )
    }
    reader.readAsText(file)
    e.target.value = ''
  }

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 lg:divide-x lg:divide-[#242424]">
      {/* Left: Custom Snippets JSON Importer */}
      <div className="divide-y divide-[#242424] lg:col-span-7">
        <div className="p-6 space-y-4">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <div className="font-mono text-[11px] uppercase tracking-wider text-[#7E7E7E]">
                Загрузка пользовательских примеров
              </div>
              <h1 className="mt-1 text-lg font-semibold tracking-tight text-[#FFFFFF]">
                Импорт сниппетов (JSON)
              </h1>
              <p className="mt-1 text-xs text-[#7E7E7E]">
                Схема и границы номеров строк проверяются через Zod при загрузке.
              </p>
            </div>
            <button
              type="button"
              onClick={() => setSnippetJson(SNIPPET_TEMPLATE)}
              className="border border-[#343434] bg-[#161616] px-3 py-1.5 text-xs text-[#EBEBEB] hover:border-[#FFC799]"
            >
              Вставить шаблон
            </button>
          </div>

          <JsonCodeEditor
            rows={12}
            value={snippetJson}
            onChange={setSnippetJson}
            placeholder="Вставьте JSON-массив сниппетов…"
            ariaLabel="JSON-массив пользовательских сниппетов"
          />

          <div className="flex flex-wrap items-center justify-between gap-3">
            <button
              type="button"
              onClick={handleImportSnippets}
              disabled={!snippetJson.trim()}
              className="bg-[#FFC799] px-5 py-2 text-xs font-semibold uppercase tracking-wider text-[#101010] hover:bg-[#FFCFA8] disabled:bg-[#242424] disabled:text-[#505050]"
            >
              Проверить и добавить
            </button>

            {snippetStatus && (
              <span
                role="status"
                aria-live="polite"
                className={`font-mono text-xs ${
                  snippetStatus.ok ? 'text-[#99FFE4]' : 'text-[#FF8080]'
                }`}
              >
                {snippetStatus.text}
              </span>
            )}
          </div>
        </div>

        {/* Uploaded Snippets Table */}
        <div>
          <div className="bg-[#141414] px-6 py-2.5 font-mono text-[11px] uppercase tracking-wider text-[#7E7E7E] tabular-nums">
            Пользовательские сниппеты ({customSnippets.length})
          </div>
          {customSnippets.length === 0 ? (
            <div className="px-6 py-6 text-xs text-[#505050]">
              Пока используются только встроенные стартовые кейсы.
            </div>
          ) : (
            <div className="divide-y divide-[#242424]">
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
                  <div className="col-span-5 truncate pr-2 font-medium text-[#FFFFFF]">
                    {s.title}
                  </div>
                  <div className="col-span-4 truncate font-mono text-[11px] text-[#505050]">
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
                          className="font-mono text-[11px] font-semibold text-[#FF8080] hover:underline"
                          aria-label={`Подтвердить удаление ${s.title}`}
                        >
                          Да
                        </button>
                        <button
                          type="button"
                          onClick={() => setConfirmDeleteId(null)}
                          className="font-mono text-[11px] text-[#7E7E7E] hover:text-[#FFFFFF]"
                          aria-label="Отменить удаление"
                        >
                          Нет
                        </button>
                      </div>
                    ) : (
                      <button
                        type="button"
                        onClick={() => setConfirmDeleteId(s.id)}
                        className="text-xs text-[#FF8080] hover:underline"
                        aria-label={`Удалить сниппет ${s.title}`}
                      >
                        Удалить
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
      <div className="divide-y divide-[#242424] lg:col-span-5">
        <div className="p-6 space-y-4">
          <div className="font-mono text-[11px] uppercase tracking-wider text-[#7E7E7E]">
            Состояние localStorage
          </div>

          <div className="border border-[#242424] divide-y divide-[#242424] font-mono text-xs tabular-nums">
            <div className="flex items-center justify-between px-3.5 py-2.5">
              <span className="text-[#A0A0A0]">Изучено / в прогрессе</span>
              <span className="text-[#FFFFFF]">
                {Object.keys(progress).length}
              </span>
            </div>
            <div className="flex items-center justify-between px-3.5 py-2.5">
              <span className="text-[#A0A0A0]">Загружено вручную</span>
              <span className="text-[#FFFFFF]">{customSnippets.length}</span>
            </div>
            <div className="flex items-center justify-between px-3.5 py-2.5">
              <span className="text-[#A0A0A0]">Записей экзаменов</span>
              <span className="text-[#FFFFFF]">{mockHistory.length}</span>
            </div>
          </div>
        </div>

        <div className="p-6 space-y-3">
          <div className="font-mono text-[11px] uppercase tracking-wider text-[#7E7E7E]">
            Резервная копия
          </div>
          <p className="text-xs leading-relaxed text-[#7E7E7E]">
            Экспортируйте JSON, чтобы сохранить прогресс, заметки и загруженные
            сниппеты при смене браузера или очистке кэша.
          </p>

          <div className="grid grid-cols-1 gap-2.5 pt-1 sm:grid-cols-2">
            <button
              type="button"
              onClick={handleDownloadBackup}
              className="border border-[#343434] bg-[#161616] px-4 py-2.5 text-xs font-medium text-[#FFFFFF] transition hover:border-[#FFC799]"
            >
              Экспорт .json
            </button>

            <label className="flex cursor-pointer items-center justify-center border border-[#343434] bg-[#161616] px-4 py-2.5 text-xs font-medium text-[#FFC799] transition hover:border-[#FFC799]">
              Импорт .json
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
                  ? 'border-[#99FFE4]/40 bg-[#99FFE4]/10 text-[#99FFE4]'
                  : 'border-[#FF8080]/40 bg-[#FF8080]/10 text-[#FF8080]'
              }`}
            >
              {backupStatus.text}
            </div>
          )}
        </div>

        <div className="p-6 space-y-3">
          <div className="font-mono text-[11px] uppercase tracking-wider text-[#FF8080]">
            Сброс данных
          </div>
          {!confirmReset ? (
            <button
              type="button"
              onClick={() => setConfirmReset(true)}
              className="border border-[#FF8080]/40 bg-[#101010] px-4 py-2 text-xs text-[#FF8080] hover:bg-[#FF8080]/10"
            >
              Очистить прогресс и историю
            </button>
          ) : (
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => {
                  resetAllProgress()
                  setConfirmReset(false)
                }}
                className="bg-[#FF8080] px-4 py-2 text-xs font-semibold text-[#101010]"
              >
                Подтвердить сброс
              </button>
              <button
                type="button"
                onClick={() => setConfirmReset(false)}
                className="border border-[#343434] px-3 py-2 text-xs text-[#A0A0A0] hover:text-[#FFFFFF]"
              >
                Отмена
              </button>
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
