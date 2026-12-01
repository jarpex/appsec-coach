import { useMemo, useState } from 'react'
import { DataManagerView } from './components/DataManagerView'
import { DashboardView } from './components/DashboardView'
import { MockInterviewView } from './components/MockInterviewView'
import { PracticeWorkspace } from './components/PracticeWorkspace'
import { SAFE_EXAM_SNIPPETS, STARTER_SNIPPETS } from './data/sampleSnippets'
import { useAppStore } from './store/useAppStore'
import type { CategoryId } from './types/domain'

type TabId = 'practice' | 'dashboard' | 'mock' | 'data'

export function App() {
  const [tab, setTab] = useState<TabId>('practice')
  const [practiceCategory, setPracticeCategory] = useState<CategoryId | 'all'>('all')
  const [practiceNavNonce, setPracticeNavNonce] = useState(0)
  const [examRunning, setExamRunning] = useState(false)

  const customSnippets = useAppStore((s) => s.customSnippets)
  const settings = useAppStore((s) => s.settings)
  const updateSettings = useAppStore((s) => s.updateSettings)

  const allSnippets = useMemo(() => {
    const map = new Map(STARTER_SNIPPETS.map((s) => [s.id, s]))
    for (const custom of customSnippets) {
      map.set(custom.id, custom)
    }
    return Array.from(map.values())
  }, [customSnippets])

  const examSnippets = useMemo(() => {
    const map = new Map(allSnippets.map((s) => [s.id, s]))
    for (const safe of SAFE_EXAM_SNIPPETS) {
      if (!map.has(safe.id)) {
        map.set(safe.id, safe)
      }
    }
    return Array.from(map.values())
  }, [allSnippets])

  const navItems: Array<{ id: TabId; num: string; label: string }> = [
    { id: 'practice', num: '01', label: 'Тренировка' },
    { id: 'dashboard', num: '02', label: 'Реестр тем' },
    { id: 'mock', num: '03', label: 'Экзамен' },
    { id: 'data', num: '04', label: 'База и бэкап' },
  ]

  return (
    <div className="min-h-screen bg-[#101010] text-[#FFFFFF]">
      <div className="mx-auto flex min-h-screen max-w-[1440px] flex-col border-x border-[#242424]">
        {/* Top Swiss Grid Bar */}
        <header className="grid grid-cols-1 border-b border-[#242424] bg-[#101010] lg:grid-cols-12 lg:divide-x lg:divide-[#242424]">
          {/* Brand */}
          <div className="flex items-center justify-between px-5 py-3.5 lg:col-span-3">
            <div className="text-sm font-semibold tracking-tight text-[#FFFFFF]">
              APPSEC COACH
            </div>
          </div>

          {/* Navigation */}
          <nav
            aria-label="Основная навигация"
            role="tablist"
            className="grid grid-cols-2 divide-x divide-y divide-[#242424] border-t border-[#242424] sm:grid-cols-4 sm:divide-y-0 lg:col-span-6 lg:border-t-0"
          >
            {navItems.map((item) => {
              const active = tab === item.id
              return (
                <button
                  key={item.id}
                  id={`tab-${item.id}`}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  aria-controls={`panel-${item.id}`}
                  onClick={() => setTab(item.id)}
                  className={`relative flex items-center gap-2 px-4 py-3.5 text-left text-xs font-medium transition ${
                    active
                      ? 'bg-[#161616] text-[#FFFFFF]'
                      : 'bg-[#101010] text-[#7E7E7E] hover:bg-[#141414] hover:text-[#FFFFFF]'
                  }`}
                >
                  <span
                    className={`font-mono text-[11px] tabular-nums ${
                      active ? 'text-[#FFC799]' : 'text-[#505050]'
                    }`}
                  >
                    {item.num}
                  </span>
                  <span>{item.label}</span>
                  {item.id === 'mock' && examRunning && (
                    <span
                      className="ml-auto inline-block h-2 w-2 bg-[#FFC799]"
                      title="Идёт экзамен"
                      aria-label="Идёт активная экзаменационная сессия"
                    />
                  )}
                  {active && (
                    <span className="absolute right-0 bottom-0 left-0 h-[2px] bg-[#FFC799]" />
                  )}
                </button>
              )
            })}
          </nav>

          {/* Settings */}
          <div className="flex items-center justify-end gap-4 border-t border-[#242424] px-5 py-3 text-xs lg:col-span-3 lg:border-t-0">
            <button
              type="button"
              aria-pressed={settings.hideCategoryInPractice}
              onClick={() =>
                updateSettings({
                  hideCategoryInPractice: !settings.hideCategoryInPractice,
                })
              }
              className="flex items-center gap-2 text-left"
              title="Скрывать название кейса и класс уязвимости до проверки ответа"
            >
              <span
                className={`inline-block h-2 w-2 ${
                  settings.hideCategoryInPractice ? 'bg-[#FFC799]' : 'bg-[#343434]'
                }`}
              />
              <span className="text-[#A0A0A0] hover:text-[#FFFFFF]">
                Слепой режим
              </span>
              <span className="font-mono text-[11px] text-[#7E7E7E]">
                {settings.hideCategoryInPractice ? 'ВКЛ' : 'ВЫКЛ'}
              </span>
            </button>
          </div>
        </header>

        {/* Main Workspace */}
        <main className="flex-1">
          <div
            id="panel-practice"
            role="tabpanel"
            aria-labelledby="tab-practice"
            hidden={tab !== 'practice'}
          >
            <PracticeWorkspace
              snippets={allSnippets}
              initialCategoryFilter={practiceCategory}
              navigationNonce={practiceNavNonce}
            />
          </div>
          {tab === 'dashboard' && (
            <div
              id="panel-dashboard"
              role="tabpanel"
              aria-labelledby="tab-dashboard"
            >
              <DashboardView
                snippets={allSnippets}
                onStartPractice={(cat = 'all') => {
                  setPracticeCategory(cat)
                  setPracticeNavNonce((n) => n + 1)
                  setTab('practice')
                }}
                onStartMock={() => setTab('mock')}
              />
            </div>
          )}
          <div
            id="panel-mock"
            role="tabpanel"
            aria-labelledby="tab-mock"
            hidden={tab !== 'mock'}
          >
            <MockInterviewView
              snippets={examSnippets}
              onRunningChange={setExamRunning}
            />
          </div>
          {tab === 'data' && (
            <div id="panel-data" role="tabpanel" aria-labelledby="tab-data">
              <DataManagerView />
            </div>
          )}
        </main>
      </div>
    </div>
  )
}

export default App
