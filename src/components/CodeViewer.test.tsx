import { fireEvent, render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import { CodeViewer } from './CodeViewer'

// Shiki tokenization is async and irrelevant to interaction logic; stub it so
// rows render synchronously with plain text.
vi.mock('../lib/highlighter', () => ({
  tokenizeCode: vi.fn().mockResolvedValue([]),
}))

function setup(overrides: Partial<Parameters<typeof CodeViewer>[0]> = {}) {
  const onChange = vi.fn()
  const props = {
    code: 'line one\nline two\nline three',
    language: 'go',
    interactive: true,
    selectedLines: [] as number[],
    onChangeSelectedLines: onChange,
    ...overrides,
  }
  render(<CodeViewer {...props} />)
  return { onChange }
}

function rows() {
  return screen.getAllByRole('option')
}

describe('CodeViewer', () => {
  it('selects a line on click and reports it sorted', () => {
    const { onChange } = setup()
    fireEvent.click(rows()[1])
    expect(onChange).toHaveBeenCalledWith([2])
  })

  it('toggles a selected line off on second click', () => {
    const { onChange } = setup({ selectedLines: [2] })
    fireEvent.click(rows()[1])
    expect(onChange).toHaveBeenCalledWith([])
  })

  it('selects a range with shift-click after anchoring a line', () => {
    const { onChange } = setup()
    // First click anchors lastClickedLine = 1 (and selects line 1).
    fireEvent.click(rows()[0])
    onChange.mockClear()
    // Shift-click on line 3 selects the inclusive range 1..3.
    fireEvent.click(rows()[2], { shiftKey: true })
    expect(onChange).toHaveBeenCalledWith([1, 2, 3])
  })

  it('clears selection on Escape', () => {
    const { onChange } = setup({ selectedLines: [1, 2] })
    fireEvent.keyDown(window, { key: 'Escape' })
    expect(onChange).toHaveBeenCalledWith([])
  })

  it('does not select when not interactive', () => {
    const onChange = vi.fn()
    render(
      <CodeViewer
        code="a\nb"
        language="go"
        selectedLines={[]}
        onChangeSelectedLines={onChange}
      />,
    )
    // no listbox role when not interactive
    expect(screen.queryByRole('listbox')).toBeNull()
  })

  it('resets shift-click anchor when code changes', () => {
    const onChange = vi.fn()
    const { rerender } = render(
      <CodeViewer
        code={'a1\na2\na3'}
        language="go"
        interactive
        selectedLines={[]}
        onChangeSelectedLines={onChange}
      />,
    )
    fireEvent.click(rows()[0])
    onChange.mockClear()

    rerender(
      <CodeViewer
        code={'b1\nb2\nb3'}
        language="go"
        interactive
        selectedLines={[]}
        onChangeSelectedLines={onChange}
      />,
    )
    fireEvent.click(rows()[2], { shiftKey: true })
    expect(onChange).toHaveBeenCalledWith([3])
  })
})