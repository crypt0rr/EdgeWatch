import { useEffect, useRef, useState } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'

type PendingNavigation = { destination: string; historyPop: boolean; historyDelta?: number; state?: unknown }
type HistoryEntry = { path: string; state: unknown; index?: number }
type RestoringHistoryPop = { index: number }
type PopStateGuard = (event: PopStateEvent) => void

const popStateGuards = new WeakMap<History, Set<PopStateGuard>>()
const popStateDispatchers = new WeakSet<History>()

// Install before BrowserRouter creates its own popstate listener. A hook-level
// listener is too late: React Router can update and unmount the guarded route
// before that listener gets a chance to stop a browser traversal.
export function installPopStateGuardDispatcher(targetHistory: History = window.history) {
  if (popStateDispatchers.has(targetHistory)) return
  popStateDispatchers.add(targetHistory)
  const guards = new Set<PopStateGuard>()
  popStateGuards.set(targetHistory, guards)
  window.addEventListener('popstate', event => {
    for (const guard of guards) guard(event)
  }, true)
}

function historyIndex(state: unknown): number | undefined {
  if (!state || typeof state !== 'object' || !('idx' in state)) return undefined
  const index = state.idx
  return typeof index === 'number' && Number.isInteger(index) ? index : undefined
}

type Options = {
  dirty: boolean
  saving: boolean
  allowDestination: (path: string) => boolean
  stateForLink?: (destination: URL) => unknown
}

/** Shares the browser event/history protocol while callers own draft policy and dialogs. */
export function useDraftNavigation({ dirty, saving, allowDestination, stateForLink }: Options) {
  const location = useLocation()
  const navigate = useNavigate()
  const [discardNavigation, setDiscardNavigation] = useState<PendingNavigation | null>(null)
  const currentHistoryEntry = useRef<HistoryEntry | null>(null)
  const allowHistoryPop = useRef<number | null>(null)
  const restoringHistoryPop = useRef<RestoringHistoryPop | null>(null)

  useEffect(() => {
    const state = window.history.state
    currentHistoryEntry.current = {
      path: `${location.pathname}${location.search}${location.hash}`,
      state,
      index: historyIndex(state),
    }
  }, [location.hash, location.key, location.pathname, location.search])

  useEffect(() => {
    if (!dirty && !saving) return
    const targetHistory = window.history
    installPopStateGuardDispatcher(targetHistory)
    const guards = popStateGuards.get(targetHistory)!
    const currentPath = `${location.pathname}${location.search}${location.hash}`
    const onInternalLinkClick = (event: MouseEvent) => {
      if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return
      const target = event.target
      if (!(target instanceof Element)) return
      const anchor = target.closest<HTMLAnchorElement>('a[href]')
      if (!anchor || anchor.hasAttribute('download') || (anchor.target && anchor.target !== '_self')) return
      const destination = new URL(anchor.href, window.location.href)
      if (destination.origin !== window.location.origin) return
      const nextPath = `${destination.pathname}${destination.search}${destination.hash}`
      if (nextPath === currentPath) return
      if (saving) {
        event.preventDefault()
        event.stopPropagation()
        return
      }
      if (allowDestination(nextPath)) return
      event.preventDefault()
      event.stopPropagation()
      const state = stateForLink?.(destination)
      setDiscardNavigation({ destination: nextPath, historyPop: false, state })
    }
    const onPopState = (event: PopStateEvent) => {
      const eventIndex = historyIndex(event.state)
      if (allowHistoryPop.current !== null && eventIndex === allowHistoryPop.current) {
        allowHistoryPop.current = null
        return
      }
      const restoring = restoringHistoryPop.current
      if (restoring && eventIndex === restoring.index) {
        event.stopImmediatePropagation()
        restoringHistoryPop.current = null
        return
      }
      const nextPath = `${window.location.pathname}${window.location.search}${window.location.hash}`
      if (nextPath === currentPath) return
      const current = currentHistoryEntry.current
      const delta = current?.index !== undefined && eventIndex !== undefined ? eventIndex - current.index : undefined
      if (saving) {
        event.stopImmediatePropagation()
        if (delta !== undefined && delta !== 0 && current?.index !== undefined) {
          restoringHistoryPop.current = { index: current.index }
          window.history.go(-delta)
        } else if (current) {
          // Legacy entries without a Router index cannot be reversed exactly;
          // preserve the current URL and state as the conservative fallback.
          window.history.pushState(current.state, '', current.path)
        }
        return
      }
      if (allowDestination(nextPath)) return
      if (delta !== undefined && delta !== 0 && current?.index !== undefined) {
        // Router history entries carry an index. Reverse the exact traversal
        // so canceling a Forward leaves the original forward entry intact.
        event.stopImmediatePropagation()
        restoringHistoryPop.current = { index: current.index }
        setDiscardNavigation({ destination: nextPath, historyPop: true, historyDelta: delta })
        window.history.go(-delta)
        return
      }

      // Browser history has already moved by the time popstate fires. Stop
      // BrowserRouter from applying that location, then restore the current
      // router entry and let the user either cancel or repeat the traversal.
      event.stopImmediatePropagation()
      setDiscardNavigation({ destination: nextPath, historyPop: true })
      if (current) window.history.pushState(current.state, '', current.path)
    }
    const onBeforeUnload = (event: BeforeUnloadEvent) => {
      event.preventDefault()
      event.returnValue = ''
    }
    document.addEventListener('click', onInternalLinkClick, true)
    guards.add(onPopState)
    window.addEventListener('beforeunload', onBeforeUnload)
    return () => {
      document.removeEventListener('click', onInternalLinkClick, true)
      guards.delete(onPopState)
      window.removeEventListener('beforeunload', onBeforeUnload)
    }
  }, [dirty, location.hash, location.pathname, location.search, saving, allowDestination, stateForLink])
  function requestNavigation(destination: string, state?: unknown) {
    if (saving) return
    if (allowDestination(destination)) navigate(destination, { state })
    else if (dirty) setDiscardNavigation({ destination, historyPop: false, state })
    else navigate(destination, { state })
  }

  function confirmDiscard() {
    if (!discardNavigation || saving) return
    const pending = discardNavigation
    if (pending.historyPop && restoringHistoryPop.current) return
    setDiscardNavigation(null)
    if (pending.historyPop) {
      if (pending.historyDelta !== undefined) {
        const currentIndex = currentHistoryEntry.current?.index
        allowHistoryPop.current = currentIndex === undefined ? null : currentIndex + pending.historyDelta
        window.history.go(pending.historyDelta)
      } else {
        window.history.back()
      }
    } else navigate(pending.destination, { state: pending.state })
  }

  function cancelDiscard() {
    setDiscardNavigation(null)
  }

  return { discardNavigation, requestNavigation, confirmDiscard, cancelDiscard }
}
