# Frontend, UI State & Accessibility Reference

Load when diff touches `.tsx`, `.jsx`, `.vue`, `.svelte`, `.html`, `.css`, or `.scss` files.

## High-Risk Failure Modes & Verification Actions

### 1. Async Request Race Conditions (Out-of-Order Responses)
- **Failure mode:** Typing in a search box or switching tabs fires Request A then Request B; A resolves after B and overwrites newer UI state with stale results.
- **Verify:** Check `useEffect` / watchers for `AbortController` cleanup or a monotonic request ID / cancellation flag before calling `setState`.

### 2. Stale Closures, Missing Deps & Render Loops
- **Failure mode:** Event listeners, intervals, or memoized callbacks capturing stale state; `useEffect` mutating a dependency without a guard (infinite fetch/render loop); mutating props/state arrays in place so re-render never triggers.
- **Verify:** Trace dependency arrays and state setters across re-renders; verify cleanup functions remove listeners/timers on unmount.

### 3. XSS & Unsafe URL Injection
- **Failure mode:** Rendering untrusted strings via `dangerouslySetInnerHTML`, `innerHTML`, `v-html`, `{@html}`, or binding user-supplied `href`/`src` without blocking `javascript:` / `data:` URLs.
- **Verify:** Confirm strict sanitization (e.g., DOMPurify) or plain text rendering, and validate URL schemes (`http:`/`https:`/relative path only).

### 4. Broken Form, Optimistic UI & Double-Submit State
- **Failure mode:** Submit button stays enabled during in-flight mutation (double charge/duplicate create); optimistic UI update lacks rollback on server error; controlled/uncontrolled input switching (`value={x}` when `x` starts `undefined`).
- **Verify:** Check pending/disabled state, error rollback path, and initial state values.

### 5. CSS Cascade Leaks & Layout Breakage
- **Failure mode:** Global/unscoped selector overrides breaking sibling views; fixed pixel widths/heights causing text clipping or overflow on narrow screens; `z-index` wars burying modals/dropdowns behind sticky headers.
- **Verify:** Check selector scoping, responsive containers (`min-w-0` on flex children with truncation), and stacking contexts.

### 6. Core Accessibility Regressions (Blocking for Interactive UI)
- **Failure mode:** Clickable `<div onClick>` without keyboard support (`<button>` preferred); icon-only buttons missing `aria-label`; modals lacking focus trap or Escape dismissal; color-only error indicators.
- **Verify:** Confirm every new interactive control is reachable via Tab/Enter/Space and has an accessible name.
