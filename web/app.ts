// htmx swaps pages in place (hx-boost on <body>), Alpine runs the menus, and forms open in the #modal dialog.

// Only the parts of the vendored libraries this file uses.
declare const htmx: {
  ajax(verb: string, path: string, ctx: { target: string; select?: string; swap: string }): Promise<void>;
};
declare const Alpine: { data<T>(name: string, fn: () => T & ThisType<T>): void };
type SettleDetail = { boosted?: boolean; requestConfig?: { verb?: string } };

document.addEventListener('alpine:init', () => {
  Alpine.data('menu', () => ({
    open: false,
    toggle() { this.open = !this.open; },
    close() { this.open = false; },
  }));
});

const modal = () => document.getElementById('modal') as HTMLDialogElement | null;
const reload = () => htmx.ajax('GET', location.pathname + location.search, { target: 'body', swap: 'innerHTML' });

document.addEventListener('click', (e) => {
  const t = e.target as Element;
  // Links marked data-modal open their form in the dialog; ctrl/cmd-click still opens the full page.
  const a = t.closest<HTMLAnchorElement>('a[data-modal]');
  if (a && !(e.ctrlKey || e.metaKey || e.shiftKey || e.button)) {
    e.preventDefault();
    e.stopPropagation();
    htmx.ajax('GET', a.href, { target: '#modal-body', select: '#form', swap: 'innerHTML ignoreTitle:true' })
      .then(() => modal()!.open || modal()!.showModal());
    return;
  }
  // Backdrop click or Cancel closes the dialog without leaving the page.
  const d = modal();
  if (d?.open && (t === d || t.closest('[data-cancel]'))) {
    e.preventDefault();
    e.stopPropagation();
    d.close();
  }
}, true); // capture: runs before htmx's own link handling

// A closed dialog may have saved something (a push monitor shows its token first): show fresh data.
document.addEventListener('close', (e) => { if ((e.target as Element).id === 'modal') reload(); }, true);

// Flash messages are shown once: drop ?ok= so a reload doesn't repeat them.
const dropOk = () => {
  const u = new URL(location.href);
  if (u.searchParams.has('ok')) { u.searchParams.delete('ok'); history.replaceState(history.state, '', u); }
};
dropOk();
document.addEventListener('htmx:pushedIntoHistory', dropOk);

// Auto-refresh swaps in fresh data, but never while a menu or dialog is open, the user is typing, or the tab is hidden.
let due = 0;
const arm = () => {
  const secs = Number(document.querySelector<HTMLElement>('[data-refresh]')?.dataset.refresh) || 0;
  due = secs ? Date.now() + secs * 1000 : 0;
};
arm();
document.addEventListener('htmx:afterRequest', arm);
document.addEventListener('htmx:afterSettle', (e) => {
  arm();
  const { detail } = e as CustomEvent<SettleDetail>;
  if (detail.boosted && detail.requestConfig?.verb === 'get') scrollTo(0, 0); // a new page starts at the top
});
// Live dashboards: the server says when a monitor changes state, and the page reloads at the next quiet moment.
// Polling (data-refresh) stays as the fallback when the stream can't connect.
let live: EventSource | null = null;
const connect = () => {
  const url = document.querySelector<HTMLElement>('[data-live]')?.dataset.live || '';
  if (live && live.url.endsWith(url) && url) return;
  live?.close();
  live = null;
  if (!url || !('EventSource' in window)) return;
  live = new EventSource(url);
  live.addEventListener('change', () => { if (document.querySelector('[data-refresh]')) due = Date.now(); }); // not when auto-refresh is off
};
connect();
document.addEventListener('htmx:afterSettle', connect);

// A select marked data-submit sends its form when changed.
document.addEventListener('change', (e) => {
  const t = e.target as HTMLSelectElement;
  if (t.matches('select[data-submit]')) t.form?.requestSubmit();
});

setInterval(() => {
  const busy = document.hidden || modal()?.open || document.querySelector('[aria-expanded=true]') ||
    document.activeElement?.matches('input,select,textarea');
  if (due && Date.now() >= due && !busy) { due = 0; reload(); }
}, 1000);
