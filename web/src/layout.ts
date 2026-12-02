// Shared layout constants for confining scroll to the right region.
// The app chrome (sidebar + header) is fixed; the Content pane scrolls.
// Data tables scroll their own body with a sticky header, bounded to the
// viewport minus the chrome and the typical page head/filter/pagination
// overhead, so long lists never scroll the whole page.
export const TABLE_SCROLL_Y = 'calc(100vh - 360px)'

// A taller bound for pages whose table sits directly under a compact head
// (no stat cards), e.g. the audit log.
export const TABLE_SCROLL_Y_TALL = 'calc(100vh - 310px)'
