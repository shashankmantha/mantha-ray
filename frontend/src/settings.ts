// Settings that outlive the window.
//
// The desktop window shows this page in private mode, so anything the page
// stores itself (localStorage, cookies) is discarded when it closes. These
// are kept on the host instead, through the API.

import { api } from "./api";

const SAVE_DELAY_MS = 400;

export type Settings = Record<string, unknown>;

let current: Settings = {};
let pending: Settings | null = null;
let timer: number | undefined;

/** Read stored settings once at startup. Never throws. */
export async function loadSettings(): Promise<Settings> {
  try {
    const stored = await api<{ settings?: Settings }>("/api/settings");
    current = stored.settings ?? {};
  } catch {
    current = {};
  }
  return current;
}

/** Merge a change in and save it, batching rapid edits into one request. */
export function updateSettings(patch: Settings): void {
  current = { ...current, ...patch };
  pending = { ...(pending ?? {}), ...patch };
  if (timer !== undefined) {
    window.clearTimeout(timer);
  }
  timer = window.setTimeout(() => {
    timer = undefined;
    void flush();
  }, SAVE_DELAY_MS);
}

/** Write anything still waiting, for when the window is closing. */
export function flushSettings(): void {
  if (timer !== undefined) {
    window.clearTimeout(timer);
    timer = undefined;
  }
  void flush();
}

async function flush(): Promise<void> {
  const patch = pending;
  if (!patch) {
    return;
  }
  pending = null;
  try {
    await api("/api/settings", {
      method: "PUT",
      body: JSON.stringify({ settings: patch }),
    });
  } catch {
    // Not being able to remember a setting must never block a scan.
  }
}
