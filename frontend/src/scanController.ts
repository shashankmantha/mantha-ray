import { api } from "./api";
import {
  getActiveScanId,
  getSelectedScanId,
  getSession,
  prependSession,
  setActiveScanId,
  setSelectedScanId,
} from "./sessionStore";
import type {
  ResourceSelection,
  ScanEvent,
  ScanSession,
  ScanState,
} from "./types";

const terminalStates = new Set([
  "completed",
  "failed",
  "cancelled",
]);

// Same cap as the server's activity log.
const MAX_EVENTS = 1000;

function lastSeq(events: readonly ScanEvent[]): number {
  const seq = events[events.length - 1]?.seq;
  return typeof seq === "number" ? seq : 0;
}

/** Add newly received messages; start over if some were missed. */
export function mergeEvents(
  previous: readonly ScanEvent[],
  incoming: readonly ScanEvent[],
): ScanEvent[] {
  if (incoming.length === 0) {
    return [...previous];
  }
  const merged = incoming[0].seq === lastSeq(previous) + 1
    ? previous.concat(incoming)
    : [...incoming];
  return merged.length > MAX_EVENTS ? merged.slice(-MAX_EVENTS) : merged;
}

export function isTerminalState(state: string): boolean {
  return terminalStates.has(state);
}

export interface ScanControllerUi {
  /** Current value of the source folder input. */
  sourcePath(): string;
  /** Current value of the results folder input. */
  resultsDirectory(): string;
  clearError(): void;
  showError(message: string): void;
  updateControlState(): void;
  renderSessionList(): void;
  renderSelectedSession(): void;
  selectSession(id: string): Promise<void>;
  /** Disable the stop button while a stop or cancel request is in flight. */
  setCancelPending(pending: boolean): void;
  /** Resource settings for the scan, or null if they are invalid. */
  resourceSelection(): ResourceSelection | null;
}

/** A scan container still running that no session here is following. */
export interface UnwatchedScan {
  name: string;
  running_for?: string;
}

export interface ResumeOutcome {
  /** True when the page attached to a scan and is following it again. */
  rejoined: boolean;
  /** Scans still running that cannot be followed from here. */
  unwatched: UnwatchedScan[];
}

export interface ScanController {
  startScan(): Promise<void>;
  /** Rejoin a scan already running on the host, if there is one. */
  resumeScan(): Promise<ResumeOutcome>;
  cancelScan(): Promise<void>;
  /** Stop the active scan and keep a report of the finished work. */
  stopScan(): Promise<void>;
  isServiceReady(): boolean;
  setServiceReady(ready: boolean): void;
}

function pathLabel(path: string): string {
  const normalized = path.replaceAll("\\\\", "/");
  const pieces = normalized.split("/").filter(Boolean);
  return pieces.at(-1) ?? "Scan";
}

export function createScanController(
  ui: ScanControllerUi,
): ScanController {
  let pollTimer: number | null = null;

  let serviceReady = false;

  async function startScan(): Promise<void> {
    ui.clearError();
    if (!ui.sourcePath() || !ui.resultsDirectory()) {
      ui.showError(
        "Choose both a source folder and a results folder.",
      );
      return;
    }
    const resources = ui.resourceSelection();
    if (resources === null) {
      ui.showError(
        "Fix the resource settings before starting the scan.",
      );
      return;
    }
    try {
      const sourcePath = ui.sourcePath();
      const state = await api<ScanState>("/api/scans", {
        method: "POST",
        body: JSON.stringify({
          ...resources,
          source_directory: sourcePath,
          results_directory: ui.resultsDirectory(),
        }),
      });
      const session: ScanSession = {
        id: state.scan_id,
        label: pathLabel(sourcePath),
        sourcePath,
        startedAt: new Date(),
        state,
        historical: false,
        loaded: true,
        caseId: null,
        resultsDirectory: ui.resultsDirectory(),
        persistedStatus: null,
      };
      prependSession(session);
      setActiveScanId(session.id);
      setSelectedScanId(session.id);
      ui.updateControlState();
      void ui.selectSession(session.id);
      schedulePoll(100);
    } catch (error) {
      ui.showError(
        error instanceof Error ? error.message : String(error),
      );
    }
  }

  async function stopScan(): Promise<void> {
    const activeScanId = getActiveScanId();
    if (!activeScanId) {
      return;
    }
    ui.setCancelPending(true);
    try {
      const state = await api<ScanState>(
        `/api/scans/${activeScanId}/stop`,
        { method: "POST" },
      );
      updateSession(state);
    } catch (error) {
      ui.showError(
        error instanceof Error ? error.message : String(error),
      );
    } finally {
      ui.setCancelPending(false);
    }
  }

  async function cancelScan(): Promise<void> {
    const activeScanId = getActiveScanId();
    if (!activeScanId) {
      return;
    }
    ui.setCancelPending(true);
    try {
      const state = await api<ScanState>(
        `/api/scans/${activeScanId}`,
        { method: "DELETE" },
      );
      updateSession(state);
    } catch (error) {
      ui.showError(
        error instanceof Error ? error.message : String(error),
      );
    } finally {
      ui.setCancelPending(false);
    }
  }

  function schedulePoll(delay: number): void {
    if (pollTimer !== null) {
      window.clearTimeout(pollTimer);
    }
    pollTimer = window.setTimeout(
      () => void pollScan(),
      delay,
    );
  }

  async function pollScan(): Promise<void> {
    const scanId = getActiveScanId();
    if (!scanId) {
      return;
    }
    try {
      // Ask only for messages newer than the ones already shown, and for
      // the queues only if they changed.
      const known = getSession(scanId)?.state;
      const previous = known?.events ?? [];
      const queuesVersion = known?.queues ? known.queues_version : undefined;
      const query = typeof queuesVersion === "number"
        ? `&queues_since=${queuesVersion}`
        : "";
      const state = await api<ScanState>(
        `/api/scans/${scanId}?since=${lastSeq(previous)}${query}`,
      );
      state.events = mergeEvents(previous, state.events);
      if (state.queues === null) {
        state.queues = known?.queues ?? {};
      }
      updateSession(state);
      if (terminalStates.has(state.state)) {
        finishScan(state);
        return;
      }
      schedulePoll(1000);
    } catch (error) {
      setActiveScanId(null);
      ui.updateControlState();
      ui.showError(
        error instanceof Error ? error.message : String(error),
      );
    }
  }

  function updateSession(state: ScanState): void {
    const session = getSession(state.scan_id);
    if (!session) {
      return;
    }
    session.state = state;
    ui.renderSessionList();
    if (getSelectedScanId() === state.scan_id) {
      ui.renderSelectedSession();
    }
  }

  function finishScan(state: ScanState): void {
    updateSession(state);
    setActiveScanId(null);
    ui.updateControlState();
    ui.renderSessionList();
    if (getSelectedScanId() === state.scan_id) {
      ui.renderSelectedSession();
    }
  }

  /**
   * Pick up a scan that is already running.
   *
   * A scan runs on the host, not in the page, so reloading or reopening
   * the window used to lose sight of one that was still going. Asking the
   * host what is running lets the page attach to it as if it had started
   * it.
   */
  async function resumeScan(): Promise<ResumeOutcome> {
    if (getActiveScanId()) {
      return { rejoined: true, unwatched: [] };
    }
    let state: ScanState | null = null;
    let unwatched: UnwatchedScan[] = [];
    try {
      const found = await api<{
        scan: ScanState | null;
        unwatched?: UnwatchedScan[];
      }>("/api/scans/active");
      state = found.scan;
      unwatched = found.unwatched ?? [];
    } catch {
      return { rejoined: false, unwatched: [] };
    }
    if (!state) {
      return { rejoined: false, unwatched };
    }
    const sourcePath = state.source_directory ?? "";
    const started = new Date(state.created_at ?? "");
    const session: ScanSession = {
      id: state.scan_id,
      label: pathLabel(sourcePath),
      sourcePath,
      startedAt: Number.isNaN(started.valueOf()) ? new Date() : started,
      state,
      historical: false,
      loaded: true,
      caseId: null,
      resultsDirectory: state.results_directory ?? "",
      persistedStatus: null,
    };
    prependSession(session);
    setActiveScanId(session.id);
    setSelectedScanId(session.id);
    ui.updateControlState();
    void ui.selectSession(session.id);
    schedulePoll(100);
    return { rejoined: true, unwatched: [] };
  }

  return {
    startScan,
    resumeScan,
    cancelScan,
    stopScan,
    isServiceReady: () => serviceReady,
    setServiceReady: (ready: boolean) => {
      serviceReady = ready;
    },
  };
}