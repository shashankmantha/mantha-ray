import "bootstrap/dist/css/bootstrap.min.css";
import "./styles.css";

import { api } from "./api";
import { flushSettings, loadSettings, updateSettings } from "./settings";
import { loadHistory, openCase, selectSession } from "./history";
import { configureRulePacks, loadRulePacks } from "./ui/rulePacks";
import { createScanController } from "./scanController";
import { configureArtifactTreePopout } from "./ui/artifactTree";
import {
  chooseResults,
  chooseSource,
  newScanButton,
  openCaseButton,
  resultsInput,
  sourceInput,
  startButton,
  stopButton,
} from "./ui/elements";
import { configureStopDialog, openStopDialog } from "./ui/stopDialog";
import type { ResourceOptions } from "./types";
import { configureLiveActivity } from "./ui/progress";
import {
  configureResourcePanel,
  getResourceSelection,
} from "./ui/resources";
import {
  configureOutputTabs,
  renderSelectedSession,
} from "./ui/results";
import {
  clearError,
  configureShell,
  renderSessionList,
  setServiceBadge,
  showError,
  showSetup,
  updateControlState,
  showNotice,} from "./ui/shell";

const scanController = createScanController({
  sourcePath: () => sourceInput.value,
  resultsDirectory: () => resultsInput.value,
  clearError,
  showError,
  updateControlState,
  renderSessionList,
  renderSelectedSession,
  selectSession,
  setCancelPending: (pending) => {
    stopButton.disabled = pending;
  },
  resourceSelection: getResourceSelection,
});

async function establishSession(): Promise<void> {
  const url = new URL(window.location.href);
  const token = url.searchParams.get("token");
  url.searchParams.delete("token");
  window.history.replaceState(
    {},
    "",
    `${url.pathname}${url.search}${url.hash}`,
  );
  if (!token) {
    await api<{ application_name: string }>(
      "/api/config",
    );
    return;
  }
  await api<{ ok: boolean }>("/api/session", {
    method: "POST",
    headers: {
      "X-Mantha-Ray-Token": token,
    },
    body: "{}",
  });
}

async function loadConfiguration(): Promise<void> {
  const config = await api<{
    default_results_directory: string;
    resource_profiles?: ResourceOptions;
  }>("/api/config");
  // Settings live on the host: the window runs the page in private mode,
  // so anything the page stores itself is lost when it closes.
  const saved = await loadSettings();
  const results = saved.resultsDirectory;
  resultsInput.value = typeof results === "string" && results
    ? results
    : config.default_results_directory;
  if (config.resource_profiles) {
    configureResourcePanel(config.resource_profiles, saved);
  }
  resultsInput.addEventListener("change", () => {
    updateSettings({ resultsDirectory: resultsInput.value });
  });
  window.addEventListener("pagehide", flushSettings);
}

async function checkHealth(): Promise<void> {
  const health = await api<{
    ok: boolean;
    docker_version?: string;
    error?: string;
  }>("/api/health");
  if (health.ok) {
    scanController.setServiceReady(true);
    setServiceBadge(
      `Docker ${health.docker_version ?? "ready"}`,
      "good",
    );
    updateControlState();
    return;
  }
  scanController.setServiceReady(false);
  setServiceBadge("Docker unavailable", "danger");
  updateControlState();
  showError(health.error ?? "Docker preflight failed.");
}

async function selectDirectory(
  purpose: "source" | "results",
  input: HTMLInputElement,
): Promise<void> {
  clearError();
  const response = await api<{ path: string | null }>(
    "/api/dialogs/directory",
    {
      method: "POST",
      body: JSON.stringify({
        purpose,
        current_path: input.value || null,
      }),
    },
  );
  if (response.path) {
    input.value = response.path;
    if (purpose === "results") {
      await loadHistory();
    }
  }
}

configureShell({
  selectSession: (id) => {
    void selectSession(id);
  },
  isServiceReady: () => scanController.isServiceReady(),
});

async function initialize(): Promise<void> {
  updateControlState();
  configureLiveActivity();
  configureOutputTabs();
  configureArtifactTreePopout();
  renderSessionList();
  newScanButton.addEventListener("click", () => {
    showSetup(true);
  });
  chooseSource.addEventListener("click", () => {
    void selectDirectory("source", sourceInput).catch(
      (error: unknown) => showError(
        error instanceof Error ? error.message : String(error),
      ),
    );
  });
  chooseResults.addEventListener("click", () => {
    void selectDirectory("results", resultsInput).catch(
      (error: unknown) => showError(
        error instanceof Error ? error.message : String(error),
      ),
    );
  });
  startButton.addEventListener(
    "click",
    () => void scanController.startScan(),
  );
  configureStopDialog({
    stopAndSave: () => void scanController.stopScan(),
    discard: () => void scanController.cancelScan(),
  });
  stopButton.addEventListener("click", openStopDialog);
  openCaseButton.addEventListener("click", () => void openCase());
  try {
    await establishSession();
    await loadConfiguration();
    configureRulePacks();
    void loadRulePacks();
    try {
      await loadHistory();
    } catch (error) {
      showError(
        "Saved scan history could not be loaded. "
        + (
          error instanceof Error
            ? error.message
            : String(error)
        ),
      );
    }
    await checkHealth();
    // A scan runs on the host, so one may still be going from before this
    // page loaded — after a reload, or after the window was closed and
    // reopened. Pick it back up rather than leaving it invisible.
    const resumed = await scanController.resumeScan();
    if (resumed.rejoined) {
      showNotice(
        "Picked up a scan that was already running. "
        + "Messages from before this window opened are not shown.",
      );
    } else if (resumed.unwatched.length > 0) {
      // The scan outlived whatever started it, so its progress went to a
      // process that is gone. It still writes its report when it finishes.
      const names = resumed.unwatched
        .map((scan) => scan.running_for
          ? `${scan.name} (started ${scan.running_for})`
          : scan.name)
        .join(", ");
      showNotice(
        `A scan is still running that this window cannot follow: ${names}. `
        + "It will still save its report to the results folder when it "
        + "finishes. To end it early and keep the work done so far, run "
        + "./scripts/stop-scan.sh in a terminal.",
      );
    }
  } catch (error) {
    setServiceBadge("Session unavailable", "danger");
    showError(
      error instanceof Error ? error.message : String(error),
    );
  }
}

void initialize();