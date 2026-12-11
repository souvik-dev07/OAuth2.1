import { runMailOutboxPass } from "../infrastructure/mail/mail-service";

export interface MailWorkerHandle {
  stop: () => Promise<void>;
}

export function startMailWorker(opts?: {
  pollIntervalMs?: number;
  batchSize?: number;
  maxDurationMs?: number;
  stopTimeoutMs?: number;
  onError?: (err: unknown) => void;
}): MailWorkerHandle {
  const pollIntervalMs = Math.max(100, opts?.pollIntervalMs ?? 1000);
  const batchSize = Math.max(1, opts?.batchSize ?? 5);
  const maxDurationMs = Math.max(1000, opts?.maxDurationMs ?? 20_000);
  const stopTimeoutMs = Math.max(100, opts?.stopTimeoutMs ?? 5000);

  const abortController = new AbortController();
  let stopped = false;
  let timer: ReturnType<typeof setTimeout> | null = null;
  let inFlight: Promise<void> | null = null;

  const tick = async () => {
    if (stopped) return;
    try {
      const processed = await runMailOutboxPass(batchSize, {
        maxDurationMs,
        signal: abortController.signal,
      });
      if (!stopped) {
        // Poll immediately if a full batch was processed; otherwise wait pollIntervalMs
        const delay = processed >= batchSize ? 50 : pollIntervalMs;
        timer = setTimeout(() => {
          inFlight = tick();
        }, delay);
      }
    } catch (err) {
      opts?.onError?.(err);
      if (!stopped) {
        timer = setTimeout(() => {
          inFlight = tick();
        }, Math.min(5000, pollIntervalMs * 2));
      }
    }
  };

  inFlight = tick();

  return {
    async stop() {
      stopped = true;
      abortController.abort();
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
      if (inFlight) {
        let stopTimer: ReturnType<typeof setTimeout> | null = null;
        await Promise.race([
          inFlight.catch(() => {}),
          new Promise<void>((resolve) => {
            stopTimer = setTimeout(resolve, stopTimeoutMs);
          }),
        ]);
        if (stopTimer) clearTimeout(stopTimer);
      }
    },
  };
}
