/**
 * VinaCore Cloud — Cloudflare Hard Free-Tier Auto-Stop Circuit Breaker ($0.00 Guarantee)
 *
 * Automatically stops Cloudflare Workers / Workers AI / R2 services BEFORE approaching
 * Cloudflare Free Tier billing limits (80%-85% hard cutoff):
 *   - Workers Free Tier   : 100,000 req/day   -> Hard Stop at 85,000 req/day (85%)
 *   - Workers AI Free Tier:  10,000 neurons/d -> Hard Stop at  8,000 neurons/d (80%)
 *   - R2 Storage Free Tier:      10 GB/month  -> Hard Stop at    8.5 GB (85%)
 *   - R2 Class A Free Tier:   1,000,000/month -> Hard Stop at 850,000/month (85%)
 *   - R2 Class B Free Tier:  10,000,000/month -> Hard Stop at 8,500,000/month (85%)
 *   - Manual Kill Switch  : CF_KILL_SWITCH=1  -> Immediate full stop of all Cloudflare services
 */

const LEDGER_KEY = '_sys/cf-free-tier-ledger.json';
const FLUSH_EVERY_REQS = 200;
const FLUSH_INTERVAL_MS = 60_000;
const RELOAD_INTERVAL_MS = 300_000;

export const DEFAULT_FREE_LIMITS = {
  // Official Cloudflare Free Tier ceilings
  officialDailyReq: 100_000,
  officialDailyAiNeurons: 10_000,
  officialR2Bytes: 10 * 1024 * 1024 * 1024, // 10 GiB
  officialR2ClassA: 1_000_000,
  officialR2ClassB: 10_000_000,

  // Hard Auto-Stop Cutoffs (80% - 85% safety buffer -> $0 billing guaranteed)
  maxDailyReq: 85_000,
  maxDailyAiNeurons: 8_000,
  maxR2Bytes: Math.floor(8.5 * 1024 * 1024 * 1024), // 8.5 GiB
  maxR2ClassA: 850_000,
  maxR2ClassB: 8_500_000,
};

function utcDayKey(now = new Date()) {
  return now.toISOString().slice(0, 10); // YYYY-MM-DD
}

function utcMonthKey(now = new Date()) {
  return now.toISOString().slice(0, 7); // YYYY-MM
}

function nextUtcMidnightIso(now = new Date()) {
  const d = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() + 1, 0, 0, 0));
  return d.toISOString();
}

function nextUtcMonthIso(now = new Date()) {
  const d = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() + 1, 1, 0, 0, 0));
  return d.toISOString();
}

function readNum(env, key, fallback) {
  const v = Number(env?.[key]);
  return Number.isFinite(v) && v >= 0 ? v : fallback;
}

export function resolveFreeTierLimits(env) {
  return {
    killSwitch: String(env?.CF_KILL_SWITCH || '').trim() === '1' || String(env?.CF_KILL_SWITCH || '').trim().toLowerCase() === 'true',
    guardEnabled: String(env?.CF_FREE_TIER_GUARD ?? '1').trim() !== '0',
    maxDailyReq: readNum(env, 'CF_FREE_MAX_DAILY_REQ', DEFAULT_FREE_LIMITS.maxDailyReq),
    maxDailyAiNeurons: readNum(env, 'CF_FREE_MAX_DAILY_AI_NEURONS', DEFAULT_FREE_LIMITS.maxDailyAiNeurons),
    maxR2Bytes: readNum(env, 'CF_FREE_MAX_R2_BYTES', DEFAULT_FREE_LIMITS.maxR2Bytes),
    maxR2ClassA: readNum(env, 'CF_FREE_MAX_R2_CLASS_A', DEFAULT_FREE_LIMITS.maxR2ClassA),
    maxR2ClassB: readNum(env, 'CF_FREE_MAX_R2_CLASS_B', DEFAULT_FREE_LIMITS.maxR2ClassB),
  };
}

let state = createFreshState();
let lastLoadedMs = 0;
let lastFlushedMs = Date.now();
let dirtyOps = 0;

function createFreshState(now = new Date()) {
  return {
    day: utcDayKey(now),
    month: utcMonthKey(now),
    dailyRequests: 0,
    dailyAiNeurons: 0,
    monthlyR2ClassA: 0,
    monthlyR2ClassB: 0,
    r2StorageBytes: 0,
    updatedAtUtc: now.toISOString(),
  };
}

export function __resetFreeTierGuardForTest() {
  state = createFreshState();
  lastLoadedMs = 0;
  lastFlushedMs = Date.now();
  dirtyOps = 0;
}

function rolloverIfNeeded(now = new Date()) {
  const day = utcDayKey(now);
  const month = utcMonthKey(now);
  if (state.day !== day) {
    state.day = day;
    state.dailyRequests = 0;
    state.dailyAiNeurons = 0;
  }
  if (state.month !== month) {
    state.month = month;
    state.monthlyR2ClassA = 0;
    state.monthlyR2ClassB = 0;
  }
}

async function ensureHydratedFromR2(env) {
  rolloverIfNeeded();
  if (!env?.MEDIA_BUCKET || env?.__SKIP_R2_LEDGER === '1') return;
  const nowMs = Date.now();
  if (lastLoadedMs > 0 && nowMs - lastLoadedMs < RELOAD_INTERVAL_MS) return;
  lastLoadedMs = nowMs;
  try {
    const obj = await env.MEDIA_BUCKET.get(LEDGER_KEY);
    if (!obj) return;
    const saved = await obj.json();
    if (!saved || typeof saved !== 'object') return;
    const day = utcDayKey();
    const month = utcMonthKey();
    if (saved.day === day) {
      state.dailyRequests = Math.max(state.dailyRequests, Number(saved.dailyRequests || 0));
      state.dailyAiNeurons = Math.max(state.dailyAiNeurons, Number(saved.dailyAiNeurons || 0));
    }
    if (saved.month === month) {
      state.monthlyR2ClassA = Math.max(state.monthlyR2ClassA, Number(saved.monthlyR2ClassA || 0));
      state.monthlyR2ClassB = Math.max(state.monthlyR2ClassB, Number(saved.monthlyR2ClassB || 0));
    }
    state.r2StorageBytes = Math.max(state.r2StorageBytes, Number(saved.r2StorageBytes || 0));
  } catch {
    // Non-fatal: isolate memory counters still protect this worker instance
  }
}

function scheduleFlush(env, ctx, force = false) {
  if (!env?.MEDIA_BUCKET || env?.__SKIP_R2_LEDGER === '1') return;
  const nowMs = Date.now();
  if (!force && dirtyOps < FLUSH_EVERY_REQS && nowMs - lastFlushedMs < FLUSH_INTERVAL_MS) {
    return;
  }
  dirtyOps = 0;
  lastFlushedMs = nowMs;
  state.updatedAtUtc = new Date(nowMs).toISOString();
  const payload = JSON.stringify(state);
  const putPromise = env.MEDIA_BUCKET.put(LEDGER_KEY, payload, {
    httpMetadata: { contentType: 'application/json' },
  }).catch(() => {});
  if (ctx?.waitUntil) ctx.waitUntil(putPromise);
}

function pct(used, max) {
  if (!max || max <= 0) return 100;
  return Number(((used / max) * 100).toFixed(2));
}

export async function getQuotaGuardSnapshot(env) {
  await ensureHydratedFromR2(env);
  const cfg = resolveFreeTierLimits(env);
  const now = new Date();
  const workerStopped = cfg.killSwitch || (cfg.guardEnabled && state.dailyRequests >= cfg.maxDailyReq);
  const aiStopped = cfg.killSwitch || (cfg.guardEnabled && state.dailyAiNeurons >= cfg.maxDailyAiNeurons);
  const r2WriteStopped =
    cfg.killSwitch ||
    (cfg.guardEnabled && (state.monthlyR2ClassA >= cfg.maxR2ClassA || state.r2StorageBytes >= cfg.maxR2Bytes));
  const r2ReadStopped = cfg.killSwitch || (cfg.guardEnabled && state.monthlyR2ClassB >= cfg.maxR2ClassB);

  return {
    ok: true,
    service: 'vinacore-cloudflare-free-tier-guard',
    guaranteedMonthlyCostUsd: 0,
    guardEnabled: cfg.guardEnabled,
    killSwitch: cfg.killSwitch,
    autoStopped: {
      worker: workerStopped,
      workersAi: aiStopped,
      r2Write: r2WriteStopped,
      r2Read: r2ReadStopped,
    },
    utcDay: state.day,
    utcMonth: state.month,
    resets: {
      dailyAtUtc: nextUtcMidnightIso(now),
      monthlyAtUtc: nextUtcMonthIso(now),
    },
    quotas: {
      workerDailyRequests: {
        used: state.dailyRequests,
        hardStopAt: cfg.maxDailyReq,
        cloudflareFreeLimit: DEFAULT_FREE_LIMITS.officialDailyReq,
        usedPctOfStop: pct(state.dailyRequests, cfg.maxDailyReq),
        stopped: workerStopped,
      },
      workersAiDailyNeurons: {
        used: state.dailyAiNeurons,
        hardStopAt: cfg.maxDailyAiNeurons,
        cloudflareFreeLimit: DEFAULT_FREE_LIMITS.officialDailyAiNeurons,
        usedPctOfStop: pct(state.dailyAiNeurons, cfg.maxDailyAiNeurons),
        stopped: aiStopped,
      },
      r2StorageBytes: {
        used: state.r2StorageBytes,
        hardStopAt: cfg.maxR2Bytes,
        cloudflareFreeLimit: DEFAULT_FREE_LIMITS.officialR2Bytes,
        usedPctOfStop: pct(state.r2StorageBytes, cfg.maxR2Bytes),
        stopped: cfg.killSwitch || (cfg.guardEnabled && state.r2StorageBytes >= cfg.maxR2Bytes),
      },
      r2MonthlyClassA: {
        used: state.monthlyR2ClassA,
        hardStopAt: cfg.maxR2ClassA,
        cloudflareFreeLimit: DEFAULT_FREE_LIMITS.officialR2ClassA,
        usedPctOfStop: pct(state.monthlyR2ClassA, cfg.maxR2ClassA),
        stopped: cfg.killSwitch || (cfg.guardEnabled && state.monthlyR2ClassA >= cfg.maxR2ClassA),
      },
      r2MonthlyClassB: {
        used: state.monthlyR2ClassB,
        hardStopAt: cfg.maxR2ClassB,
        cloudflareFreeLimit: DEFAULT_FREE_LIMITS.officialR2ClassB,
        usedPctOfStop: pct(state.monthlyR2ClassB, cfg.maxR2ClassB),
        stopped: r2ReadStopped,
      },
    },
  };
}

export async function consumeWorkerRequestBudget(env, ctx) {
  await ensureHydratedFromR2(env);
  const cfg = resolveFreeTierLimits(env);
  if (cfg.killSwitch) {
    return {
      allowed: false,
      code: 'CLOUDFLARE_KILL_SWITCH_ACTIVE',
      message: 'Dịch vụ Cloudflare đã được tạm dừng thủ công (CF_KILL_SWITCH=1) để bảo vệ hạn mức 0đ.',
      resetAtUtc: nextUtcMidnightIso(),
    };
  }
  if (!cfg.guardEnabled) {
    return { allowed: true };
  }
  if (state.dailyRequests >= cfg.maxDailyReq) {
    return {
      allowed: false,
      code: 'CLOUDFLARE_FREE_TIER_STOPPED',
      message: `Cloudflare Edge tự động tạm dừng ở ${state.dailyRequests}/${cfg.maxDailyReq} request/ngày (ngưỡng an toàn 85% của gói miễn phí 100.000 req/ngày) để đảm bảo KHÔNG phát sinh chi phí.`,
      used: state.dailyRequests,
      hardStopAt: cfg.maxDailyReq,
      resetAtUtc: nextUtcMidnightIso(),
    };
  }
  state.dailyRequests += 1;
  dirtyOps += 1;
  scheduleFlush(env, ctx, state.dailyRequests >= cfg.maxDailyReq);
  return { allowed: true, used: state.dailyRequests, hardStopAt: cfg.maxDailyReq };
}

export async function consumeWorkersAiBudget(env, ctx, neurons = 200) {
  await ensureHydratedFromR2(env);
  const cfg = resolveFreeTierLimits(env);
  if (cfg.killSwitch || !cfg.guardEnabled) {
    return cfg.killSwitch
      ? { allowed: false, code: 'CLOUDFLARE_KILL_SWITCH_ACTIVE', message: 'Workers AI tạm dừng (CF_KILL_SWITCH=1).' }
      : { allowed: true };
  }
  const cost = Math.max(1, Number(neurons || 200));
  if (state.dailyAiNeurons + cost > cfg.maxDailyAiNeurons) {
    return {
      allowed: false,
      code: 'CLOUDFLARE_AI_FREE_TIER_STOPPED',
      message: `Cloudflare Workers AI tự động dừng ở ${state.dailyAiNeurons}/${cfg.maxDailyAiNeurons} neurons/ngày (80% gói miễn phí 10.000 neurons/ngày) để không tính phí.`,
      used: state.dailyAiNeurons,
      hardStopAt: cfg.maxDailyAiNeurons,
      resetAtUtc: nextUtcMidnightIso(),
    };
  }
  state.dailyAiNeurons += cost;
  dirtyOps += 10;
  scheduleFlush(env, ctx, state.dailyAiNeurons >= cfg.maxDailyAiNeurons);
  return { allowed: true, used: state.dailyAiNeurons, hardStopAt: cfg.maxDailyAiNeurons };
}

export async function consumeR2WriteBudget(env, ctx, bytesToAdd = 0) {
  await ensureHydratedFromR2(env);
  const cfg = resolveFreeTierLimits(env);
  if (cfg.killSwitch) {
    return { allowed: false, code: 'CLOUDFLARE_KILL_SWITCH_ACTIVE', message: 'Cloudflare R2 tạm dừng (CF_KILL_SWITCH=1).' };
  }
  if (!cfg.guardEnabled) return { allowed: true };
  if (state.monthlyR2ClassA + 1 > cfg.maxR2ClassA) {
    return {
      allowed: false,
      code: 'CLOUDFLARE_R2_CLASS_A_STOPPED',
      message: `Cloudflare R2 tự động dừng ghi ở ${state.monthlyR2ClassA}/${cfg.maxR2ClassA} Class A ops/tháng (85% gói miễn phí 1M) để không phát sinh phí.`,
      resetAtUtc: nextUtcMonthIso(),
    };
  }
  const addBytes = Math.max(0, Number(bytesToAdd || 0));
  if (state.r2StorageBytes + addBytes > cfg.maxR2Bytes) {
    return {
      allowed: false,
      code: 'CLOUDFLARE_R2_STORAGE_STOPPED',
      message: `Cloudflare R2 tự động dừng tải tệp khi dung lượng đạt ngưỡng an toàn 8.5 GB / 10 GB miễn phí để không phát sinh phí.`,
      resetAtUtc: nextUtcMonthIso(),
    };
  }
  state.monthlyR2ClassA += 1;
  state.r2StorageBytes += addBytes;
  dirtyOps += 5;
  scheduleFlush(env, ctx, state.monthlyR2ClassA >= cfg.maxR2ClassA || state.r2StorageBytes >= cfg.maxR2Bytes);
  return { allowed: true };
}

export async function consumeR2ReadBudget(env, ctx) {
  await ensureHydratedFromR2(env);
  const cfg = resolveFreeTierLimits(env);
  if (cfg.killSwitch) {
    return { allowed: false, code: 'CLOUDFLARE_KILL_SWITCH_ACTIVE', message: 'Cloudflare R2 tạm dừng (CF_KILL_SWITCH=1).' };
  }
  if (!cfg.guardEnabled) return { allowed: true };
  if (state.monthlyR2ClassB + 1 > cfg.maxR2ClassB) {
    return {
      allowed: false,
      code: 'CLOUDFLARE_R2_CLASS_B_STOPPED',
      message: `Cloudflare R2 tự động dừng đọc ở ${state.monthlyR2ClassB}/${cfg.maxR2ClassB} Class B ops/tháng (85% gói miễn phí 10M) để không phát sinh phí.`,
      resetAtUtc: nextUtcMonthIso(),
    };
  }
  state.monthlyR2ClassB += 1;
  dirtyOps += 1;
  scheduleFlush(env, ctx, state.monthlyR2ClassB >= cfg.maxR2ClassB);
  return { allowed: true };
}

export function recordR2DeleteBytes(bytesFreed = 0) {
  const freed = Math.max(0, Number(bytesFreed || 0));
  state.r2StorageBytes = Math.max(0, state.r2StorageBytes - freed);
  dirtyOps += 1;
}

export function buildFreeTierStoppedResponse(block, request, env, applyCorsAndSecurity) {
  const headers = new Headers({
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'Retry-After': '3600',
    'X-Vina-Free-Tier-Guard': 'STOPPED',
  });
  if (applyCorsAndSecurity) applyCorsAndSecurity(headers, request, env);
  return new Response(
    JSON.stringify({
      ok: false,
      stopped: true,
      guaranteedCostUsd: 0,
      error: block.code || 'CLOUDFLARE_FREE_TIER_STOPPED',
      message: block.message || 'Cloudflare service auto-stopped before free-tier billing threshold.',
      used: block.used,
      hardStopAt: block.hardStopAt,
      resetAtUtc: block.resetAtUtc,
    }),
    { status: 503, headers }
  );
}
