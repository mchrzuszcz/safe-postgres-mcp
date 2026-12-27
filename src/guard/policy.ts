import type { SqlExecutor } from "../db/executor.js";
import { GuardError } from "./redactor.js";

export interface KillSwitchState {
  active: boolean;
  reason: string;
  triggeredAtUtc: string | null;
}

export interface QuotaReservation {
  allowed: boolean;
  used: number;
  remaining: number;
}

export interface QuotaStore {
  reserve(actorId: string, toolName: string): Promise<QuotaReservation>;
}

/**
 * Deterministic circuit breaker that halts all tool execution after repeated
 * policy violations until manually reset with an explicit operator note.
 */
export class KillSwitch {
  private state: KillSwitchState = {
    active: false,
    reason: "",
    triggeredAtUtc: null,
  };

  getState(): KillSwitchState {
    return { ...this.state };
  }

  get active(): boolean {
    return this.state.active;
  }

  trip(reason: string): void {
    if (!this.state.active) {
      this.state = {
        active: true,
        reason,
        triggeredAtUtc: new Date().toISOString(),
      };
    }
  }

  manualReset(operatorNote: string): void {
    if (!operatorNote.trim()) {
      throw new GuardError(
        "OPERATOR_NOTE_REQUIRED",
        "Manual kill switch reset requires a non-empty operator note.",
      );
    }
    this.state = {
      active: false,
      reason: "",
      triggeredAtUtc: null,
    };
  }
}

export class InMemoryQuotaStore implements QuotaStore {
  private readonly maxCalls: number;
  private readonly windowMs: number;
  private readonly counters = new Map<string, { count: number; windowStart: number }>();

  constructor(options: { maxCalls: number; windowSeconds?: number }) {
    this.maxCalls = options.maxCalls;
    this.windowMs = (options.windowSeconds ?? 3600) * 1000;
  }

  async reserve(actorId: string, toolName: string): Promise<QuotaReservation> {
    const now = Date.now();
    const key = `${actorId}:${toolName}`;
    const existing = this.counters.get(key);

    if (!existing || now - existing.windowStart >= this.windowMs) {
      if (this.maxCalls <= 0) {
        return { allowed: false, used: 0, remaining: 0 };
      }
      this.counters.set(key, { count: 1, windowStart: now });
      return { allowed: true, used: 1, remaining: Math.max(0, this.maxCalls - 1) };
    }

    if (existing.count >= this.maxCalls) {
      return { allowed: false, used: existing.count, remaining: 0 };
    }

    existing.count += 1;
    return {
      allowed: true,
      used: existing.count,
      remaining: Math.max(0, this.maxCalls - existing.count),
    };
  }
}

/**
 * Quota store backed by the atomic PostgreSQL RPC public.atomic_quota_reserve().
 */
export class PgRpcQuotaStore implements QuotaStore {
  private readonly executor: SqlExecutor;
  private readonly maxCalls: number;
  private readonly windowSeconds: number;

  constructor(options: {
    executor: SqlExecutor;
    maxCalls: number;
    windowSeconds?: number;
  }) {
    this.executor = options.executor;
    this.maxCalls = options.maxCalls;
    this.windowSeconds = options.windowSeconds ?? 3600;
  }

  async reserve(actorId: string, toolName: string): Promise<QuotaReservation> {
    const nowMs = Date.now();
    const windowMs = this.windowSeconds * 1000;
    const windowStartIso = new Date(Math.floor(nowMs / windowMs) * windowMs).toISOString();

    const result = await this.executor.queryDirect<{
      allowed: boolean;
      used: number;
      remaining: number;
    }>(
      "SELECT allowed, used, remaining FROM public.atomic_quota_reserve($1, $2, $3::timestamptz, $4::integer)",
      [actorId, toolName, windowStartIso, this.maxCalls],
    );

    const row = result.rows[0];
    if (!row) {
      throw new GuardError("QUOTA_STORE_ERROR", "Quota reservation RPC returned no row.");
    }
    return {
      allowed: Boolean(row.allowed),
      used: Number(row.used),
      remaining: Number(row.remaining),
    };
  }
}

export interface PolicyEngineOptions {
  quotaStore: QuotaStore;
  allowedSchemas?: readonly string[];
  maxConsecutiveViolations?: number;
  killSwitch?: KillSwitch;
}

/**
 * Coordinates kill switch enforcement, consecutive-violation circuit breaking,
 * schema allowlisting, and per-actor quota reservation outside the LLM.
 */
export class GuardPolicyEngine {
  readonly killSwitch: KillSwitch;
  readonly allowedSchemas: readonly string[];
  private readonly quotaStore: QuotaStore;
  private readonly maxConsecutiveViolations: number;
  private consecutiveViolations = 0;

  constructor(options: PolicyEngineOptions) {
    this.quotaStore = options.quotaStore;
    this.allowedSchemas = options.allowedSchemas ?? ["public"];
    this.maxConsecutiveViolations = options.maxConsecutiveViolations ?? 5;
    this.killSwitch = options.killSwitch ?? new KillSwitch();
  }

  async authorizeToolCall(actorId: string, toolName: string): Promise<QuotaReservation> {
    if (this.killSwitch.active) {
      throw new GuardError(
        "KILL_SWITCH_ACTIVE",
        `Tool execution halted by kill switch: ${this.killSwitch.getState().reason}`,
      );
    }

    const reservation = await this.quotaStore.reserve(actorId, toolName);
    if (!reservation.allowed) {
      throw new GuardError(
        "QUOTA_EXCEEDED",
        `Quota exceeded for tool '${toolName}' (${reservation.used} calls used).`,
      );
    }

    return reservation;
  }

  recordViolation(reason: string): void {
    this.consecutiveViolations += 1;
    if (this.consecutiveViolations >= this.maxConsecutiveViolations) {
      this.killSwitch.trip(
        `Reached ${this.consecutiveViolations} consecutive policy violations (last: ${reason}).`,
      );
    }
  }

  recordSuccess(): void {
    this.consecutiveViolations = 0;
  }
}
