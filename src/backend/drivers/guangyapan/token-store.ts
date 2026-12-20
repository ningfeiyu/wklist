// GuangYaPan authoritative token store + distributed refresh lease
// Uses existing Cloudflare D1 binding (DIR_CACHE) for strong consistency and
// single-writer atomic CAS semantics, avoiding KV eventual-consistency races.
import {
  cipherPrefix,
  isSealedCiphertext,
  type FieldCipher,
} from "../../pkg/crypto"

export type TokenChainStatus = "ok" | "broken"

export interface TokenState {
  namespace: string
  accessToken: string
  refreshToken: string
  generation: number
  /** access_token 过期时间戳（毫秒），0 表示未知 */
  expiresAt: number
  /** 最近一次写入时间戳（毫秒） */
  updatedAt: number
  status: TokenChainStatus
  lastError: string
  lockOwner: string | null
  /** 租约过期时间戳（毫秒），0 表示无锁 */
  lockUntil: number
  /** 已淘汰/已知的 refresh_token SHA-256 指纹（绝不存明文） */
  refreshHistory: string[]
}

export interface TokenSeedInput {
  accessToken: string
  refreshToken: string
  expiresAt?: number
  nowMs?: number
}

export interface TokenCommitInput {
  accessToken: string
  refreshToken: string
  /** 本次刷新消费掉的旧 refresh_token（仅取指纹入历史） */
  previousRefreshToken: string
  expiresAt: number
  nowMs: number
}

export type GuangYaPanTokenErrorCode =
  | "TOKEN_CHAIN_BROKEN"
  | "REFRESH_WAIT_TIMEOUT"
  | "REFRESH_TRANSIENT"
  | "REFRESH_CAS_CONFLICT"
  | "TOKEN_EMPTY"

export class GuangYaPanTokenError extends Error {
  readonly code: GuangYaPanTokenErrorCode
  readonly generation?: number

  constructor(
    code: GuangYaPanTokenErrorCode,
    message: string,
    generation?: number,
  ) {
    super(message)
    this.name = "GuangYaPanTokenError"
    this.code = code
    this.generation = generation
  }
}

export interface TokenStore {
  get(namespace: string): Promise<TokenState | null>
  seedIfAbsent(namespace: string, input: TokenSeedInput): Promise<TokenState>
  tryAcquireLease(
    namespace: string,
    owner: string,
    nowMs: number,
    leaseMs: number,
  ): Promise<boolean>
  /**
   * CAS 提交新 token：仅当 lock_owner 与 expectedGeneration 均匹配时成功，
   * 同时将 generation + 1、状态置 ok 并释放租约。返回 null 表示被拒绝。
   */
  commitRefreshed(
    namespace: string,
    owner: string,
    expectedGeneration: number,
    update: TokenCommitInput,
  ): Promise<TokenState | null>
  /**
   * CAS 标记 refresh_token 链已断：仅当 lock_owner 与 expectedGeneration 匹配时生效，
   * 避免已过期的旧持有者误伤新代次。
   */
  markBroken(
    namespace: string,
    owner: string,
    expectedGeneration: number,
    errorMessage: string,
    nowMs: number,
  ): Promise<boolean>
  /** 仅释放自己持有的租约 */
  releaseLease(namespace: string, owner: string): Promise<void>
  /**
   * 采纳外部注入的新 token（管理员更新或链断后重新写入），仅当 expectedGeneration
   * 匹配时生效，防止覆盖并发刚完成的新刷新。
   */
  adoptExternalToken(
    namespace: string,
    expectedGeneration: number,
    input: TokenSeedInput,
  ): Promise<TokenState | null>
  /** 短信登录等显式重新认证成功后无条件写入新 token（generation + 1） */
  forceSetToken(namespace: string, input: TokenSeedInput): Promise<TokenState>
}

const MAX_HISTORY = 100

/** 判断刷新失败是否属于单链已断（不可恢复，禁止重试风暴） */
export function isBrokenRefreshError(message: string): boolean {
  const m = (message || "").toLowerCase()
  if (!m) return false
  return (
    m.includes("invalid refresh token") ||
    m.includes("invalid_refresh_token") ||
    m.includes("may be has been refreshed by other process") ||
    m.includes("refreshed by other process") ||
    m.includes("invalid_grant") ||
    m.includes("refresh token expired") ||
    m.includes("refresh_token expired") ||
    m.includes("token revoked") ||
    m.includes("refresh_token is empty")
  )
}

/** 计算 token 的 SHA-256 指纹（用于历史比对，日志/表历史列不存明文） */
export async function tokenFingerprint(token: string): Promise<string> {
  if (!token) return ""
  const bytes = new TextEncoder().encode(token)
  const digest = await crypto.subtle.digest("SHA-256", bytes)
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("")
}

/** 从 JWT access_token 的 exp 解析过期时间（毫秒）；非 JWT 或无 exp 返回 0 */
export function parseJwtExpMs(token: string): number {
  if (!token) return 0
  const parts = token.split(".")
  if (parts.length !== 3) return 0
  try {
    const b64 = parts[1].replace(/-/g, "+").replace(/_/g, "/")
    const pad = b64.length % 4 === 0 ? "" : "=".repeat(4 - (b64.length % 4))
    const json = atob(b64 + pad)
    const payload = JSON.parse(json)
    const exp = Number(payload?.exp)
    return Number.isFinite(exp) && exp > 0 ? Math.floor(exp * 1000) : 0
  } catch {
    return 0
  }
}

/** 生成本次刷新租约唯一标识 */
export function randomLeaseOwner(): string {
  const b = crypto.getRandomValues(new Uint8Array(12))
  return Array.from(b)
    .map((x) => x.toString(16).padStart(2, "0"))
    .join("")
}

function appendHistory(history: string[], fp: string): string[] {
  if (!fp) return history.slice(-MAX_HISTORY)
  const next = history.filter((x) => x !== fp)
  next.push(fp)
  return next.slice(-MAX_HISTORY)
}

function parseHistory(raw: unknown): string[] {
  if (Array.isArray(raw)) return raw.filter((x): x is string => typeof x === "string")
  if (typeof raw !== "string" || !raw) return []
  try {
    const parsed = JSON.parse(raw)
    return Array.isArray(parsed)
      ? parsed.filter((x): x is string => typeof x === "string")
      : []
  } catch {
    return []
  }
}

/** 判断 SQL 变更行数；兼容仅实现基本 run() 的最小 mock D1 */
function extractChanges(res: any): number | null {
  if (typeof res?.meta?.changes === "number") return res.meta.changes
  if (typeof res?.changes === "number") return res.changes
  return null
}

/** 清理错误信息中可能意外混入的敏感长串（仅做保守截断与前缀保留） */
export function sanitizeTokenError(message: string): string {
  return String(message || "unknown refresh error")
    .replace(/Bearer\s+\S+/gi, "Bearer [redacted]")
    .replace(/"(access_token|refresh_token)"\s*:\s*"[^"]*"/gi, '"$1":"[redacted]"')
    // 光鸭断链错误原文形如 "... RefreshToken gy.<长串>"，必须剥掉明文
    .replace(/\b(RefreshToken|AccessToken)\s+\S+/gi, "$1 [redacted]")
    .replace(/\bgy\.[A-Za-z0-9_-]{16,}/g, "gy.[redacted]")
    .slice(0, 500)
}

const CREATE_TABLE_SQL = `CREATE TABLE IF NOT EXISTS guangyapan_token_state (
  namespace TEXT PRIMARY KEY,
  access_token TEXT NOT NULL DEFAULT '',
  refresh_token TEXT NOT NULL DEFAULT '',
  generation INTEGER NOT NULL DEFAULT 0,
  expires_at INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'ok',
  last_error TEXT NOT NULL DEFAULT '',
  lock_owner TEXT,
  lock_until INTEGER NOT NULL DEFAULT 0,
  refresh_history TEXT NOT NULL DEFAULT '[]'
)`

const SELECT_STATE_SQL =
  "SELECT namespace, access_token, refresh_token, generation, expires_at, updated_at, status, last_error, lock_owner, lock_until, refresh_history " +
  "FROM guangyapan_token_state WHERE namespace = ?"

const readyDbs = new WeakSet<object>()

export interface D1TokenStoreOptions {
  /** 可选加密器工厂：复用部署配置的 DB_CIPHER（如 aes-256-gcm）保护 D1 落盘 token */
  getCipher?: () => Promise<FieldCipher | null>
}

export class D1TokenStore implements TokenStore {
  private db: any
  private getCipher?: () => Promise<FieldCipher | null>

  constructor(db: any, options: D1TokenStoreOptions = {}) {
    this.db = db
    this.getCipher = options.getCipher
  }

  private async ensureTable(): Promise<void> {
    if (readyDbs.has(this.db)) return
    await this.db.prepare(CREATE_TABLE_SQL).bind().run()
    readyDbs.add(this.db)
  }

  private async sealToken(plain: string): Promise<string> {
    if (!plain || !this.getCipher) return plain
    const cipher = await this.getCipher()
    if (!cipher || cipher.cipher === "none") return plain
    if (isSealedCiphertext(plain)) return plain
    return cipherPrefix(cipher.cipher) + (await cipher.encrypt(plain))
  }

  private async unsealToken(stored: string): Promise<string> {
    if (!stored || !isSealedCiphertext(stored)) return stored
    if (!this.getCipher) {
      throw new Error(
        "encrypted token found in D1 token store but no cipher is configured",
      )
    }
    const cipher = await this.getCipher()
    if (!cipher) {
      throw new Error(
        "encrypted token found in D1 token store but encryption key is unavailable",
      )
    }
    return cipher.decrypt(stored)
  }

  private async rowToState(row: any): Promise<TokenState> {
    return {
      namespace: String(row.namespace || ""),
      accessToken: await this.unsealToken(String(row.access_token || "")),
      refreshToken: await this.unsealToken(String(row.refresh_token || "")),
      generation: Number(row.generation || 0),
      expiresAt: Number(row.expires_at || 0),
      updatedAt: Number(row.updated_at || 0),
      status: row.status === "broken" ? "broken" : "ok",
      lastError: String(row.last_error || ""),
      lockOwner: row.lock_owner ? String(row.lock_owner) : null,
      lockUntil: Number(row.lock_until || 0),
      refreshHistory: parseHistory(row.refresh_history),
    }
  }

  async get(namespace: string): Promise<TokenState | null> {
    await this.ensureTable()
    const row = await this.db.prepare(SELECT_STATE_SQL).bind(namespace).first()
    return row ? this.rowToState(row) : null
  }

  async seedIfAbsent(
    namespace: string,
    input: TokenSeedInput,
  ): Promise<TokenState> {
    await this.ensureTable()
    const nowMs = input.nowMs ?? Date.now()
    const expiresAt = input.expiresAt ?? parseJwtExpMs(input.accessToken)
    const fp = await tokenFingerprint(input.refreshToken)
    const history = fp ? [fp] : []
    const sealedAt = await this.sealToken(input.accessToken)
    const sealedRt = await this.sealToken(input.refreshToken)
    await this.db
      .prepare(
        "INSERT OR IGNORE INTO guangyapan_token_state " +
          "(namespace, access_token, refresh_token, generation, expires_at, updated_at, status, last_error, lock_owner, lock_until, refresh_history) " +
          "VALUES (?, ?, ?, 0, ?, ?, 'ok', '', NULL, 0, ?)",
      )
      .bind(
        namespace,
        sealedAt,
        sealedRt,
        expiresAt,
        nowMs,
        JSON.stringify(history),
      )
      .run()
    const row = await this.get(namespace)
    if (!row) {
      throw new Error("failed to seed guangyapan_token_state row")
    }
    return row
  }

  async tryAcquireLease(
    namespace: string,
    owner: string,
    nowMs: number,
    leaseMs: number,
  ): Promise<boolean> {
    await this.ensureTable()
    const lockUntil = nowMs + leaseMs
    const res = await this.db
      .prepare(
        "UPDATE guangyapan_token_state " +
          "SET lock_owner = ?, lock_until = ? " +
          "WHERE namespace = ? " +
          "AND (lock_owner IS NULL OR lock_owner = '' OR lock_until <= ? OR lock_owner = ?)",
      )
      .bind(owner, lockUntil, namespace, nowMs, owner)
      .run()
    const changes = extractChanges(res)
    if (changes !== null) return changes > 0
    const row = await this.db.prepare(SELECT_STATE_SQL).bind(namespace).first()
    return Boolean(row && row.lock_owner === owner)
  }

  async commitRefreshed(
    namespace: string,
    owner: string,
    expectedGeneration: number,
    update: TokenCommitInput,
  ): Promise<TokenState | null> {
    await this.ensureTable()
    const current = await this.db
      .prepare("SELECT refresh_history FROM guangyapan_token_state WHERE namespace = ?")
      .bind(namespace)
      .first()
    if (!current) return null
    const prevFp = await tokenFingerprint(update.previousRefreshToken)
    const history = appendHistory(parseHistory(current.refresh_history), prevFp)
    const sealedAt = await this.sealToken(update.accessToken)
    const sealedRt = await this.sealToken(update.refreshToken)
    const res = await this.db
      .prepare(
        "UPDATE guangyapan_token_state " +
          "SET access_token = ?, refresh_token = ?, generation = generation + 1, " +
          "expires_at = ?, updated_at = ?, status = 'ok', last_error = '', " +
          "lock_owner = NULL, lock_until = 0, refresh_history = ? " +
          "WHERE namespace = ? AND lock_owner = ? AND generation = ?",
      )
      .bind(
        sealedAt,
        sealedRt,
        update.expiresAt,
        update.nowMs,
        JSON.stringify(history),
        namespace,
        owner,
        expectedGeneration,
      )
      .run()
    const changes = extractChanges(res)
    if (changes !== null && changes === 0) return null
    const next = await this.get(namespace)
    if (!next || next.generation !== expectedGeneration + 1) return null
    return next
  }

  async markBroken(
    namespace: string,
    owner: string,
    expectedGeneration: number,
    errorMessage: string,
    nowMs: number,
  ): Promise<boolean> {
    await this.ensureTable()
    const safeErr = sanitizeTokenError(errorMessage)
    const res = await this.db
      .prepare(
        "UPDATE guangyapan_token_state " +
          "SET status = 'broken', last_error = ?, updated_at = ?, lock_owner = NULL, lock_until = 0 " +
          "WHERE namespace = ? AND lock_owner = ? AND generation = ?",
      )
      .bind(safeErr, nowMs, namespace, owner, expectedGeneration)
      .run()
    const changes = extractChanges(res)
    if (changes !== null) return changes > 0
    const row = await this.get(namespace)
    return Boolean(row && row.status === "broken" && row.generation === expectedGeneration)
  }

  async releaseLease(namespace: string, owner: string): Promise<void> {
    await this.ensureTable()
    await this.db
      .prepare(
        "UPDATE guangyapan_token_state SET lock_owner = NULL, lock_until = 0 " +
          "WHERE namespace = ? AND lock_owner = ?",
      )
      .bind(namespace, owner)
      .run()
  }

  async adoptExternalToken(
    namespace: string,
    expectedGeneration: number,
    input: TokenSeedInput,
  ): Promise<TokenState | null> {
    await this.ensureTable()
    const current = await this.get(namespace)
    if (!current || current.generation !== expectedGeneration) return null
    const nowMs = input.nowMs ?? Date.now()
    const expiresAt = input.expiresAt ?? parseJwtExpMs(input.accessToken)
    const oldFp = await tokenFingerprint(current.refreshToken)
    const newFp = await tokenFingerprint(input.refreshToken)
    const history = appendHistory(
      appendHistory(current.refreshHistory, oldFp),
      newFp,
    )
    const sealedAt = await this.sealToken(input.accessToken)
    const sealedRt = await this.sealToken(input.refreshToken)
    const res = await this.db
      .prepare(
        "UPDATE guangyapan_token_state " +
          "SET access_token = ?, refresh_token = ?, generation = generation + 1, " +
          "expires_at = ?, updated_at = ?, status = 'ok', last_error = '', " +
          "lock_owner = NULL, lock_until = 0, refresh_history = ? " +
          "WHERE namespace = ? AND generation = ?",
      )
      .bind(
        sealedAt,
        sealedRt,
        expiresAt,
        nowMs,
        JSON.stringify(history),
        namespace,
        expectedGeneration,
      )
      .run()
    const changes = extractChanges(res)
    if (changes !== null && changes === 0) return null
    const next = await this.get(namespace)
    if (!next || next.generation !== expectedGeneration + 1) return null
    return next
  }

  async forceSetToken(
    namespace: string,
    input: TokenSeedInput,
  ): Promise<TokenState> {
    await this.ensureTable()
    const existing = await this.get(namespace)
    if (!existing) {
      return this.seedIfAbsent(namespace, input)
    }
    const nowMs = input.nowMs ?? Date.now()
    const expiresAt = input.expiresAt ?? parseJwtExpMs(input.accessToken)
    const oldFp = await tokenFingerprint(existing.refreshToken)
    const newFp = await tokenFingerprint(input.refreshToken)
    const history = appendHistory(
      appendHistory(existing.refreshHistory, oldFp),
      newFp,
    )
    const sealedAt = await this.sealToken(input.accessToken)
    const sealedRt = await this.sealToken(input.refreshToken)
    await this.db
      .prepare(
        "UPDATE guangyapan_token_state " +
          "SET access_token = ?, refresh_token = ?, generation = generation + 1, " +
          "expires_at = ?, updated_at = ?, status = 'ok', last_error = '', " +
          "lock_owner = NULL, lock_until = 0, refresh_history = ? " +
          "WHERE namespace = ?",
      )
      .bind(
        sealedAt,
        sealedRt,
        expiresAt,
        nowMs,
        JSON.stringify(history),
        namespace,
      )
      .run()
    const next = await this.get(namespace)
    if (!next) throw new Error("failed to persist forced token state")
    return next
  }
}

/** 进程内单飞回退存储（未绑定 DIR_CACHE 时使用，仍可防同 isolate 并发竞态） */
export class MemoryTokenStore implements TokenStore {
  private rows = new Map<string, TokenState>()

  private clone(row: TokenState): TokenState {
    return { ...row, refreshHistory: [...row.refreshHistory] }
  }

  async get(namespace: string): Promise<TokenState | null> {
    const row = this.rows.get(namespace)
    return row ? this.clone(row) : null
  }

  async seedIfAbsent(
    namespace: string,
    input: TokenSeedInput,
  ): Promise<TokenState> {
    const existing = this.rows.get(namespace)
    if (existing) return this.clone(existing)
    const nowMs = input.nowMs ?? Date.now()
    const expiresAt = input.expiresAt ?? parseJwtExpMs(input.accessToken)
    const fp = await tokenFingerprint(input.refreshToken)
    const row: TokenState = {
      namespace,
      accessToken: input.accessToken,
      refreshToken: input.refreshToken,
      generation: 0,
      expiresAt,
      updatedAt: nowMs,
      status: "ok",
      lastError: "",
      lockOwner: null,
      lockUntil: 0,
      refreshHistory: fp ? [fp] : [],
    }
    this.rows.set(namespace, row)
    return this.clone(row)
  }

  async tryAcquireLease(
    namespace: string,
    owner: string,
    nowMs: number,
    leaseMs: number,
  ): Promise<boolean> {
    const row = this.rows.get(namespace)
    if (!row) return false
    if (
      !row.lockOwner ||
      row.lockUntil <= nowMs ||
      row.lockOwner === owner
    ) {
      row.lockOwner = owner
      row.lockUntil = nowMs + leaseMs
      return true
    }
    return false
  }

  async commitRefreshed(
    namespace: string,
    owner: string,
    expectedGeneration: number,
    update: TokenCommitInput,
  ): Promise<TokenState | null> {
    const row = this.rows.get(namespace)
    if (!row) return null
    if (row.lockOwner !== owner || row.generation !== expectedGeneration) {
      return null
    }
    const prevFp = await tokenFingerprint(update.previousRefreshToken)
    row.accessToken = update.accessToken
    row.refreshToken = update.refreshToken
    row.generation += 1
    row.expiresAt = update.expiresAt
    row.updatedAt = update.nowMs
    row.status = "ok"
    row.lastError = ""
    row.lockOwner = null
    row.lockUntil = 0
    row.refreshHistory = appendHistory(row.refreshHistory, prevFp)
    return this.clone(row)
  }

  async markBroken(
    namespace: string,
    owner: string,
    expectedGeneration: number,
    errorMessage: string,
    nowMs: number,
  ): Promise<boolean> {
    const row = this.rows.get(namespace)
    if (!row) return false
    if (row.lockOwner !== owner || row.generation !== expectedGeneration) {
      return false
    }
    row.status = "broken"
    row.lastError = sanitizeTokenError(errorMessage)
    row.updatedAt = nowMs
    row.lockOwner = null
    row.lockUntil = 0
    return true
  }

  async releaseLease(namespace: string, owner: string): Promise<void> {
    const row = this.rows.get(namespace)
    if (row && row.lockOwner === owner) {
      row.lockOwner = null
      row.lockUntil = 0
    }
  }

  async adoptExternalToken(
    namespace: string,
    expectedGeneration: number,
    input: TokenSeedInput,
  ): Promise<TokenState | null> {
    const row = this.rows.get(namespace)
    if (!row || row.generation !== expectedGeneration) return null
    const nowMs = input.nowMs ?? Date.now()
    const expiresAt = input.expiresAt ?? parseJwtExpMs(input.accessToken)
    const oldFp = await tokenFingerprint(row.refreshToken)
    const newFp = await tokenFingerprint(input.refreshToken)
    row.accessToken = input.accessToken
    row.refreshToken = input.refreshToken
    row.generation += 1
    row.expiresAt = expiresAt
    row.updatedAt = nowMs
    row.status = "ok"
    row.lastError = ""
    row.lockOwner = null
    row.lockUntil = 0
    row.refreshHistory = appendHistory(
      appendHistory(row.refreshHistory, oldFp),
      newFp,
    )
    return this.clone(row)
  }

  async forceSetToken(
    namespace: string,
    input: TokenSeedInput,
  ): Promise<TokenState> {
    const existing = this.rows.get(namespace)
    if (!existing) return this.seedIfAbsent(namespace, input)
    const nowMs = input.nowMs ?? Date.now()
    const expiresAt = input.expiresAt ?? parseJwtExpMs(input.accessToken)
    const oldFp = await tokenFingerprint(existing.refreshToken)
    const newFp = await tokenFingerprint(input.refreshToken)
    existing.accessToken = input.accessToken
    existing.refreshToken = input.refreshToken
    existing.generation += 1
    existing.expiresAt = expiresAt
    existing.updatedAt = nowMs
    existing.status = "ok"
    existing.lastError = ""
    existing.lockOwner = null
    existing.lockUntil = 0
    existing.refreshHistory = appendHistory(
      appendHistory(existing.refreshHistory, oldFp),
      newFp,
    )
    return this.clone(existing)
  }
}
