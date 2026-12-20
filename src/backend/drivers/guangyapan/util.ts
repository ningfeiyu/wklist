// GuangYaPan (光亚盘) HTTP client + helpers
import { hmacSha1Base64, md5 } from "../../pkg/crypto"
import {
  GuangYaPanStateChanges,
  GypListResp,
  GypUploadTokenData,
  GypUploadTokenResp,
} from "./types"
import {
  GuangYaPanTokenError,
  MemoryTokenStore,
  TokenState,
  TokenStore,
  isBrokenRefreshError,
  parseJwtExpMs,
  randomLeaseOwner,
  sanitizeTokenError,
  tokenFingerprint,
} from "./token-store"

export const gypAccountBaseURL = "https://account.guangyapan.com"
export const gypApiBaseURL = "https://api.guangyapan.com"

export function normalizePhoneE164(phone: string): string {
  let p = (phone || "").trim().replace(/\s/g, "")
  if (!p) return ""
  if (p.startsWith("+")) {
    if (p.startsWith("+86") && p.length > 3) {
      return "+86 " + p.slice(3)
    }
    return p
  }
  const digits = p.replace(/\D/g, "")
  if (digits.startsWith("86") && digits.length > 11) {
    // handled below
  }
  if (digits.length === 11) return "+86 " + digits
  return p
}

export function randomDeviceID(): string {
  const b = crypto.getRandomValues(new Uint8Array(16))
  return Array.from(b)
    .map((x) => x.toString(16).padStart(2, "0"))
    .join("")
}

export function normalizeDeviceID(v: string): string {
  const s = (v || "").toLowerCase().replace(/-/g, "")
  if (s.length !== 32 || !/^[0-9a-f]+$/.test(s)) return ""
  return s
}

export function unixOrNow(v: number): string {
  return v > 0 ? new Date(v * 1000).toISOString() : new Date().toISOString()
}

function isSuccessMsg(msg: string): boolean {
  const m = (msg || "").trim().toLowerCase()
  if (!m) return true
  return m === "success" || m === "ok" || m.includes("成功")
}

function isUploadAlreadyDone(msg: string): boolean {
  const m = (msg || "").trim().toLowerCase()
  if (!m) return false
  return (
    m === "上传已完成" ||
    m === "upload completed" ||
    m === "already uploaded" ||
    m === "秒传成功"
  )
}

/** 瞬时错误状态码：退避后重试（408 请求超时 / 429 限流 / 网关 5xx） */
const TRANSIENT_STATUSES = new Set([408, 425, 429, 500, 502, 503, 504])

/** 默认刷新租约时长（毫秒）：覆盖单次光鸭刷新请求，持有者崩溃后可快速接管 */
export const DEFAULT_REFRESH_LEASE_MS = 15_000
/** 默认等待者轮询间隔（毫秒） */
export const DEFAULT_REFRESH_POLL_MS = 200
/** 默认等待租约超时（毫秒）：超时不并发补刷，防止打断单链 */
export const DEFAULT_REFRESH_WAIT_TIMEOUT_MS = 12_000
/** 默认提前刷新窗口（毫秒）：access_token 过期前 5 分钟主动单飞刷新 */
export const DEFAULT_PROACTIVE_REFRESH_WINDOW_MS = 5 * 60_000

export interface GuangYaPanClientOptions {
  /** 强一致 token 状态与分布式租约存储（生产用 D1TokenStore） */
  tokenStore?: TokenStore
  /** 存储身份命名空间（稳定指纹，不随 token 刷新变化） */
  tokenNamespace?: string
  /** 是否允许外部 addition 中的新 refresh_token 覆盖当前 ok 状态（如后台保存） */
  allowExternalSeed?: boolean
  leaseMs?: number
  pollIntervalMs?: number
  waitTimeoutMs?: number
  proactiveRefreshWindowMs?: number
  now?: () => number
  sleep?: (ms: number) => Promise<void>
}

export class GuangYaPanClient {
  private accessToken = ""
  private refreshToken = ""
  private tokenExpiresAt = 0
  private lastTtlMs = 0
  private tokenGeneration = -1
  private chainStatus: "ok" | "broken" = "ok"
  private lastTokenError = ""
  private initialAccessToken = ""
  private initialRefreshToken = ""
  private initialExpiresAt = 0
  private allowExternalSeed = false
  private tokenStore: TokenStore
  private hasCustomStore: boolean
  private tokenNamespace: string
  private leaseMs: number
  private pollIntervalMs: number
  private waitTimeoutMs: number
  private proactiveRefreshWindowMs: number
  private now: () => number
  private sleep: (ms: number) => Promise<void>
  private inflightRefresh: Promise<void> | null = null
  private clientId: string
  private deviceId: string
  private deviceSign: string
  private phoneNumber: string
  private captchaToken = ""
  /** 需要回写到存储配置的字段（token / captcha_token / verification_id 等） */
  onStateChanged?: (changes: GuangYaPanStateChanges) => Promise<void>

  constructor(addition: any, options: GuangYaPanClientOptions = {}) {
    this.clientId = addition.client_id || ""
    this.deviceId = addition.device_id || ""
    this.deviceSign = addition.device_sign || ""
    this.accessToken = addition.access_token || ""
    this.refreshToken = addition.refresh_token || ""
    this.tokenExpiresAt =
      Number(addition.token_expires_at || 0) || parseJwtExpMs(this.accessToken)
    this.initialAccessToken = this.accessToken
    this.initialRefreshToken = this.refreshToken
    this.initialExpiresAt = this.tokenExpiresAt
    this.phoneNumber = addition.phone_number || ""
    this.captchaToken = addition.captcha_token || ""
    this.hasCustomStore = Boolean(options.tokenStore)
    this.tokenStore = options.tokenStore || new MemoryTokenStore()
    this.tokenNamespace = options.tokenNamespace || "default"
    this.allowExternalSeed = Boolean(options.allowExternalSeed)
    this.leaseMs = options.leaseMs ?? DEFAULT_REFRESH_LEASE_MS
    this.pollIntervalMs = options.pollIntervalMs ?? DEFAULT_REFRESH_POLL_MS
    this.waitTimeoutMs = options.waitTimeoutMs ?? DEFAULT_REFRESH_WAIT_TIMEOUT_MS
    this.proactiveRefreshWindowMs =
      options.proactiveRefreshWindowMs ?? DEFAULT_PROACTIVE_REFRESH_WINDOW_MS
    this.now = options.now ?? (() => Date.now())
    this.sleep =
      options.sleep ?? ((ms: number) => new Promise((r) => setTimeout(r, ms)))
  }

  private accountHeaders(): Record<string, string> {
    return {
      Accept: "application/json, text/plain, */*",
      "Content-Type": "application/json",
      "X-Device-Model": "chrome%2F147.0.0.0",
      "X-Device-Name": "PC-Chrome",
      "X-Device-Sign": this.deviceSign,
      "X-Net-Work-Type": "NONE",
      "X-OS-Version": "MacIntel",
      "X-Platform-Version": "1",
      "X-Protocol-Version": "301",
      "X-Provider-Name": "NONE",
      "X-SDK-Version": "9.0.2",
      "X-Client-Id": this.clientId,
      "X-Client-Version": "0.0.1",
      "X-Device-Id": this.deviceId,
    }
  }

  private apiHeaders(): Record<string, string> {
    return {
      Accept: "application/json, text/plain, */*",
      "Content-Type": "application/json",
      Did: this.deviceId,
      Dt: "4",
      Authorization: "Bearer " + this.accessToken,
    }
  }

  get hasToken(): boolean {
    return !!this.accessToken
  }

  get hasRefreshToken(): boolean {
    return !!this.refreshToken
  }

  getAccessToken(): string {
    return this.accessToken
  }

  getRefreshToken(): string {
    return this.refreshToken
  }

  getTokenGeneration(): number {
    return this.tokenGeneration
  }

  isChainBroken(): boolean {
    return this.chainStatus === "broken"
  }

  getBrokenError(): GuangYaPanTokenError {
    return new GuangYaPanTokenError(
      "TOKEN_CHAIN_BROKEN",
      this.brokenMessage(this.lastTokenError),
      this.tokenGeneration >= 0 ? this.tokenGeneration : undefined,
    )
  }

  private brokenMessage(detail: string): string {
    const base = detail || "invalid refresh token"
    return `${base} (refresh token chain broken; please re-login or update refresh_token)`
  }

  private applyState(state: TokenState): void {
    this.accessToken = state.accessToken
    this.refreshToken = state.refreshToken
    this.tokenExpiresAt = state.expiresAt
    this.tokenGeneration = state.generation
    this.chainStatus = state.status
    this.lastTokenError = state.lastError
  }

  private effectiveProactiveWindowMs(): number {
    if (this.lastTtlMs > 0) {
      return Math.min(
        this.proactiveRefreshWindowMs,
        Math.floor(this.lastTtlMs * 0.2),
      )
    }
    return this.proactiveRefreshWindowMs
  }

  private isNearExpiry(stateExpiresAt: number): boolean {
    if (!stateExpiresAt || stateExpiresAt <= 0) return false
    const windowMs = this.effectiveProactiveWindowMs()
    return windowMs >= 0 && this.now() >= stateExpiresAt - windowMs
  }

  /**
   * 从强一致存储同步权威 token 状态：
   * - 表中尚无记录时，以当前 addition 作为种子写入（INSERT OR IGNORE 防并发覆盖）；
   * - 表中已有记录时，默认以 D1 为准（绕开 KV 最终一致与整对象覆盖竞态）；
   * - 仅当外部传入了一个未出现在 refresh_history 中的新 refresh_token，且允许外部
   *   覆盖（allowExternalSeed）或当前链已断（broken）时，才采纳新 token 并递增代次。
   */
  async syncTokenState(): Promise<TokenState | null> {
    const existing = await this.tokenStore.get(this.tokenNamespace)
    if (!existing) {
      if (!this.accessToken && !this.refreshToken) return null
      const seeded = await this.tokenStore.seedIfAbsent(this.tokenNamespace, {
        accessToken: this.accessToken,
        refreshToken: this.refreshToken,
        expiresAt: this.tokenExpiresAt || parseJwtExpMs(this.accessToken),
        nowMs: this.now(),
      })
      this.applyState(seeded)
      return seeded
    }

    const extRt = this.initialRefreshToken
    if (extRt && extRt !== existing.refreshToken) {
      const extFp = await tokenFingerprint(extRt)
      const isKnownHistory = extFp && existing.refreshHistory.includes(extFp)
      if (!isKnownHistory && (this.allowExternalSeed || existing.status === "broken")) {
        const adopted = await this.tokenStore.adoptExternalToken(
          this.tokenNamespace,
          existing.generation,
          {
            accessToken: this.initialAccessToken,
            refreshToken: extRt,
            expiresAt: this.initialExpiresAt || parseJwtExpMs(this.initialAccessToken),
            nowMs: this.now(),
          },
        )
        if (adopted) {
          this.allowExternalSeed = false
          this.applyState(adopted)
          return adopted
        }
        // 并发代次变化：重新读取最新权威状态
        const latest = await this.tokenStore.get(this.tokenNamespace)
        if (latest) {
          this.allowExternalSeed = false
          this.applyState(latest)
          return latest
        }
      }
    }

    const shouldSyncBack =
      this.allowExternalSeed &&
      (existing.refreshToken !== this.initialRefreshToken ||
        existing.accessToken !== this.initialAccessToken)
    this.allowExternalSeed = false
    this.applyState(existing)
    if (shouldSyncBack && existing.accessToken) {
      await this.onStateChanged?.({
        access_token: existing.accessToken,
        refresh_token: existing.refreshToken,
        token_expires_at: existing.expiresAt || undefined,
        token_generation: existing.generation,
      })
    }
    return existing
  }

  /** 主动检查过期窗口：过期前由抢到租约的单个实例提前刷新，减少被动 401 并发面 */
  async ensureFreshToken(): Promise<void> {
    if (this.chainStatus === "broken" && !this.allowExternalSeed) {
      throw this.getBrokenError()
    }
    if (
      this.hasToken &&
      this.tokenExpiresAt > 0 &&
      this.isNearExpiry(this.tokenExpiresAt) &&
      this.refreshToken
    ) {
      try {
        await this.refresh(this.accessToken, { proactive: true })
      } catch (e: any) {
        if (
          e instanceof GuangYaPanTokenError &&
          (e.code === "TOKEN_CHAIN_BROKEN" || e.code === "TOKEN_EMPTY")
        ) {
          throw e
        }
        // 主动刷新遇到瞬时错误且当前 access_token 尚未真正过期：允许继续用旧 token 发请求
        if (this.now() < this.tokenExpiresAt) return
        throw e
      }
    }
  }

  async validateToken(): Promise<void> {
    const res = await fetch(`${gypAccountBaseURL}/v1/user/me`, {
      headers: {
        ...this.accountHeaders(),
        Authorization: "Bearer " + this.accessToken,
      },
    })
    if (!res.ok) throw new Error(`validate token failed: ${res.status}`)
  }

  /**
   * 单飞刷新 access_token：
   * 1. 同 isolate 内共享 inflightRefresh promise；
   * 2. 跨 isolate 通过 TokenStore（D1）分布式租约抢锁；
   * 3. 抢不到的实例短轮询等待新代次出现后直接复用，绝不并发刷新；
   * 4. 租约过期可被其他实例接管；提交采用 lock_owner + generation CAS；
   * 5. 检测到单链已断时标记 broken，后续调用立即失败，避免重试风暴。
   */
  async refresh(
    staleAccessToken?: string,
    opts?: { proactive?: boolean },
  ): Promise<void> {
    if (this.inflightRefresh) {
      return this.inflightRefresh
    }
    const p = this.doRefresh(staleAccessToken, Boolean(opts?.proactive)).finally(
      () => {
        if (this.inflightRefresh === p) this.inflightRefresh = null
      },
    )
    this.inflightRefresh = p
    return p
  }

  private async doRefresh(
    staleAccessToken: string | undefined,
    proactive: boolean,
  ): Promise<void> {
    const initial = await this.syncTokenState()
    if (!initial) {
      throw new GuangYaPanTokenError("TOKEN_EMPTY", "refresh_token is empty")
    }
    if (initial.status === "broken") {
      throw this.getBrokenError()
    }
    if (
      staleAccessToken &&
      initial.accessToken &&
      initial.accessToken !== staleAccessToken
    ) {
      // 其他实例已经完成刷新，直接复用新 token
      this.applyState(initial)
      return
    }
    if (proactive && initial.expiresAt > 0 && !this.isNearExpiry(initial.expiresAt)) {
      this.applyState(initial)
      return
    }
    if (!initial.refreshToken) {
      throw new GuangYaPanTokenError(
        "TOKEN_EMPTY",
        "refresh_token is empty",
        initial.generation,
      )
    }

    const baselineGeneration = initial.generation
    const owner = randomLeaseOwner()
    const deadline = this.now() + this.waitTimeoutMs

    while (true) {
      const acquired = await this.tokenStore.tryAcquireLease(
        this.tokenNamespace,
        owner,
        this.now(),
        this.leaseMs,
      )
      if (acquired) {
        let holdLease = true
        try {
          // 拿到锁后二次确认最新状态（防竞态窗口内已有前驱完成刷新或标记断链）
          const latest = await this.tokenStore.get(this.tokenNamespace)
          if (!latest) {
            throw new GuangYaPanTokenError("TOKEN_EMPTY", "refresh_token is empty")
          }
          if (latest.status === "broken") {
            this.applyState(latest)
            throw this.getBrokenError()
          }
          if (latest.generation > baselineGeneration) {
            this.applyState(latest)
            return
          }
          if (
            staleAccessToken &&
            latest.accessToken &&
            latest.accessToken !== staleAccessToken
          ) {
            this.applyState(latest)
            return
          }
          if (
            proactive &&
            latest.expiresAt > 0 &&
            !this.isNearExpiry(latest.expiresAt)
          ) {
            this.applyState(latest)
            return
          }
          if (!latest.refreshToken) {
            throw new GuangYaPanTokenError(
              "TOKEN_EMPTY",
              "refresh_token is empty",
              latest.generation,
            )
          }

          let res: Response
          let out: any
          try {
            res = await fetch(`${gypAccountBaseURL}/v1/auth/token`, {
              method: "POST",
              headers: this.accountHeaders(),
              body: JSON.stringify({
                client_id: this.clientId,
                grant_type: "refresh_token",
                refresh_token: latest.refreshToken,
              }),
            })
            out = (await res.json().catch(() => ({}))) as any
          } catch (netErr: any) {
            const msg = sanitizeTokenError(
              "refresh token failed: " + (netErr?.message || String(netErr)),
            )
            // 单链 refresh_token 遇到网络异常/超时禁止在锁内盲目重试，
            // 因为服务端可能已消费旧 token；释放锁并交由上层处理。
            throw new GuangYaPanTokenError(
              "REFRESH_TRANSIENT",
              msg,
              latest.generation,
            )
          }

          if (!res.ok || out?.error || !out?.access_token) {
            const errMsg = sanitizeTokenError(
              "refresh token failed: " +
                (out?.error_description || out?.error || res.status),
            )
            if (isBrokenRefreshError(errMsg)) {
              const marked = await this.tokenStore.markBroken(
                this.tokenNamespace,
                owner,
                latest.generation,
                errMsg,
                this.now(),
              )
              if (marked) {
                holdLease = false
                this.chainStatus = "broken"
                this.lastTokenError = errMsg
                throw new GuangYaPanTokenError(
                  "TOKEN_CHAIN_BROKEN",
                  this.brokenMessage(errMsg),
                  latest.generation,
                )
              }
              // 标记失败说明代次已变化：重读看看是否已被其他实例接管并刷新成功
              const after = await this.tokenStore.get(this.tokenNamespace)
              if (after) {
                this.applyState(after)
                if (after.status === "ok" && after.generation > latest.generation) {
                  return
                }
                if (after.status === "broken") {
                  throw this.getBrokenError()
                }
              }
              throw new GuangYaPanTokenError(
                "REFRESH_CAS_CONFLICT",
                errMsg,
                latest.generation,
              )
            }
            throw new GuangYaPanTokenError(
              "REFRESH_TRANSIENT",
              errMsg,
              latest.generation,
            )
          }

          const expiresInSec = Number(out.expires_in || 0)
          const ttlMs = expiresInSec > 0 ? Math.floor(expiresInSec * 1000) : 0
          if (ttlMs > 0) this.lastTtlMs = ttlMs
          const newExpiresAt =
            ttlMs > 0 ? this.now() + ttlMs : parseJwtExpMs(out.access_token)
          const newRefreshToken =
            typeof out.refresh_token === "string" && out.refresh_token.trim()
              ? out.refresh_token.trim()
              : latest.refreshToken

          const committed = await this.tokenStore.commitRefreshed(
            this.tokenNamespace,
            owner,
            latest.generation,
            {
              accessToken: out.access_token,
              refreshToken: newRefreshToken,
              previousRefreshToken: latest.refreshToken,
              expiresAt: newExpiresAt,
              nowMs: this.now(),
            },
          )
          if (!committed) {
            // 租约过期导致提交被拒绝：绝不覆盖新代次，尝试读取胜出者状态
            const after = await this.tokenStore.get(this.tokenNamespace)
            if (after) {
              this.applyState(after)
              if (after.status === "ok" && after.generation > latest.generation) {
                return
              }
              if (after.status === "broken") {
                throw this.getBrokenError()
              }
            }
            throw new GuangYaPanTokenError(
              "REFRESH_CAS_CONFLICT",
              "refresh commit rejected: lease lost or stale generation",
              latest.generation,
            )
          }

          holdLease = false
          this.applyState(committed)
          // 回写 KV addition（best effort，仅备份；D1 仍为权威副本）
          try {
            await this.onStateChanged?.({
              access_token: committed.accessToken,
              refresh_token: committed.refreshToken,
              token_expires_at: committed.expiresAt || undefined,
              token_generation: committed.generation,
            })
          } catch {
            // 忽略 KV 回写失败：权威 token 已安全提交到 D1
          }
          return
        } finally {
          if (holdLease) {
            await this.tokenStore.releaseLease(this.tokenNamespace, owner).catch(() => {})
          }
        }
      }

      // 未抢到锁：短轮询等待持锁者提交新代次或标记断链；若锁过期下一轮会自动接管
      const remaining = deadline - this.now()
      if (remaining <= 0) {
        const latest = await this.tokenStore.get(this.tokenNamespace)
        if (latest) {
          if (latest.status === "broken") {
            this.applyState(latest)
            throw this.getBrokenError()
          }
          if (latest.generation > baselineGeneration) {
            this.applyState(latest)
            return
          }
        }
        throw new GuangYaPanTokenError(
          "REFRESH_WAIT_TIMEOUT",
          `refresh token wait timeout after ${this.waitTimeoutMs}ms (another instance holds lease)`,
          baselineGeneration,
        )
      }

      const waitMs = Math.min(this.pollIntervalMs, remaining)
      await this.sleep(waitMs)

      const polled = await this.tokenStore.get(this.tokenNamespace)
      if (!polled) {
        throw new GuangYaPanTokenError("TOKEN_EMPTY", "refresh_token is empty")
      }
      if (polled.status === "broken") {
        this.applyState(polled)
        throw this.getBrokenError()
      }
      if (polled.generation > baselineGeneration) {
        this.applyState(polled)
        return
      }
      if (
        staleAccessToken &&
        polled.accessToken &&
        polled.accessToken !== staleAccessToken
      ) {
        this.applyState(polled)
        return
      }
    }
  }

  /** 账号 API 错误信息整理：优先 error_description */
  private static accountErr(json: any, status: number): string {
    return (
      (json?.error_description || json?.error || "").trim() ||
      `status=${status}`
    )
  }

  /**
   * 获取/刷新图形验证 token（滑块验证的服务端凭据）。
   * force=false 且已有 token 时直接复用。对齐 Go 版 ensureCaptchaToken。
   */
  async ensureCaptchaToken(force = false): Promise<void> {
    if (!force && this.captchaToken) return

    const headers = this.accountHeaders()
    if (this.captchaToken) headers["X-Captcha-Token"] = this.captchaToken
    const res = await fetch(`${gypAccountBaseURL}/v1/shield/captcha/init`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        client_id: this.clientId,
        action: "POST:/v1/auth/verification",
        device_id: this.deviceId,
        meta: {
          username: this.phoneNumber,
          phone_number: this.phoneNumber,
          VERIFICATION_PHONE: this.phoneNumber,
        },
      }),
    })
    const out = (await res.json().catch(() => ({}))) as any
    if (!res.ok || out.error || !(out.captcha_token || "").trim()) {
      throw new Error(
        "init captcha token failed: " +
          GuangYaPanClient.accountErr(out, res.status),
      )
    }
    this.captchaToken = out.captcha_token.trim()
    await this.onStateChanged?.({ captcha_token: this.captchaToken })
  }

  /**
   * 请求发送短信验证码，返回 verification_id。
   * captcha token 过期/失效时自动刷新一次重试。对齐 Go 版 requestVerificationID。
   */
  async requestVerificationID(): Promise<string> {
    const doRequest = async (): Promise<{ res: Response; out: any }> => {
      const headers = this.accountHeaders()
      if (this.captchaToken) headers["X-Captcha-Token"] = this.captchaToken
      const res = await fetch(`${gypAccountBaseURL}/v1/auth/verification`, {
        method: "POST",
        headers,
        body: JSON.stringify({
          phone_number: this.phoneNumber,
          target: "ANY",
          client_id: this.clientId,
        }),
      })
      return { res, out: (await res.json().catch(() => ({}))) as any }
    }

    let { res, out } = await doRequest()
    // captcha 失效才触发刷新重试，重试上限 MAX_CAPTCHA_RETRIES 次
    // （初次请求 + 最多 2 次刷新重试 = 最多 3 次发码请求）
    const MAX_CAPTCHA_RETRIES = 2
    for (let retries = 0; ; retries++) {
      if (!this.isCaptchaInvalid(out)) {
        if (!res.ok || out.error || !(out.verification_id || "").trim()) {
          throw new Error(
            "request verification failed: " +
              GuangYaPanClient.accountErr(out, res.status),
          )
        }
        return out.verification_id.trim()
      }
      if (retries >= MAX_CAPTCHA_RETRIES) {
        throw new Error(
          "request verification failed after " +
            MAX_CAPTCHA_RETRIES +
            " captcha refreshes: " +
            GuangYaPanClient.accountErr(out, res.status),
        )
      }
      // captcha token 过期/失效：刷新后重试
      await this.ensureCaptchaToken(true)
      ;({ res, out } = await doRequest())
    }
  }

  private isCaptchaInvalid(out: any): boolean {
    const e = `${out?.error || ""} ${out?.error_description || ""}`
    return e.includes("captcha_invalid") || e.includes("captcha_token expired") || e.includes("No captcha")
  }

  /**
   * 用短信验证码完成登录：verify → signin，成功后写入 token 并回写。
   * 对齐 Go 版 loginBySMSCode。
   */
  async loginBySMSCode(
    verifyCode: string,
    verificationId: string,
  ): Promise<void> {
    let vid = (verificationId || "").trim()
    if (!vid) vid = await this.requestVerificationID()

    const verifyRes = await fetch(
      `${gypAccountBaseURL}/v1/auth/verification/verify`,
      {
        method: "POST",
        headers: this.accountHeaders(),
        body: JSON.stringify({
          verification_id: vid,
          verification_code: verifyCode,
          client_id: this.clientId,
        }),
      },
    )
    const step2 = (await verifyRes.json().catch(() => ({}))) as any
    if (
      !verifyRes.ok ||
      step2.error ||
      !(step2.verification_token || "").trim()
    ) {
      throw new Error(
        "verify code failed: " +
          GuangYaPanClient.accountErr(step2, verifyRes.status),
      )
    }

    const signinRes = await fetch(`${gypAccountBaseURL}/v1/auth/signin`, {
      method: "POST",
      headers: this.accountHeaders(),
      body: JSON.stringify({
        verification_code: verifyCode,
        verification_token: step2.verification_token.trim(),
        username: this.phoneNumber,
        client_id: this.clientId,
      }),
    })
    const out = (await signinRes.json().catch(() => ({}))) as any
    if (!signinRes.ok || out.error || !(out.access_token || "").trim()) {
      throw new Error(
        "signin failed: " + GuangYaPanClient.accountErr(out, signinRes.status),
      )
    }

    const newAccessToken = out.access_token.trim()
    const newRefreshToken = (out.refresh_token || "").trim()
    const expiresInSec = Number(out.expires_in || 0)
    const ttlMs = expiresInSec > 0 ? Math.floor(expiresInSec * 1000) : 0
    if (ttlMs > 0) this.lastTtlMs = ttlMs
    const newExpiresAt =
      ttlMs > 0 ? this.now() + ttlMs : parseJwtExpMs(newAccessToken)

    // 短信登录属于显式重新认证：无条件推进代次并清除 broken 状态
    const saved = await this.tokenStore.forceSetToken(this.tokenNamespace, {
      accessToken: newAccessToken,
      refreshToken: newRefreshToken,
      expiresAt: newExpiresAt,
      nowMs: this.now(),
    })
    this.applyState(saved)
    // 一次性短信码登录成功后不应复用，verification_id 也已消费
    await this.onStateChanged?.({
      access_token: saved.accessToken,
      refresh_token: saved.refreshToken,
      token_expires_at: saved.expiresAt || undefined,
      token_generation: saved.generation,
      verify_code: "",
      verification_id: "",
      send_code: false,
    })
  }

  /**
   * 业务 API 通用 POST：
   * - 401/403：刷新 access_token 后立即重试一次；
   * - 408/429/5xx 等瞬时错误：退避重试（光鸭网关 408 的响应体就是
   *   {"detail":"请求超时，请稍后重试"}，属于典型的可重试错误，不再直接抛给用户）；
   * - 其他非 2xx：抛错并附带响应体，便于定位接口层问题。
   */
  async postAPI<T>(path: string, body: any): Promise<T> {
    await this.ensureFreshToken()

    const doPost = async () => {
      const sentToken = this.accessToken
      const res = await fetch(`${gypApiBaseURL}${path}`, {
        method: "POST",
        headers: this.apiHeaders(),
        body: JSON.stringify(body ?? {}),
      })
      const text = await res.text().catch(() => "")
      const json = (() => {
        try {
          return text ? (JSON.parse(text) as T) : ({} as T)
        } catch {
          return {} as T
        }
      })()
      return { res, json, text, sentToken }
    }

    let refreshed = false
    let justRefreshed = false
    let lastStatus = 0
    let lastBody = ""
    // 初次请求 + 最多 2 次重试 = 最多 3 次
    const MAX_TRANSIENT_RETRIES = 2
    for (let attempt = 0; attempt <= MAX_TRANSIENT_RETRIES; attempt++) {
      if (attempt > 0 && !justRefreshed) {
        await this.sleep(attempt === 1 ? 500 : 1500)
      }
      justRefreshed = false
      const { res, json, text, sentToken } = await doPost()

      if (res.status === 401 || res.status === 403) {
        if (!refreshed && (this.refreshToken || this.hasCustomStore)) {
          // 传入本次实际携带的 access_token：若其他实例已先行完成刷新，
          // refresh() 会直接采纳新 token 而不再调用光鸭刷新接口。
          await this.refresh(sentToken)
          refreshed = true
          justRefreshed = true
          continue
        }
        throw new Error(`request failed: status=${res.status}${text ? " body=" + text : ""}`)
      }
      if (res.ok) return json

      lastStatus = res.status
      lastBody = text
      if (!TRANSIENT_STATUSES.has(res.status)) break
    }
    throw new Error(
      `request failed: status=${lastStatus}${lastBody ? " body=" + lastBody : ""}`,
    )
  }

  async getFileList(parentId: string, pageSize: number, orderBy: number, sortType: number, page = 0): Promise<GypListResp> {
    return this.postAPI<GypListResp>("/userres/v1/file/get_file_list", {
      parentId,
      page,
      pageSize,
      orderBy,
      sortType,
    })
  }

  /**
   * 获取文件下载直链。
   *
   * #214：官方 Web 前端现已改用 `/userres/v1/get_res_download_url`（2026-11 抓包确认），
   * 驱动早期移植用的 `/nd.bizuserres.s/v1/get_res_download_url` 是旧网关别名，
   * 正在逐步下线：部分账号/文件会随机出现 HTTP 408「请求超时，请稍后重试」
   * 或 HTTP 200 但 data 为空，上层表现为 raw_url 为空、下载 404。
   *
   * 策略：优先新端点，未拿到链接时回退旧端点；每个端点最多尝试 2 次
   * （postAPI 内部已对 408/429/5xx 做了退避重试）。业务层明确失败
   * （HTTP 200 + msg 错误）时立即换下一个端点。都失败才抛出带 code/msg 的错误。
   */
  async getDownloadURL(fileId: string): Promise<string> {
    const buildErr = (code: unknown, msg: string) =>
      `get download url failed: ` +
      `${code !== undefined ? `code=${code}, ` : ""}msg=${msg || "(empty)"}`
    // 新端点在前，旧端点兜底
    const paths = [
      "/userres/v1/get_res_download_url",
      "/nd.bizuserres.s/v1/get_res_download_url",
    ]
    let lastErr: Error | undefined
    for (const path of paths) {
      let msg = ""
      let code: number | undefined
      // 每个端点：初次请求 + 1 次重试（针对 msg=success 但 data 缺失的瞬时抖动）
      for (let attempt = 0; attempt < 2; attempt++) {
        if (attempt > 0) {
          await new Promise((r) => setTimeout(r, 1000))
        }
        try {
          const resp = await this.postAPI<any>(path, { fileId })
          const url = (
            resp?.data?.signedURL ||
            resp?.data?.downloadUrl ||
            ""
          ).trim()
          if (url) return url
          msg = resp?.msg || ""
          code = resp?.code
          lastErr = new Error(buildErr(code, msg))
          // 业务层明确失败（HTTP 200 + msg 错误）时不再重试本端点
          if (!isSuccessMsg(msg)) break
        } catch (e: any) {
          // HTTP 层失败（postAPI 已重试瞬时错误）：换下一个端点
          lastErr = e instanceof Error ? e : new Error(String(e))
          break
        }
      }
    }
    throw lastErr ?? new Error("get download url failed: no endpoint succeeded")
  }

  async getUploadToken(
    parentId: string,
    name: string,
    size: number,
    md5sum: string,
  ): Promise<{ data: GypUploadTokenData; code: number; alreadyDone: boolean }> {
    const res: any = { fileSize: size }
    if (md5sum) res.md5 = md5sum
    const resp = await this.postAPI<GypUploadTokenResp>(
      "/nd.bizuserres.s/v1/get_res_center_token",
      { capacity: 2, name, parentId, res },
    )
    const msg = resp.msg || ""
    const alreadyDone = resp.code === 156 || isUploadAlreadyDone(msg)
    if (!isSuccessMsg(msg) && !alreadyDone) {
      throw new Error("get upload token failed: " + msg)
    }
    return { data: resp.data, code: resp.code, alreadyDone }
  }

  async waitTaskDone(taskId: string): Promise<void> {
    for (let i = 0; i < 30; i++) {
      const out = await this.postAPI<any>("/nd.bizuserres.s/v1/get_task_status", {
        taskId,
      })
      if (!isSuccessMsg(out.msg)) {
        throw new Error("get task status failed: " + out.msg)
      }
      if (out.data?.status === 2) return
      if (out.data?.status === -1 || out.data?.status === 3) {
        throw new Error(`task ${taskId} failed with status=${out.data.status}`)
      }
      await new Promise((r) => setTimeout(r, 300))
    }
    throw new Error(`task ${taskId} timeout`)
  }

  async waitUploadTaskInfo(taskId: string): Promise<void> {
    for (let i = 0; i < 300; i++) {
      const out = await this.postAPI<any>(
        "/nd.bizuserres.s/v1/file/get_info_by_task_id",
        { taskId },
      )
      if (out.data?.fileId) return
      await new Promise((r) => setTimeout(r, 1000))
    }
    throw new Error(`upload task ${taskId} timeout`)
  }

  /** 计算文件 MD5（用于秒传） */
  static md5(content: Uint8Array): string {
    return md5(content)
  }
}

export { hmacSha1Base64, isSuccessMsg }
