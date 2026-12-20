import test from "node:test"
import assert from "node:assert/strict"
import { createFieldCipher } from "../../pkg/crypto"
import {
  D1TokenStore,
  GuangYaPanTokenError,
  MemoryTokenStore,
  isBrokenRefreshError,
  parseJwtExpMs,
  sanitizeTokenError,
  tokenFingerprint,
} from "./token-store"
import { GuangYaPanClient } from "./util"
import { GuangYaPanDriver } from "./driver"
import { getDb, saveDb, setEnvCtx } from "../../internal/model/db"
import { dirCacheNamespace } from "../../internal/op/dir-cache"
import { getDriver } from "../../internal/op/storage"

interface FakeRow {
  namespace: string
  access_token: string
  refresh_token: string
  generation: number
  expires_at: number
  updated_at: number
  status: string
  last_error: string
  lock_owner: string | null
  lock_until: number
  refresh_history: string
}

/**
 * 模拟 Cloudflare D1（单库串行写、强一致、支持 meta.changes 与自动建表检查）。
 */
function createFakeD1() {
  const rows = new Map<string, FakeRow>()
  let tableCreated = false
  let createCalls = 0
  let selectCalls = 0

  const db = {
    prepare(sql: string) {
      return {
        bind(...args: any[]) {
          return {
            async first() {
              if (!tableCreated) throw new Error("no such table: guangyapan_token_state")
              if (sql.includes("SELECT refresh_history")) {
                selectCalls++
                const row = rows.get(args[0])
                return row ? { refresh_history: row.refresh_history } : null
              }
              if (sql.startsWith("SELECT")) {
                selectCalls++
                const row = rows.get(args[0])
                return row ? { ...row } : null
              }
              throw new Error(`unexpected first() SQL: ${sql}`)
            },
            async run() {
              if (sql.startsWith("CREATE TABLE IF NOT EXISTS guangyapan_token_state")) {
                tableCreated = true
                createCalls++
                return { success: true, meta: { changes: 0 } }
              }
              if (!tableCreated) throw new Error("no such table: guangyapan_token_state")

              if (sql.startsWith("INSERT OR IGNORE INTO guangyapan_token_state")) {
                const [ns, at, rt, expiresAt, updatedAt, history] = args
                if (rows.has(ns)) return { success: true, meta: { changes: 0 } }
                rows.set(ns, {
                  namespace: ns,
                  access_token: at,
                  refresh_token: rt,
                  generation: 0,
                  expires_at: expiresAt,
                  updated_at: updatedAt,
                  status: "ok",
                  last_error: "",
                  lock_owner: null,
                  lock_until: 0,
                  refresh_history: history,
                })
                return { success: true, meta: { changes: 1 } }
              }

              // tryAcquireLease
              if (sql.includes("SET lock_owner = ?, lock_until = ?")) {
                const [owner, lockUntil, ns, nowMs, sameOwner] = args
                const row = rows.get(ns)
                if (!row) return { success: true, meta: { changes: 0 } }
                const canAcquire =
                  !row.lock_owner ||
                  row.lock_owner === "" ||
                  row.lock_until <= nowMs ||
                  row.lock_owner === sameOwner
                if (!canAcquire) return { success: true, meta: { changes: 0 } }
                row.lock_owner = owner
                row.lock_until = lockUntil
                return { success: true, meta: { changes: 1 } }
              }

              // commitRefreshed (CAS by lock_owner + generation)
              if (
                sql.includes("generation = generation + 1") &&
                sql.includes("WHERE namespace = ? AND lock_owner = ? AND generation = ?")
              ) {
                const [at, rt, expiresAt, updatedAt, history, ns, owner, expectedGen] =
                  args
                const row = rows.get(ns)
                if (!row || row.lock_owner !== owner || row.generation !== expectedGen) {
                  return { success: true, meta: { changes: 0 } }
                }
                row.access_token = at
                row.refresh_token = rt
                row.generation += 1
                row.expires_at = expiresAt
                row.updated_at = updatedAt
                row.status = "ok"
                row.last_error = ""
                row.lock_owner = null
                row.lock_until = 0
                row.refresh_history = history
                return { success: true, meta: { changes: 1 } }
              }

              // adoptExternalToken (CAS by generation)
              if (
                sql.includes("generation = generation + 1") &&
                sql.includes("WHERE namespace = ? AND generation = ?")
              ) {
                const [at, rt, expiresAt, updatedAt, history, ns, expectedGen] = args
                const row = rows.get(ns)
                if (!row || row.generation !== expectedGen) {
                  return { success: true, meta: { changes: 0 } }
                }
                row.access_token = at
                row.refresh_token = rt
                row.generation += 1
                row.expires_at = expiresAt
                row.updated_at = updatedAt
                row.status = "ok"
                row.last_error = ""
                row.lock_owner = null
                row.lock_until = 0
                row.refresh_history = history
                return { success: true, meta: { changes: 1 } }
              }

              // forceSetToken
              if (
                sql.includes("generation = generation + 1") &&
                sql.includes("WHERE namespace = ?")
              ) {
                const [at, rt, expiresAt, updatedAt, history, ns] = args
                const row = rows.get(ns)
                if (!row) return { success: true, meta: { changes: 0 } }
                row.access_token = at
                row.refresh_token = rt
                row.generation += 1
                row.expires_at = expiresAt
                row.updated_at = updatedAt
                row.status = "ok"
                row.last_error = ""
                row.lock_owner = null
                row.lock_until = 0
                row.refresh_history = history
                return { success: true, meta: { changes: 1 } }
              }

              // markBroken (CAS by lock_owner + generation)
              if (sql.includes("SET status = 'broken'")) {
                const [lastErr, updatedAt, ns, owner, expectedGen] = args
                const row = rows.get(ns)
                if (!row || row.lock_owner !== owner || row.generation !== expectedGen) {
                  return { success: true, meta: { changes: 0 } }
                }
                row.status = "broken"
                row.last_error = lastErr
                row.updated_at = updatedAt
                row.lock_owner = null
                row.lock_until = 0
                return { success: true, meta: { changes: 1 } }
              }

              // releaseLease (owned only)
              if (sql.includes("SET lock_owner = NULL, lock_until = 0")) {
                const [ns, owner] = args
                const row = rows.get(ns)
                if (row && row.lock_owner === owner) {
                  row.lock_owner = null
                  row.lock_until = 0
                  return { success: true, meta: { changes: 1 } }
                }
                return { success: true, meta: { changes: 0 } }
              }

              throw new Error(`unexpected run() SQL: ${sql}`)
            },
          }
        },
      }
    },
  }

  return {
    db,
    rows,
    stats: () => ({ tableCreated, createCalls, selectCalls }),
  }
}

const DEVICE_ID = "0123456789abcdef0123456789abcdef"

function makeAddition(overrides: Record<string, any> = {}) {
  return {
    client_id: "cid-test",
    device_id: DEVICE_ID,
    device_sign: "wdi10." + DEVICE_ID,
    access_token: "at-gen0",
    refresh_token: "rt-gen0",
    ...overrides,
  }
}

function fakeJwtWithExp(expSec: number): string {
  const b64 = (obj: any) =>
    Buffer.from(JSON.stringify(obj)).toString("base64url")
  return `${b64({ alg: "HS256" })}.${b64({ exp: expSec })}.sig`
}

test("D1TokenStore: 首次使用自动建表且同库仅建一次", async () => {
  const d1 = createFakeD1()
  const store = new D1TokenStore(d1.db)
  assert.equal(await store.get("ns-auto"), null)
  await store.seedIfAbsent("ns-auto", {
    accessToken: "at-seed",
    refreshToken: "rt-seed",
    nowMs: 1000,
  })
  assert.equal(d1.stats().tableCreated, true)
  assert.equal(d1.stats().createCalls, 1)
  const row = await store.get("ns-auto")
  assert.equal(row?.generation, 0)
  assert.equal(row?.status, "ok")
})

test("并发 401 单飞刷新：两个独立实例只发起一次 refresh 请求，双方均成功", async () => {
  const d1 = createFakeD1()
  const storeA = new D1TokenStore(d1.db)
  const storeB = new D1TokenStore(d1.db)
  const ns = "ns-race-401"

  let refreshCalls = 0
  const seenRefreshTokens: string[] = []
  const origFetch = globalThis.fetch

  globalThis.fetch = (async (url: any, init?: any) => {
    const u = new URL(String(url))
    if (u.pathname === "/v1/auth/token") {
      refreshCalls++
      const body = JSON.parse(String(init?.body || "{}"))
      seenRefreshTokens.push(body.refresh_token)
      // 模拟光鸭刷新接口网络耗时，确保两个实例真正发生并发竞争
      await new Promise((r) => setTimeout(r, 80))
      return new Response(
        JSON.stringify({
          access_token: "at-gen1",
          refresh_token: "rt-gen1",
          expires_in: 7200,
        }),
        { status: 200 },
      )
    }
    if (u.pathname === "/userres/v1/file/get_file_list") {
      const auth = String(init?.headers?.Authorization || "")
      if (auth === "Bearer at-gen0") {
        return new Response(JSON.stringify({ detail: "expired" }), {
          status: 401,
        })
      }
      if (auth === "Bearer at-gen1") {
        return new Response(
          JSON.stringify({ code: 0, msg: "success", data: { total: 0, list: [] } }),
          { status: 200 },
        )
      }
      return new Response(JSON.stringify({ detail: "bad token" }), {
        status: 401,
      })
    }
    throw new Error(`unexpected fetch: ${u.pathname}`)
  }) as typeof fetch

  try {
    const persistedA: any[] = []
    const persistedB: any[] = []
    const clientA = new GuangYaPanClient(makeAddition(), {
      tokenStore: storeA,
      tokenNamespace: ns,
      pollIntervalMs: 15,
      waitTimeoutMs: 2000,
    })
    const clientB = new GuangYaPanClient(makeAddition(), {
      tokenStore: storeB,
      tokenNamespace: ns,
      pollIntervalMs: 15,
      waitTimeoutMs: 2000,
    })
    clientA.onStateChanged = async (c) => {
      persistedA.push(c)
    }
    clientB.onStateChanged = async (c) => {
      persistedB.push(c)
    }

    const [resA, resB] = await Promise.all([
      clientA.getFileList("", 100, 3, 1, 0),
      clientB.getFileList("", 100, 3, 1, 0),
    ])

    assert.equal(resA.code, 0)
    assert.equal(resB.code, 0)
    assert.equal(refreshCalls, 1)
    assert.deepEqual(seenRefreshTokens, ["rt-gen0"])
    assert.equal(clientA.getAccessToken(), "at-gen1")
    assert.equal(clientB.getAccessToken(), "at-gen1")
    assert.equal(clientA.getTokenGeneration(), 1)
    assert.equal(clientB.getTokenGeneration(), 1)
    // 只有真正执行刷新的那一方回写 KV，另一方直接复用新代次
    assert.equal(persistedA.length + persistedB.length, 1)
  } finally {
    globalThis.fetch = origFetch
  }
})

test("冷启动 init() 并发竞态：两个新驱动实例只刷一次", async () => {
  const d1 = createFakeD1()
  const ns = "ns-init-race"
  let refreshCalls = 0
  const origFetch = globalThis.fetch

  globalThis.fetch = (async (url: any, init?: any) => {
    const u = new URL(String(url))
    if (u.pathname === "/v1/user/me") {
      const auth = String(init?.headers?.Authorization || "")
      if (auth === "Bearer at-gen0") {
        return new Response("unauthorized", { status: 401 })
      }
      if (auth === "Bearer at-gen1") {
        return new Response(JSON.stringify({ sub: "u1" }), { status: 200 })
      }
      return new Response("bad", { status: 401 })
    }
    if (u.pathname === "/v1/auth/token") {
      refreshCalls++
      await new Promise((r) => setTimeout(r, 60))
      return new Response(
        JSON.stringify({
          access_token: "at-gen1",
          refresh_token: "rt-gen1",
          expires_in: 7200,
        }),
        { status: 200 },
      )
    }
    throw new Error(`unexpected fetch: ${u.pathname}`)
  }) as typeof fetch

  try {
    const dA = new GuangYaPanDriver(makeAddition(), undefined, {
      tokenStore: new D1TokenStore(d1.db),
      tokenNamespace: ns,
      pollIntervalMs: 15,
      waitTimeoutMs: 2000,
    })
    const dB = new GuangYaPanDriver(makeAddition(), undefined, {
      tokenStore: new D1TokenStore(d1.db),
      tokenNamespace: ns,
      pollIntervalMs: 15,
      waitTimeoutMs: 2000,
    })
    await Promise.all([dA.init(), dB.init()])
    assert.equal(refreshCalls, 1)
    const row = await new D1TokenStore(d1.db).get(ns)
    assert.equal(row?.generation, 1)
    assert.equal(row?.accessToken, "at-gen1")
  } finally {
    globalThis.fetch = origFetch
  }
})

test("同实例并发 401 共享 inflightRefresh Promise", async () => {
  const store = new MemoryTokenStore()
  let refreshCalls = 0
  const origFetch = globalThis.fetch
  globalThis.fetch = (async (url: any, init?: any) => {
    const u = new URL(String(url))
    if (u.pathname === "/v1/auth/token") {
      refreshCalls++
      await new Promise((r) => setTimeout(r, 40))
      return new Response(
        JSON.stringify({
          access_token: "at-gen1",
          refresh_token: "rt-gen1",
          expires_in: 7200,
        }),
        { status: 200 },
      )
    }
    const auth = String(init?.headers?.Authorization || "")
    if (auth === "Bearer at-gen0") {
      return new Response("expired", { status: 401 })
    }
    return new Response(
      JSON.stringify({ code: 0, msg: "success", data: { total: 0, list: [] } }),
      { status: 200 },
    )
  }) as typeof fetch

  try {
    const client = new GuangYaPanClient(makeAddition(), {
      tokenStore: store,
      tokenNamespace: "ns-same-instance",
    })
    await Promise.all([
      client.getFileList("", 100, 3, 1, 0),
      client.getFileList("", 100, 3, 1, 0),
      client.getFileList("", 100, 3, 1, 0),
    ])
    assert.equal(refreshCalls, 1)
  } finally {
    globalThis.fetch = origFetch
  }
})

test("CAS 拒绝旧代次与过期持有者回写覆盖新 token，也不能误标断链", async () => {
  const d1 = createFakeD1()
  const store = new D1TokenStore(d1.db)
  const ns = "ns-cas-reject"

  await store.seedIfAbsent(ns, {
    accessToken: "at-gen0",
    refreshToken: "rt-gen0",
    nowMs: 1000,
  })

  // 持有者 A 在 t=1000 获取 50ms 租约
  assert.equal(await store.tryAcquireLease(ns, "owner-A", 1000, 50), true)
  // t=1020 租约尚未过期，B 抢锁失败
  assert.equal(await store.tryAcquireLease(ns, "owner-B", 1020, 500), false)
  // t=1050 租约过期，B 成功接管
  assert.equal(await store.tryAcquireLease(ns, "owner-B", 1050, 500), true)

  // B 成功提交 generation=1
  const committedB = await store.commitRefreshed(ns, "owner-B", 0, {
    accessToken: "at-gen1",
    refreshToken: "rt-gen1",
    previousRefreshToken: "rt-gen0",
    expiresAt: 8000,
    nowMs: 1060,
  })
  assert.equal(committedB?.generation, 1)

  // A 苏醒后尝试提交旧代次：必须被拒绝！
  const committedA = await store.commitRefreshed(ns, "owner-A", 0, {
    accessToken: "at-stale",
    refreshToken: "rt-stale",
    previousRefreshToken: "rt-gen0",
    expiresAt: 5000,
    nowMs: 1070,
  })
  assert.equal(committedA, null)

  // A 尝试标记断链：必须被拒绝！
  const markedA = await store.markBroken(ns, "owner-A", 0, "invalid refresh token", 1070)
  assert.equal(markedA, false)

  // 最终状态完好保留 B 的新 token
  const finalState = await store.get(ns)
  assert.equal(finalState?.status, "ok")
  assert.equal(finalState?.generation, 1)
  assert.equal(finalState?.accessToken, "at-gen1")
  assert.equal(finalState?.refreshToken, "rt-gen1")
})

test("锁持有者中途死掉（租约过期）：第二个实例自动接管完成刷新", async () => {
  const d1 = createFakeD1()
  const store = new D1TokenStore(d1.db)
  const ns = "ns-takeover"
  let now = 10_000

  await store.seedIfAbsent(ns, {
    accessToken: "at-gen0",
    refreshToken: "rt-gen0",
    nowMs: now,
  })
  // 模拟崩溃实例持锁未释放，租约 100ms
  assert.equal(await store.tryAcquireLease(ns, "dead-worker", now, 100), true)

  let refreshCalls = 0
  const origFetch = globalThis.fetch
  globalThis.fetch = (async (url: any) => {
    const u = new URL(String(url))
    if (u.pathname === "/v1/auth/token") {
      refreshCalls++
      return new Response(
        JSON.stringify({
          access_token: "at-gen1",
          refresh_token: "rt-gen1",
          expires_in: 7200,
        }),
        { status: 200 },
      )
    }
    throw new Error(`unexpected fetch: ${u.pathname}`)
  }) as typeof fetch

  try {
    const client = new GuangYaPanClient(makeAddition(), {
      tokenStore: store,
      tokenNamespace: ns,
      leaseMs: 500,
      pollIntervalMs: 40,
      waitTimeoutMs: 1000,
      now: () => now,
      sleep: async (ms) => {
        now += ms
      },
    })
    await client.refresh("at-gen0")
    assert.equal(refreshCalls, 1)
    assert.equal(client.getAccessToken(), "at-gen1")
    assert.equal(client.getTokenGeneration(), 1)
  } finally {
    globalThis.fetch = origFetch
  }
})

test("refresh_token 链已断时快速失败，不产生重试风暴，外部注入新 token 可自愈", async () => {
  const d1 = createFakeD1()
  const ns = "ns-broken"
  let refreshCalls = 0
  const origFetch = globalThis.fetch

  globalThis.fetch = (async (url: any, init?: any) => {
    const u = new URL(String(url))
    if (u.pathname === "/v1/auth/token") {
      refreshCalls++
      const body = JSON.parse(String(init?.body || "{}"))
      if (body.refresh_token === "rt-gen0") {
        return new Response(
          JSON.stringify({
            error: "invalid_grant",
            error_description:
              "invalid refresh token for it may be has been refreshed by other process",
          }),
          { status: 400 },
        )
      }
      if (body.refresh_token === "rt-relogin") {
        return new Response(
          JSON.stringify({
            access_token: "at-healed",
            refresh_token: "rt-healed",
            expires_in: 7200,
          }),
          { status: 200 },
        )
      }
    }
    if (u.pathname === "/userres/v1/file/get_file_list") {
      const auth = String(init?.headers?.Authorization || "")
      if (auth === "Bearer at-healed") {
        return new Response(
          JSON.stringify({ code: 0, msg: "success", data: { total: 0, list: [] } }),
          { status: 200 },
        )
      }
      return new Response("unauthorized", { status: 401 })
    }
    throw new Error(`unexpected fetch: ${u.pathname}`)
  }) as typeof fetch

  try {
    // 两个实例同时遭遇 401，只有一次刷新真正打到光鸭接口
    const c1 = new GuangYaPanClient(makeAddition(), {
      tokenStore: new D1TokenStore(d1.db),
      tokenNamespace: ns,
      pollIntervalMs: 10,
      waitTimeoutMs: 1000,
    })
    const c2 = new GuangYaPanClient(makeAddition(), {
      tokenStore: new D1TokenStore(d1.db),
      tokenNamespace: ns,
      pollIntervalMs: 10,
      waitTimeoutMs: 1000,
    })

    const results = await Promise.allSettled([
      c1.getFileList("", 100, 3, 1, 0),
      c2.getFileList("", 100, 3, 1, 0),
    ])
    assert.equal(results[0].status, "rejected")
    assert.equal(results[1].status, "rejected")
    assert.equal(refreshCalls, 1)

    // 后续新实例必须直接快速失败，不再请求 /v1/auth/token
    const c3 = new GuangYaPanClient(makeAddition(), {
      tokenStore: new D1TokenStore(d1.db),
      tokenNamespace: ns,
    })
    await assert.rejects(
      () => c3.getFileList("", 100, 3, 1, 0),
      (err: any) =>
        err instanceof GuangYaPanTokenError &&
        err.code === "TOKEN_CHAIN_BROKEN" &&
        /chain broken/i.test(err.message),
    )
    assert.equal(refreshCalls, 1)

    // 管理员重新注入新 refresh_token 后自动恢复 ok 状态
    const cHealed = new GuangYaPanClient(
      makeAddition({ access_token: "at-relogin", refresh_token: "rt-relogin" }),
      {
        tokenStore: new D1TokenStore(d1.db),
        tokenNamespace: ns,
      },
    )
    const okResp = await cHealed.getFileList("", 100, 3, 1, 0)
    assert.equal(okResp.code, 0)
    assert.equal(refreshCalls, 2)
    const state = await new D1TokenStore(d1.db).get(ns)
    assert.equal(state?.status, "ok")
    assert.equal(state?.accessToken, "at-healed")
  } finally {
    globalThis.fetch = origFetch
  }
})

test("后台修改无关配置（allowExternalSeed）携带历史旧 refresh_token 时不得降级 D1", async () => {
  const d1 = createFakeD1()
  const store = new D1TokenStore(d1.db)
  const ns = "ns-no-downgrade"

  await store.seedIfAbsent(ns, {
    accessToken: "at-gen0",
    refreshToken: "rt-gen0",
    nowMs: 1000,
  })
  assert.equal(await store.tryAcquireLease(ns, "w1", 1000, 5000), true)
  await store.commitRefreshed(ns, "w1", 0, {
    accessToken: "at-gen1",
    refreshToken: "rt-gen1",
    previousRefreshToken: "rt-gen0",
    expiresAt: 9000,
    nowMs: 1100,
  })

  const syncedBack: any[] = []
  const client = new GuangYaPanClient(
    makeAddition({ access_token: "at-gen0", refresh_token: "rt-gen0" }),
    {
      tokenStore: store,
      tokenNamespace: ns,
      allowExternalSeed: true,
    },
  )
  client.onStateChanged = async (c) => {
    syncedBack.push(c)
  }
  const state = await client.syncTokenState()
  assert.equal(state?.generation, 1)
  assert.equal(state?.refreshToken, "rt-gen1")
  assert.equal(client.getAccessToken(), "at-gen1")
  assert.equal(syncedBack[0]?.refresh_token, "rt-gen1")
  assert.equal(syncedBack[0]?.token_generation, 1)
})

test("主动提前刷新：过期窗口内并发调用只触发一次单飞刷新", async () => {
  const d1 = createFakeD1()
  const ns = "ns-proactive"
  const now = 1_700_000_000_000
  const expiringJwt = fakeJwtWithExp(Math.floor((now + 60_000) / 1000))
  assert.equal(parseJwtExpMs(expiringJwt), now + 60_000)

  let refreshCalls = 0
  const origFetch = globalThis.fetch
  globalThis.fetch = (async (url: any, init?: any) => {
    const u = new URL(String(url))
    if (u.pathname === "/v1/auth/token") {
      refreshCalls++
      await new Promise((r) => setTimeout(r, 40))
      return new Response(
        JSON.stringify({
          access_token: "at-fresh",
          refresh_token: "rt-fresh",
          expires_in: 7200,
        }),
        { status: 200 },
      )
    }
    if (u.pathname === "/userres/v1/file/get_file_list") {
      assert.equal(init?.headers?.Authorization, "Bearer at-fresh")
      return new Response(
        JSON.stringify({ code: 0, msg: "success", data: { total: 0, list: [] } }),
        { status: 200 },
      )
    }
    throw new Error(`unexpected fetch: ${u.pathname}`)
  }) as typeof fetch

  try {
    const mk = () =>
      new GuangYaPanClient(
        makeAddition({ access_token: expiringJwt, refresh_token: "rt-gen0" }),
        {
          tokenStore: new D1TokenStore(d1.db),
          tokenNamespace: ns,
          proactiveRefreshWindowMs: 5 * 60_000,
          pollIntervalMs: 15,
          waitTimeoutMs: 2000,
          now: () => now,
        },
      )
    await Promise.all([
      mk().getFileList("", 100, 3, 1, 0),
      mk().getFileList("", 100, 3, 1, 0),
    ])
    assert.equal(refreshCalls, 1)
  } finally {
    globalThis.fetch = origFetch
  }
})

test("刷新遇到瞬时错误（502）：释放租约、不标断链、不在锁内重试", async () => {
  const d1 = createFakeD1()
  const store = new D1TokenStore(d1.db)
  const ns = "ns-transient"
  let refreshCalls = 0
  const origFetch = globalThis.fetch

  globalThis.fetch = (async (url: any) => {
    const u = new URL(String(url))
    if (u.pathname === "/v1/auth/token") {
      refreshCalls++
      return new Response(JSON.stringify({ error: "bad_gateway" }), {
        status: 502,
      })
    }
    throw new Error(`unexpected fetch: ${u.pathname}`)
  }) as typeof fetch

  try {
    const client = new GuangYaPanClient(makeAddition(), {
      tokenStore: store,
      tokenNamespace: ns,
    })
    await assert.rejects(
      () => client.refresh("at-gen0"),
      (err: any) =>
        err instanceof GuangYaPanTokenError && err.code === "REFRESH_TRANSIENT",
    )
    assert.equal(refreshCalls, 1)
    const row = await store.get(ns)
    assert.equal(row?.status, "ok")
    assert.equal(row?.lockOwner, null)
  } finally {
    globalThis.fetch = origFetch
  }
})

test("等待超时且锁未过期：抛出 REFRESH_WAIT_TIMEOUT 且不并发补刷", async () => {
  const d1 = createFakeD1()
  const store = new D1TokenStore(d1.db)
  const ns = "ns-timeout"
  let now = 50_000
  await store.seedIfAbsent(ns, {
    accessToken: "at-gen0",
    refreshToken: "rt-gen0",
    nowMs: now,
  })
  assert.equal(await store.tryAcquireLease(ns, "slow-holder", now, 15_000), true)

  let refreshCalls = 0
  const origFetch = globalThis.fetch
  globalThis.fetch = (async () => {
    refreshCalls++
    throw new Error("should not call refresh")
  }) as typeof fetch

  try {
    const client = new GuangYaPanClient(makeAddition(), {
      tokenStore: store,
      tokenNamespace: ns,
      pollIntervalMs: 50,
      waitTimeoutMs: 150,
      now: () => now,
      sleep: async (ms) => {
        now += ms
      },
    })
    await assert.rejects(
      () => client.refresh("at-gen0"),
      (err: any) =>
        err instanceof GuangYaPanTokenError &&
        err.code === "REFRESH_WAIT_TIMEOUT",
    )
    assert.equal(refreshCalls, 0)
  } finally {
    globalThis.fetch = origFetch
  }
})

test("D1TokenStore 支持 aes-256-gcm 落盘加密且 history 仅存指纹", async () => {
  const d1 = createFakeD1()
  const cipher = await createFieldCipher("aes-256-gcm", "test-secret-key-123456")
  const store = new D1TokenStore(d1.db, { getCipher: async () => cipher })
  const ns = "ns-cipher"

  await store.seedIfAbsent(ns, {
    accessToken: "at-secret-0",
    refreshToken: "rt-secret-0",
    nowMs: 1000,
  })
  const rawRow = d1.rows.get(ns)!
  assert.ok(rawRow.access_token.startsWith("enc:v2:"))
  assert.ok(rawRow.refresh_token.startsWith("enc:v2:"))
  assert.ok(!rawRow.refresh_history.includes("rt-secret-0"))
  assert.ok(rawRow.refresh_history.includes(await tokenFingerprint("rt-secret-0")))

  const decoded = await store.get(ns)
  assert.equal(decoded?.accessToken, "at-secret-0")
  assert.equal(decoded?.refreshToken, "rt-secret-0")
})

test("错误脱敏与断链判定 helper", () => {
  assert.equal(
    isBrokenRefreshError(
      "refresh token failed: invalid refresh token for it may be has been refreshed by other process",
    ),
    true,
  )
  assert.equal(isBrokenRefreshError("refresh token failed: 502"), false)
  const sanitized = sanitizeTokenError(
    'failed Authorization: Bearer secret123 {"refresh_token":"rt-abc"}',
  )
  assert.ok(!sanitized.includes("secret123"))
  assert.ok(!sanitized.includes("rt-abc"))
  assert.ok(sanitized.includes("[redacted]"))
})

test("storage.ts 接线：旧代次 KV 回写被 D1 代次守卫拒绝", async () => {
  const d1 = createFakeD1()
  const env: any = { DIR_CACHE: d1.db }
  const storageConfig: any = {
    id: 99,
    driver: "GuangYaPan",
    mount_path: "/gyp-guard-test",
    addition: JSON.stringify(makeAddition()),
    disabled: false,
    modified: "2026-12-20T00:00:00.000Z",
  }
  const ns = dirCacheNamespace(storageConfig)
  setEnvCtx(env)
  await saveDb(
    {
      settings: [{ key: "token", value: "t" }],
      users: [],
      storages: [storageConfig],
      shares: [],
      metas: [],
    },
    env,
  )

  const store = new D1TokenStore(d1.db)
  await store.seedIfAbsent(ns, {
    accessToken: "at-gen0",
    refreshToken: "rt-gen0",
    nowMs: 1000,
  })
  assert.equal(await store.tryAcquireLease(ns, "other", 1000, 5000), true)
  await store.commitRefreshed(ns, "other", 0, {
    accessToken: "at-gen1",
    refreshToken: "rt-gen1",
    previousRefreshToken: "rt-gen0",
    expiresAt: 9000,
    nowMs: 1100,
  })

  const origFetch = globalThis.fetch
  globalThis.fetch = (async (url: any, init?: any) => {
    const u = new URL(String(url))
    if (u.pathname === "/v1/user/me") {
      // 应直接使用 D1 的 at-gen1 而非 KV 中的旧 at-gen0
      assert.equal(init?.headers?.Authorization, "Bearer at-gen1")
      return new Response(JSON.stringify({ sub: "u1" }), { status: 200 })
    }
    throw new Error(`unexpected fetch: ${u.pathname}`)
  }) as typeof fetch

  try {
    await getDriver("GuangYaPan", storageConfig)
    const dbAfter: any = await getDb(env)
    assert.ok(dbAfter.storages.find((s: any) => s.id === 99))
    const finalState = await store.get(ns)
    assert.equal(finalState?.accessToken, "at-gen1")
    assert.equal(finalState?.generation, 1)
  } finally {
    globalThis.fetch = origFetch
  }
})
