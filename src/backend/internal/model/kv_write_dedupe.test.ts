import assert from "node:assert/strict"
import { test } from "node:test"

/**
 * KV 写去重回归测试（2026-12-20）：
 * 免费层 KV 写 1000/天，目录同步每层一个 POST 曾触发审计日志落 KV
 * 一次写，半天打掉 50% 额度。锁定三条：
 * 1. 审计日志默认不落 KV（AUDIT_KV_PERSIST=1 才落）
 * 2. saveDb 内容不变不重复落盘
 * 3. saveDb 内容变化正常落盘
 */

function mockKv() {
  const store = new Map<string, string>()
  let puts = 0
  return {
    store,
    get puts() {
      return puts
    },
    async get(key: string) {
      return store.get(key) ?? null
    },
    async put(key: string, value: string) {
      puts++
      store.set(key, value)
    },
    async delete(key: string) {
      store.delete(key)
    },
    async list() {
      return { keys: [...store.keys()].map((name) => ({ name })) }
    },
  }
}

const entry = {
  username: "admin",
  ip: "127.0.0.1",
  action: "POST /api/fs/list",
  resource: "/api/fs/list",
  method: "POST",
  status: "success" as const,
  status_code: 200,
}

test("审计日志默认不落 KV，AUDIT_KV_PERSIST=1 才落", async () => {
  const { logAudit } = await import("./audit")
  const kv = mockKv()
  await logAudit(entry, { KV: kv })
  await new Promise((r) => setTimeout(r, 50))
  assert.equal(kv.puts, 0, "默认不应写 KV")

  await logAudit(entry, { KV: kv, AUDIT_KV_PERSIST: "1" })
  await new Promise((r) => setTimeout(r, 50))
  assert.equal(kv.puts, 1, "显式开启后应写 KV")
})

test("saveDb 内容不变不重复落盘，变化才落盘", async () => {
  const db = await import("./db")
  const kv = mockKv()
  const env: any = {
    KV: kv,
    DB_DRIVER: "kv",
    DB_FORMAT: "map",
    JWT_SECRET: "test-secret-for-kv-dedupe",
  }
  const data = {
    settings: [{ key: "site_title", value: "OpenList" }],
    users: [{ id: 1, username: "admin", role: 2, password: "hash" }],
    storages: [{ id: 1, mount_path: "/guangyapan", driver: "GuangYaPan" }],
    shares: [],
    metas: [],
    plugins: [],
  }
  assert.equal(await db.saveDb(structuredClone(data), env, { force: true }), true)
  const afterFirst = kv.puts
  assert.ok(afterFirst >= 1, "首次保存应落盘")

  assert.equal(await db.saveDb(structuredClone(data), env), true)
  assert.equal(kv.puts, afterFirst, "同内容重复保存不应再写 KV")

  const changed = structuredClone(data)
  changed.settings[0].value = "Changed"
  assert.equal(await db.saveDb(changed, env), true)
  assert.ok(kv.puts > afterFirst, "内容变化应落盘")
})
