import test from "node:test"
import assert from "node:assert/strict"
import {
  getCachedDir,
  putCachedDir,
  invalidateCachedDir,
  invalidateCachedSubtree,
  dirCacheNamespace,
  parentCachePath,
} from "./dir-cache"

/** 最小假 D1：只认 dir-cache.ts 发出的四种语句 */
function fakeEnv() {
  const rows = new Map<string, { items: string; synced_at: number }>()
  const likeToRegExp = (pattern: string) => {
    let re = "^"
    for (let i = 0; i < pattern.length; i++) {
      const c = pattern[i]
      if (c === "\\") re += pattern[++i].replace(/[.*+?^${}()|[\]\\]/g, "\\$&")
      else if (c === "%") re += ".*"
      else if (c === "_") re += "."
      else re += c.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")
    }
    return new RegExp(re + "$", "s")
  }
  const db = {
    prepare(sql: string) {
      return {
        bind(...args: any[]) {
          return {
            async first() {
              const row = rows.get(args[0])
              return row ? { items: row.items, synced_at: row.synced_at } : null
            },
            async run() {
              if (sql.startsWith("INSERT")) {
                rows.set(args[0], { items: args[1], synced_at: args[2] })
              } else if (sql.includes("LIKE")) {
                const re = likeToRegExp(args[1])
                for (const k of [...rows.keys()]) {
                  if (k === args[0] || re.test(k)) rows.delete(k)
                }
              } else if (sql.startsWith("DELETE")) {
                rows.delete(args[0])
              }
              return { success: true }
            },
          }
        },
      }
    },
  }
  return { env: { DIR_CACHE: db }, rows }
}

const item = (name: string) => ({
  name,
  size: 1,
  is_dir: false,
  modified: "2026-12-19T00:00:00Z",
})

test("namespace: token 刷新不变，换账号/换根必变", () => {
  const base = {
    id: 1,
    driver: "GuangYaPan",
    mount_path: "/guangyapan",
    addition: JSON.stringify({
      phone_number: "13800000000",
      device_id: "a".repeat(32),
      access_token: "old",
      refresh_token: "old",
    }),
  }
  const refreshed = {
    ...base,
    addition: JSON.stringify({
      phone_number: "13800000000",
      device_id: "a".repeat(32),
      access_token: "new",
      refresh_token: "new",
    }),
  }
  const otherAccount = {
    ...base,
    addition: JSON.stringify({
      phone_number: "13900000000",
      device_id: "b".repeat(32),
    }),
  }
  assert.equal(dirCacheNamespace(base), dirCacheNamespace(refreshed))
  assert.notEqual(dirCacheNamespace(base), dirCacheNamespace(otherAccount))
  // addition 损坏不抛错
  assert.ok(dirCacheNamespace({ ...base, addition: "enc:v2:xyz" }))
})

test("同路径不同 namespace 互不串读", async () => {
  const { env } = fakeEnv()
  await putCachedDir(env, "/guangyapan", [item("test-account.mkv")], "ns-test")
  assert.equal(await getCachedDir(env, "/guangyapan", "ns-main"), null)
  const hit = await getCachedDir(env, "/guangyapan", "ns-test")
  assert.equal(hit?.[0].name, "test-account.mkv")
})

test("invalidateCachedSubtree 清子树不清同级，通配符目录名不误伤", async () => {
  const { env, rows } = fakeEnv()
  await putCachedDir(env, "/g/a_b", [item("x")], "ns")
  await putCachedDir(env, "/g/a_b/sub", [item("y")], "ns")
  await putCachedDir(env, "/g/aXb/sub", [item("z")], "ns")
  await putCachedDir(env, "/g", [item("a_b")], "ns")
  await invalidateCachedSubtree(env, "/g/a_b", "ns")
  assert.equal(rows.size, 2)
  assert.ok(await getCachedDir(env, "/g/aXb/sub", "ns"))
  assert.ok(await getCachedDir(env, "/g", "ns"))
})

test("invalidateCachedDir 只清一层；parentCachePath 正确", async () => {
  const { env } = fakeEnv()
  await putCachedDir(env, "/g/a", [item("x")], "ns")
  await putCachedDir(env, "/g/a/b", [item("y")], "ns")
  await invalidateCachedDir(env, "/g/a", "ns")
  assert.equal(await getCachedDir(env, "/g/a", "ns"), null)
  assert.ok(await getCachedDir(env, "/g/a/b", "ns"))
  assert.equal(parentCachePath("/g/a/b.mkv"), "/g/a")
  assert.equal(parentCachePath("/g"), "/")
})
