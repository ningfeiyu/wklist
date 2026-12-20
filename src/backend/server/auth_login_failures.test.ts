import assert from "node:assert/strict"
import test from "node:test"
import { clearLoginFailures, recordLoginFailure } from "./auth"

// KV delete 免费层只有 1000 次/天。成功认证（尤其 WebDAV 每请求一次）
// 在没有失败记录时不得发 KV delete，否则客户端扫一次片库就烧光额度
// （2026-12-20 f9 实测：delete 超额，写优化没覆盖到这一项）。

function fakeKv() {
  const store = new Map<string, string>()
  const counts = { get: 0, put: 0, delete: 0 }
  return {
    store,
    counts,
    async get(key: string) {
      counts.get += 1
      return store.get(key) ?? null
    },
    async put(key: string, value: string) {
      counts.put += 1
      store.set(key, value)
    },
    async delete(key: string) {
      counts.delete += 1
      store.delete(key)
    },
  }
}

function fakeContext(ip: string): any {
  return {
    req: {
      header: (name: string) =>
        name === "CF-Connecting-IP" ? ip : undefined,
    },
  }
}

test("clearLoginFailures without any failure record issues no KV delete", async () => {
  const kv = fakeKv()
  const env: any = { KV: kv }
  const c = fakeContext("203.0.113.10")

  await clearLoginFailures(c, "kv-delete-probe-a", env)
  await clearLoginFailures(c, "kv-delete-probe-a", env)

  assert.equal(kv.counts.delete, 0)
})

test("clearLoginFailures deletes recorded failures once, then stops", async () => {
  const kv = fakeKv()
  const env: any = { KV: kv }
  const c = fakeContext("203.0.113.11")

  await recordLoginFailure(c, "kv-delete-probe-b", env)
  assert.equal(kv.store.size, 2)

  await clearLoginFailures(c, "kv-delete-probe-b", env)
  assert.equal(kv.counts.delete, 2)
  assert.equal(kv.store.size, 0)

  // 后续成功请求（如 WebDAV 扫描）不再发 delete
  await clearLoginFailures(c, "kv-delete-probe-b", env)
  await clearLoginFailures(c, "kv-delete-probe-b", env)
  assert.equal(kv.counts.delete, 2)
})

test("recordLoginFailure throttles KV puts within 60s per key", async () => {
  const kv = fakeKv()
  const env: any = { KV: kv }
  const c = fakeContext("203.0.113.12")

  await recordLoginFailure(c, "kv-put-probe", env)
  assert.equal(kv.counts.put, 2)
  // 错误密码客户端连续扫描：60 秒内不再落 KV 写
  await recordLoginFailure(c, "kv-put-probe", env)
  await recordLoginFailure(c, "kv-put-probe", env)
  assert.equal(kv.counts.put, 2)
})
