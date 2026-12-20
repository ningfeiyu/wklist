import assert from "node:assert/strict"
import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import { test } from "node:test"
import { Hono } from "hono"
import { webdavRouter } from "./webdav"
import { resolveDirectUrl } from "../internal/op/storage"
import { saveDb } from "../internal/model/db"

/**
 * Filmly 播放失败回归：WebDAV GET 双 302（相对 /api/d → CDN）让网易
 * Filmly 本地代理（proxy.local/?source=webdav）跟丢、0 字节超时。
 * 302_redirect 策略应一次 302 到驱动 CDN 绝对地址；取不到直链时回退
 * 原 /api/d 跳转（签名逻辑不变，见 webdav_get_sign.test.ts）。
 */

const CDN = "https://cdn.example.com/download/a.mp4?sig=abc"
const fileItem = (extra: Record<string, any> = {}) =>
  ({
    name: "a.mp4",
    size: 10,
    is_dir: false,
    modified: "2026-01-01T00:00:00.000Z",
    sign: "",
    type: 2,
    raw_url: CDN,
    ...extra,
  }) as any

test("302_redirect + 绝对直链 → directUrl 为 CDN 地址", async () => {
  const url = await resolveDirectUrl(
    { driver: "GuangYaPan", webdav_policy: "302_redirect", addition: "{}" },
    "GuangYaPan",
    "/guangyapan/a.mp4",
    fileItem(),
    {},
  )
  assert.equal(url, CDN)
})

test("未配置 policy 的云盘驱动默认直链", async () => {
  const url = await resolveDirectUrl(
    { driver: "GuangYaPan", addition: "{}" },
    "GuangYaPan",
    "/guangyapan/a.mp4",
    fileItem(),
    {},
  )
  assert.equal(url, CDN)
})

test("native_proxy / use_proxy_url / web_proxy 不直跳", async () => {
  for (const storage of [
    { driver: "GuangYaPan", webdav_policy: "native_proxy", addition: "{}" },
    { driver: "GuangYaPan", webdav_policy: "use_proxy_url", addition: "{}" },
    {
      driver: "GuangYaPan",
      webdav_policy: "302_redirect",
      web_proxy: true,
      addition: "{}",
    },
  ]) {
    const url = await resolveDirectUrl(
      storage,
      "GuangYaPan",
      "/guangyapan/a.mp4",
      fileItem(),
      {},
    )
    assert.equal(url, "", JSON.stringify(storage))
  }
})

test("相对 raw_url / 需附加头 / 内网地址 / 目录 → 回退（空）", async () => {
  const storage = {
    driver: "GuangYaPan",
    webdav_policy: "302_redirect",
    addition: "{}",
  }
  for (const item of [
    fileItem({ raw_url: "/api/d/guangyapan/a.mp4" }),
    fileItem({ raw_url: "" }),
    fileItem({ raw_url_headers: { Referer: "https://example.com" } }),
    fileItem({ raw_url: "http://127.0.0.1:8080/a.mp4" }),
    fileItem({ is_dir: true }),
  ]) {
    const url = await resolveDirectUrl(
      storage,
      "GuangYaPan",
      "/guangyapan/a.mp4",
      item,
      {},
    )
    assert.equal(url, "")
  }
})

test("WebDAV GET/HEAD 无直链时回退 /api/d 跳转（Local 存储）", async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "openlist-dav-direct-"))
  fs.writeFileSync(path.join(root, "a.mp4"), "fake-mp4-bytes")
  const env: any = {}
  await saveDb(
    {
      settings: [],
      users: [
        {
          id: 1,
          username: "alice",
          password: "",
          role: 0,
          permission: 1 << 8,
          base_path: "/local",
          disabled: false,
        },
        {
          id: 2,
          username: "guest",
          password: "",
          role: 1,
          permission: 0,
          base_path: "/",
          disabled: false,
        },
      ],
      storages: [
        {
          id: "s1",
          driver: "Local",
          mount_path: "/local",
          addition: JSON.stringify({ root_folder_path: root }),
          modified: "2026-01-01T00:00:00.000Z",
          disabled: false,
        },
      ],
      shares: [],
      metas: [],
    },
    env,
  )
  const app = new Hono()
  app.route("/dav", webdavRouter)
  const auth = {
    Authorization: `Basic ${Buffer.from("alice:").toString("base64")}`,
  }
  for (const method of ["GET", "HEAD"]) {
    const res = await app.request("/dav/a.mp4", { method, headers: auth })
    assert.equal(res.status, 302, method)
    assert.match(res.headers.get("Location") || "", /^\/api\/[pd]\/local\/a\.mp4/)
  }
  fs.rmSync(root, { recursive: true, force: true })
})
