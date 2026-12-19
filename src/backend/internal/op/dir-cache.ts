/**
 * D1 目录清单缓存（wklist fork 新增）。
 *
 * 背景：光鸭驱动 list 是实时查光鸭 API，每层 5-6 秒，Infuse 全量扫描会
 * 把 API 打爆。外部同步脚本（scripts/dir-sync.py）
 * 遍历目录树把每层清单预写入同账号 D1 的 dir_cache 表；Worker 的
 * listItems 优先读 D1，未命中/过期回退驱动现查，并把现查结果写回 D1
 * （自填充），下次即命中。
 *
 * 绑定名 DIR_CACHE（故意不用 DB：主库 DB_DRIVER=auto 会优先探测名为 DB
 * 的 D1 绑定，误绑会把主库切到空 D1 丢存储/用户配置）。
 * 表结构：dir_cache(path TEXT PK, items TEXT JSON, synced_at INTEGER 秒)
 * path 列存缓存键：`<namespace>\n<虚拟路径>`（如 `a1b2…\n/guangyapan/电影`），
 * items 为 FileItem[] 的 JSON。namespace 由存储身份派生（见
 * dirCacheNamespace）：同一挂载路径换账号/换根目录时键随之变化，旧账号的
 * 清单不会被新账号读到（无 namespace 的旧行成为孤儿，靠 TTL/手动清）。
 * TTL 由 env DIR_CACHE_TTL_SEC 控制，默认 7 天；<=0 表示不过期。
 */

export interface DirCacheItem {
  name: string
  size: number
  is_dir: boolean
  modified: string
  created?: string
  sign?: string
  thumb?: string
  type?: number
}

const DEFAULT_TTL_SEC = 7 * 24 * 3600

export function normalizeCachePath(p: string): string {
  const s = "/" + (p || "").split("/").filter(Boolean).join("/")
  return s
}

export function parentCachePath(p: string): string {
  const parts = normalizeCachePath(p).split("/").filter(Boolean)
  parts.pop()
  return "/" + parts.join("/")
}

/** cyrb53：同步、零依赖，够做缓存命名空间指纹（非安全用途） */
function fingerprint(s: string): string {
  let h1 = 0xdeadbeef
  let h2 = 0x41c6ce57
  for (let i = 0; i < s.length; i++) {
    const ch = s.charCodeAt(i)
    h1 = Math.imul(h1 ^ ch, 2654435761)
    h2 = Math.imul(h2 ^ ch, 1597334677)
  }
  h1 =
    Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^
    Math.imul(h2 ^ (h2 >>> 13), 3266489909)
  h2 =
    Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^
    Math.imul(h1 ^ (h1 >>> 13), 3266489909)
  return (
    (h2 >>> 0).toString(16).padStart(8, "0") +
    (h1 >>> 0).toString(16).padStart(8, "0")
  )
}

/**
 * 存储的缓存命名空间：只取换账号/换根时变、token 刷新时不变的稳定字段。
 * 故意不含 access/refresh token（每次刷新都变，会把缓存全废掉），
 * 也不把手机号/device_id 原文写进 D1，只存指纹。
 * addition 解析失败（加密未解密等）时退化为 id+驱动+挂载路径。
 */
export function dirCacheNamespace(storage: any): string {
  let addition: any = {}
  try {
    const raw = storage?.addition
    addition = typeof raw === "string" ? JSON.parse(raw || "{}") : raw || {}
    if (!addition || typeof addition !== "object") addition = {}
  } catch {
    addition = {}
  }
  const parts = [
    storage?.id ?? "",
    storage?.driver ?? "",
    storage?.mount_path ?? "",
    addition.phone_number ?? "",
    addition.device_id ?? "",
    addition.root_folder_path ?? "",
    addition.root_folder_id ?? "",
  ]
  return fingerprint(parts.join("\n"))
}

function cacheKey(namespace: string | undefined, virtualPath: string): string {
  const p = normalizeCachePath(virtualPath)
  return namespace ? `${namespace}\n${p}` : p
}

function ttlSec(env: any): number {
  const v = Number(env?.DIR_CACHE_TTL_SEC)
  return Number.isFinite(v) && env?.DIR_CACHE_TTL_SEC !== undefined
    ? v
    : DEFAULT_TTL_SEC
}

/** 命中返回条目数组，未绑定/未命中/过期/出错返回 null（调用方回退现查） */
export async function getCachedDir(
  env: any,
  virtualPath: string,
  namespace?: string,
): Promise<DirCacheItem[] | null> {
  const db = env?.DIR_CACHE
  if (!db || typeof db.prepare !== "function") return null
  try {
    const row = await db
      .prepare("SELECT items, synced_at FROM dir_cache WHERE path = ?")
      .bind(cacheKey(namespace, virtualPath))
      .first()
    if (!row) return null
    const ttl = ttlSec(env)
    if (ttl > 0 && Date.now() / 1000 - Number(row.synced_at) > ttl) {
      return null
    }
    const items = JSON.parse(row.items)
    return Array.isArray(items) ? items : null
  } catch {
    return null
  }
}

let tableReady = false
/** 首次写入前自动建表：一键部署预配的空 D1 无需手动跑 SQL */
async function ensureTable(db: any): Promise<void> {
  if (tableReady) return
  await db
    .prepare(
      "CREATE TABLE IF NOT EXISTS dir_cache (path TEXT PRIMARY KEY, items TEXT NOT NULL, synced_at INTEGER NOT NULL)",
    )
    .bind()
    .run()
  tableReady = true
}

/** 写回一层目录清单（best effort，失败静默） */
export async function putCachedDir(
  env: any,
  virtualPath: string,
  items: DirCacheItem[],
  namespace?: string,
): Promise<void> {
  const db = env?.DIR_CACHE
  if (!db || typeof db.prepare !== "function") return
  try {
    await ensureTable(db)
    const slim = items.map((it) => ({
      name: it.name,
      size: it.size || 0,
      is_dir: !!it.is_dir,
      modified: it.modified,
      created: it.created,
      sign: it.sign || "",
      thumb: it.thumb || "",
      type: it.type ?? 0,
    }))
    await db
      .prepare(
        "INSERT INTO dir_cache (path, items, synced_at) VALUES (?, ?, ?) " +
          "ON CONFLICT(path) DO UPDATE SET items = excluded.items, synced_at = excluded.synced_at",
      )
      .bind(
        cacheKey(namespace, virtualPath),
        JSON.stringify(slim),
        Math.floor(Date.now() / 1000),
      )
      .run()
  } catch {
    // 缓存写失败不影响主流程
  }
}

/** 写操作后失效一层目录（best effort） */
export async function invalidateCachedDir(
  env: any,
  virtualPath: string,
  namespace?: string,
): Promise<void> {
  const db = env?.DIR_CACHE
  if (!db || typeof db.prepare !== "function") return
  try {
    await db
      .prepare("DELETE FROM dir_cache WHERE path = ?")
      .bind(cacheKey(namespace, virtualPath))
      .run()
  } catch {
    // 静默
  }
}

/**
 * 失效一层目录及其全部子目录缓存（删除/改名/移走一个目录时用：
 * 子层清单还挂在旧路径下，不清会留下幽灵目录）。
 */
export async function invalidateCachedSubtree(
  env: any,
  virtualPath: string,
  namespace?: string,
): Promise<void> {
  const db = env?.DIR_CACHE
  if (!db || typeof db.prepare !== "function") return
  const key = cacheKey(namespace, virtualPath)
  // LIKE 前缀匹配：转义 %、_、\，避免目录名里的通配符误伤同级
  const prefix = (key + "/").replace(/[\\%_]/g, (c) => "\\" + c)
  try {
    await db
      .prepare(
        "DELETE FROM dir_cache WHERE path = ? OR path LIKE ? ESCAPE '\\'",
      )
      .bind(key, prefix + "%")
      .run()
  } catch {
    // 静默
  }
}
