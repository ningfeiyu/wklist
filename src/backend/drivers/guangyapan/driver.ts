// GuangYaPan (光亚盘) driver
// Ported from: OpenList-Backends/drivers/guangyapan
import {
  StorageDriver,
  FileItem,
  calcFileType,
} from "../../internal/driver/base"
import { sortFileItems } from "../../internal/driver/sort"
import { hmacSha1Base64 } from "../../pkg/crypto"
import {
  GuangYaPanAddition,
  GuangYaPanStateChanges,
  GypFileItem,
} from "./types"
import {
  GuangYaPanClient,
  GuangYaPanClientOptions,
  normalizeDeviceID,
  normalizePhoneE164,
  randomDeviceID,
  unixOrNow,
} from "./util"

export function normalizeGuangYaPanAddition(a: any): GuangYaPanAddition {
  const norm = { ...(a || {}) } as any
  norm.client_id = (norm.client_id || "").trim()
  norm.device_id = normalizeDeviceID(norm.device_id || "")
  if (!norm.device_id) norm.device_id = randomDeviceID()
  norm.device_sign = (norm.device_sign || "").trim() || "wdi10." + norm.device_id
  norm.page_size = Number(norm.page_size || 100)
  norm.order_by = Number(norm.order_by === undefined ? 3 : norm.order_by)
  norm.sort_type = Number(norm.sort_type === undefined ? 1 : norm.sort_type)
  norm.root_folder_path = (norm.root_folder_path || "").trim()
  norm.access_token = (norm.access_token || "").trim()
  norm.refresh_token = (norm.refresh_token || "").trim()
  norm.phone_number = normalizePhoneE164(norm.phone_number || "")
  norm.verify_code = (norm.verify_code || "").trim()
  norm.verification_id = (norm.verification_id || "").trim()
  norm.captcha_token = (norm.captcha_token || "").trim()
  norm.send_code = norm.send_code === true || norm.send_code === "true"
  return norm as GuangYaPanAddition
}

function gypFileToItem(f: GypFileItem): FileItem {
  const isDir = f.resType === 2
  return {
    name: f.fileName,
    size: isDir ? 0 : f.fileSize || 0,
    is_dir: isDir,
    modified: unixOrNow(f.utime),
    created: unixOrNow(f.ctime),
    sign: f.fileId,
    type: calcFileType(f.fileName, isDir),
  }
}

function normalizeOSSEndpoint(endpoint: string, bucket: string): string {
  let ep = (endpoint || "").trim()
  if (!ep) return ep
  if (!ep.startsWith("http://") && !ep.startsWith("https://")) ep = "https://" + ep
  let u: URL
  try {
    u = new URL(ep)
  } catch {
    return ep
  }
  let host = u.host
  if (bucket && host.startsWith(bucket + ".")) host = host.slice(bucket.length + 1)
  u.host = host
  return u.toString().replace(/\/+$/, "")
}

export class GuangYaPanDriver implements StorageDriver {
  private addition: GuangYaPanAddition
  private client: GuangYaPanClient
  private idCache = new Map<string, string>()

  constructor(
    addition: any,
    onStateChanged?: (changes: GuangYaPanStateChanges) => Promise<void>,
    options?: GuangYaPanClientOptions,
  ) {
    this.addition = normalizeGuangYaPanAddition(addition)
    this.client = new GuangYaPanClient(this.addition, options)
    this.client.onStateChanged = onStateChanged
    this.onStateChanged = onStateChanged
  }

  // 回写短信发送后暂存的 verification_id 等一次性字段
  private onStateChanged?: (changes: GuangYaPanStateChanges) => Promise<void>

  private syncAdditionFromClient(): void {
    this.addition.access_token = this.client.getAccessToken()
    this.addition.refresh_token = this.client.getRefreshToken()
  }

  async init(): Promise<void> {
    if (!this.addition.client_id) throw new Error("client_id is required")

    // 显式短信登录流程不受既有 token 链状态阻塞，允许用户通过短信重新建链
    const explicitSmsLogin = Boolean(
      this.addition.phone_number &&
        (this.addition.verify_code || this.addition.send_code),
    )

    if (!explicitSmsLogin) {
      // 启动时先从强一致存储（D1）拉取权威 token，绕开 KV 最终一致的旧快照
      await this.client.syncTokenState()
      this.syncAdditionFromClient()
      if (this.client.isChainBroken()) {
        throw this.client.getBrokenError()
      }

      // 认证优先级与 Go 版一致：access_token -> refresh_token -> 短信登录
      if (this.client.hasToken) {
        const currentAccessToken = this.client.getAccessToken()
        try {
          await this.client.validateToken()
          return
        } catch (err: any) {
          const msg = String(err?.message || err || "")
          const isAuthErr =
            /\b(401|403)\b/.test(msg) ||
            /unauthorized|invalid_token|token expired/i.test(msg)
          // 仅鉴权失败才尝试刷新；上游 5xx/网络抖动不盲目轮换单链 refresh_token
          if (!isAuthErr || !this.client.hasRefreshToken) throw err
          await this.client.refresh(currentAccessToken)
          this.syncAdditionFromClient()
          await this.client.validateToken()
          return
        }
      }
      if (this.client.hasRefreshToken) {
        await this.client.refresh("")
        this.syncAdditionFromClient()
        await this.client.validateToken()
        return
      }
    }

    // 两阶段短信登录：
    // 1) phone + verify_code 齐全：完成登录并保存 token
    // 2) 仅 phone + send_code=true：发送验证码并暂存 verification_id，
    //    init 成功返回，待用户填入 verify_code 后再次保存完成登录
    if (this.addition.phone_number) {
      if (this.addition.verify_code) {
        await this.client.loginBySMSCode(
          this.addition.verify_code,
          this.addition.verification_id || "",
        )
        this.addition.verify_code = ""
        this.addition.verification_id = ""
        this.addition.send_code = false
        await this.client.validateToken()
        return
      }
      if (this.addition.send_code) {
        // 显式发送动作总是重新获取 verification_id
        await this.client.ensureCaptchaToken(false)
        const verificationId = await this.client.requestVerificationID()
        this.addition.verification_id = verificationId
        this.addition.send_code = false
        await this.onStateChanged?.({
          verification_id: verificationId,
          send_code: false,
        })
        return
      }
      throw new Error(
        "login failed: phone_number provided, set send_code=true to receive SMS, then fill verify_code and save again",
      )
    }
    throw new Error(
      "login failed: provide a valid access_token, or refresh_token, or phone_number (+ send_code/verify_code for SMS login)",
    )
  }

  private cleanPath(p: string): string {
    const s = "/" + (p || "").split("/").filter(Boolean).join("/")
    return s === "/" ? "/" : s
  }

  private joinPath(parent: string, name: string): string {
    return parent === "/" ? `/${name}` : `${parent}/${name}`
  }

  /**
   * 分页拉取一个目录的全部条目。
   * get_file_list 按 page/pageSize 分页（page 从 0 起，与 k2 gyapi 一致）；
   * 只取第一页会让超过 page_size 的目录丢条目、重复条目。
   * 若接口忽略 page 返回重复页，seen 去重后无新增即停，避免死循环。
   */
  private async fetchAllItems(parentId: string): Promise<GypFileItem[]> {
    const result: GypFileItem[] = []
    const seen = new Set<string>()
    for (let page = 0; page < 10000; page++) {
      const resp = await this.client.getFileList(
        parentId,
        this.addition.page_size,
        this.addition.order_by,
        this.addition.sort_type,
        page,
      )
      const list = resp.data?.list || []
      let added = 0
      for (const f of list) {
        if (seen.has(f.fileId)) continue
        seen.add(f.fileId)
        result.push(f)
        added++
      }
      if (list.length < this.addition.page_size) break
      if (resp.data?.total > 0 && result.length >= resp.data.total) break
      if (added === 0) break
    }
    return result
  }

  /** 在父目录中分页查找条目，找到即停，不必拉完整目录（播放 get 用） */
  private async findItem(
    parentId: string,
    name: string,
    folderOnly: boolean,
  ): Promise<GypFileItem | undefined> {
    const seen = new Set<string>()
    for (let page = 0; page < 10000; page++) {
      const resp = await this.client.getFileList(
        parentId,
        this.addition.page_size,
        this.addition.order_by,
        this.addition.sort_type,
        page,
      )
      const list = resp.data?.list || []
      let added = 0
      for (const f of list) {
        if (!seen.has(f.fileId)) {
          seen.add(f.fileId)
          added++
        }
        if (f.fileName === name && (!folderOnly || f.resType === 2)) return f
      }
      if (list.length < this.addition.page_size) break
      if (resp.data?.total > 0 && seen.size >= resp.data.total) break
      if (added === 0) break
    }
    return undefined
  }

  private async resolveId(path: string): Promise<string> {
    const clean = this.cleanPath(path)
    if (clean === "/") return "" // 光亚盘根目录 ID 为空串
    const cached = this.idCache.get(clean)
    if (cached) return cached

    const segs = clean.split("/").filter(Boolean)
    let curId = ""
    let curPath = "/"
    for (const seg of segs) {
      const found = await this.findItem(curId, seg, true)
      if (!found) throw new Error(`folder not found: ${seg}`)
      curId = found.fileId
      curPath = this.joinPath(curPath, seg)
      this.idCache.set(curPath, curId)
    }
    return curId
  }

  /** 解析任意条目（文件或文件夹）的 ID，末段不限定为文件夹 */
  private async resolveItemId(path: string): Promise<string> {
    const clean = this.cleanPath(path)
    if (clean === "/") return ""
    const cached = this.idCache.get(clean)
    if (cached) return cached

    const parentPath = clean.split("/").slice(0, -1).join("/") || "/"
    const name = clean.split("/").pop() || ""
    const parentId = await this.resolveId(parentPath)
    const found = await this.findItem(parentId, name, false)
    if (!found) throw new Error(`item not found: ${name}`)
    this.idCache.set(clean, found.fileId)
    return found.fileId
  }

  async list(virtualPath: string, physicalPath: string): Promise<FileItem[]> {
    const id = await this.resolveId(physicalPath)
    const clean = this.cleanPath(physicalPath)
    const items = await this.fetchAllItems(id)
    const result: FileItem[] = []
    for (const f of items) {
      this.idCache.set(this.joinPath(clean, f.fileName), f.fileId)
      result.push(gypFileToItem(f))
    }
    return sortFileItems(result, "name", "asc")
  }

  async get(virtualPath: string, physicalPath: string): Promise<FileItem> {
    const clean = this.cleanPath(physicalPath)
    const name = clean.split("/").filter(Boolean).pop() || "root"
    if (clean === "/") {
      return {
        name: "root",
        size: 0,
        is_dir: true,
        modified: new Date().toISOString(),
        sign: "",
        type: 1,
      }
    }

    const parentPath = clean.split("/").slice(0, -1).join("/") || "/"
    const parentId = await this.resolveId(parentPath)
    const found = await this.findItem(parentId, name, false)
    if (!found) throw new Error("file not found")

    const isDir = found.resType === 2
    let rawUrl = ""
    let rawUrlError = ""
    if (!isDir) {
      try {
        rawUrl = await this.client.getDownloadURL(found.fileId)
      } catch (e: any) {
        // 直链解析失败不吞掉整个 get()：把原因带回给 raw 路由展示，
        // 避免"该存储驱动未返回下载链接（raw_url 为空）"这种无上下文的报错（#214）
        rawUrlError = `[GuangYaPan] ${e?.message || "failed to resolve download url"}`
      }
    }
    this.idCache.set(clean, found.fileId)

    return {
      ...gypFileToItem(found),
      raw_url: rawUrl,
      ...(rawUrlError ? { raw_url_error: rawUrlError } : {}),
    }
  }

  async mkdir(virtualPath: string, physicalPath: string): Promise<void> {
    const clean = this.cleanPath(physicalPath)
    const parentPath = clean.split("/").slice(0, -1).join("/") || "/"
    const dirName = clean.split("/").pop() || ""
    const parentId = await this.resolveId(parentPath)
    await this.client.postAPI("/nd.bizuserres.s/v1/file/create_dir", {
      parentId,
      dirName,
    })
  }

  async rename(
    virtualPath: string,
    physicalPath: string,
    newName: string,
  ): Promise<void> {
    const id = await this.resolveItemId(physicalPath)
    await this.client.postAPI("/nd.bizuserres.s/v1/file/rename", {
      fileId: id,
      newName,
    })
  }

  async move(
    srcDir: string,
    dstDir: string,
    names: string[],
    srcPhys: string,
    dstPhys: string,
  ): Promise<void> {
    const srcId = await this.resolveItemId(srcPhys)
    const dstParent =
      this.cleanPath(dstPhys).split("/").slice(0, -1).join("/") || "/"
    const dstId = await this.resolveId(dstParent)
    const out = await this.client.postAPI<{ data?: { taskId?: string } }>(
      "/nd.bizuserres.s/v1/file/move_file",
      { fileIds: [srcId], parentId: dstId },
    )
    if (out?.data?.taskId) await this.client.waitTaskDone(out.data.taskId)
  }

  async copy(
    srcDir: string,
    dstDir: string,
    names: string[],
    srcPhys: string,
    dstPhys: string,
  ): Promise<void> {
    const srcId = await this.resolveItemId(srcPhys)
    const dstParent =
      this.cleanPath(dstPhys).split("/").slice(0, -1).join("/") || "/"
    const dstId = await this.resolveId(dstParent)
    const out = await this.client.postAPI<{ data?: { taskId?: string } }>(
      "/nd.bizuserres.s/v1/file/copy_file",
      { fileIds: [srcId], parentId: dstId },
    )
    if (out?.data?.taskId) await this.client.waitTaskDone(out.data.taskId)
  }

  async remove(
    virtualPath: string,
    physicalPath: string,
    names: string[],
  ): Promise<void> {
    const id = await this.resolveItemId(physicalPath)
    const out = await this.client.postAPI<{ data?: { taskId?: string } }>(
      "/nd.bizuserres.s/v1/file/delete_file",
      { fileIds: [id] },
    )
    if (out?.data?.taskId) await this.client.waitTaskDone(out.data.taskId)
  }

  async put(
    virtualPath: string,
    physicalPath: string,
    content: Uint8Array,
  ): Promise<void> {
    const clean = this.cleanPath(physicalPath)
    const parentPath = clean.split("/").slice(0, -1).join("/") || "/"
    const fileName = clean.split("/").pop() || "upload"
    const parentId = await this.resolveId(parentPath)

    const bytes = new Uint8Array(content)
    const md5sum = GuangYaPanClient.md5(bytes)

    const { data: token, alreadyDone } = await this.client.getUploadToken(
      parentId,
      fileName,
      bytes.length,
      md5sum,
    )
    const taskId = token?.taskId || ""

    // 秒传命中：无需真实上传，直接等待后端完成登记
    if (alreadyDone) {
      if (!taskId) throw new Error("instant upload returns empty task id")
      await this.client.waitUploadTaskInfo(taskId)
      return
    }

    // 实时接口把 OSS 临时凭据嵌套在 data.creds 下，而不是平铺在 data 上。
    // 早期实现按平铺读取，导致 accessKeyID/secretAccessKey 恒为 undefined，
    // 上传一律抛 "upload token is incomplete"。这里优先取 creds，并保留平铺回退。
    const creds = token?.creds || ({} as any)
    const accessKeyID = creds.accessKeyID || token?.accessKeyID || ""
    const secretAccessKey = creds.secretAccessKey || token?.secretAccessKey || ""
    const sessionToken = creds.sessionToken || token?.sessionToken || ""

    if (
      !token.objectPath ||
      !token.bucketName ||
      !token.endPoint ||
      !accessKeyID ||
      !secretAccessKey
    ) {
      throw new Error("upload token is incomplete")
    }

    // 单次 PUT 上传（<5GB）；大文件分片上传未在本移植版本中实现
    const endpoint = normalizeOSSEndpoint(token.endPoint, token.bucketName)
    const uploadURL = `https://${token.bucketName}.${new URL(endpoint).host}/${token.objectPath.replace(/^\/+/, "")}`

    const dateStr = new Date().toUTCString()
    const contentType = "application/octet-stream"
    const ossHeaders = sessionToken
      ? `x-oss-security-token:${sessionToken}\n`
      : ""
    const canonicalizedResource = `/${token.bucketName}/${token.objectPath.replace(/^\/+/, "")}`
    const stringToSign =
      `PUT\n\n${contentType}\n${dateStr}\n${ossHeaders}${canonicalizedResource}`
    const signature = await hmacSha1Base64(stringToSign, secretAccessKey)
    const authorization = `OSS ${accessKeyID}:${signature}`

    const headers: Record<string, string> = {
      "Content-Type": contentType,
      Date: dateStr,
      Authorization: authorization,
    }
    if (sessionToken) {
      headers["x-oss-security-token"] = sessionToken
    }

    const res = await fetch(uploadURL, {
      method: "PUT",
      headers,
      body: bytes,
    })
    if (!res.ok) {
      throw new Error(`OSS upload failed: ${res.status} ${await res.text()}`)
    }

    if (taskId) await this.client.waitUploadTaskInfo(taskId)
  }
}
