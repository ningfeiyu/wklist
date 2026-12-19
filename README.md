# wklist

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/ningfeiyu/wklist)

跑在 Cloudflare Workers 上的网盘聚合与 WebDAV 服务，面向「光鸭网盘 +
Infuse 播放」场景优化：目录走 D1 缓存秒开，播放 302 跳直链，
视频流量不经 Worker，不需要自己的服务器。

## 来源与感谢

本项目是官方 [OpenListTeam/OpenList-Worker](https://github.com/OpenListTeam/OpenList-Worker)
的 fork，后者是 [OpenList](https://github.com/OpenListTeam/OpenList)
的 TypeScript + Serverless 移植版。感谢 OpenListTeam 的开源工作。
许可证 AGPL-3.0，与上游一致（见 [LICENSE](LICENSE)）；
上游文档见 <https://doc.oplist.org>。

## 本 fork 的改动

1. **光鸭驱动修复**：短信登录漏认 `No captcha` 错误；目录列表分页
   `page` 写死为 0（目录超过 100 项会重复/丢条目），已改真分页。
2. **D1 目录缓存**：官方版列目录每次现查网盘 API（实测每层 5–6 秒）。
   本 fork 把目录清单缓存到同账号 D1，命中约 1 秒；未命中/过期自动
   现查并写回；缓存键带存储身份指纹，换账号不串缓存；写操作自动
   失效。TTL 默认 7 天（env `DIR_CACHE_TTL_SEC`）。
3. **前端 CDN 壳**：无静态资源绑定时根路径也能下发 CDN 的
   `index.html`，管理界面可用；不需要前端也不影响 WebDAV/API。

注意：光鸭非会员账号下载接口会被拒（code 254），播放需要会员账号。

## 部署

### 一键部署（推荐）

点上方 **Deploy to Cloudflare** 按钮，按页面提示填
`JWT_SECRET`（≥16 字符随机串）和 `ADMIN_PASS`（admin 初始密码）。
KV 与 D1 绑定不写死 id，部署流程会自动预配；目录缓存表
`dir_cache` 首次写入时自动建，无需手动跑 SQL。

### 手动部署

```bash
git clone https://github.com/ningfeiyu/wklist.git
cd wklist
pnpm install
wrangler secret put JWT_SECRET
wrangler secret put ADMIN_PASS
wrangler deploy   # KV/D1 自动预配；已有资源可在 wrangler.jsonc 填 id
```

注意：D1 绑定名必须是 `DIR_CACHE`（不要改成 `DB`），且
`DB_DRIVER` 保持钉死 `kv`——否则 auto 探测会把主库切到空 D1，
存储和用户全丢。

部署后用 admin + ADMIN_PASS 登录管理界面（或调 API）添加存储：
光鸭驱动填手机号短信登录，或直接填已有的 access/refresh token；
`webdav_policy` 设为 `302_redirect`。WebDAV 地址形如
`https://<your-worker>.workers.dev/dav/<挂载路径>/`，填进 Infuse 即可。

## 目录缓存预热（可选）

不预热也能用：每层目录首次被扫到时现查并自填充。想让 Infuse
首次全量扫描不等待，手动跑一次：

```bash
OPENLIST_BASE=https://<your-worker>.workers.dev \
OPENLIST_ADMIN_PASS=<admin 密码> \
python3 scripts/dir-sync.py /guangyapan
```

网盘新增文件后，缓存层最长 TTL（默认 7 天）才自动更新；
急用就重跑脚本，或对该层发 `refresh=true` 的 list 请求。

## 许可证

AGPL-3.0。
