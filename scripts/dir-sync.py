#!/usr/bin/env python3
"""D1 目录缓存预热同步（手动/事件触发）。

遍历挂载目录树：对每层调 /api/fs/list refresh=true 现查网盘 API，
Worker 把清单写回同账号 D1（dir_cache 表）自填充；之后 PROPFIND /
fs/list 命中 D1，不再现查。缓存 TTL 默认 7 天（Worker env
DIR_CACHE_TTL_SEC），过期自动回退现查并刷新该层。不跑此脚本也能用：
Infuse 扫到的每层都会自填充，预热只是让首次扫描不等待。

用法：
  OPENLIST_BASE=https://your-worker.workers.dev \
  OPENLIST_ADMIN_PASS=your-admin-password \
  python3 scripts/dir-sync.py [起始路径] [--max-depth N]

默认起始 /guangyapan。串行遍历，不打爆网盘 API；大库总时长由
目录层数决定（每层一次现查数秒）。
"""
import json
import os
import sys
import time
import urllib.error
import urllib.request

BASE = os.environ.get("OPENLIST_BASE", "").rstrip("/")
ADMIN_PASS = os.environ.get("OPENLIST_ADMIN_PASS", "")
UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36"


def req(method, path, body=None, token=None):
    headers = {"Content-Type": "application/json", "User-Agent": UA}
    if token:
        headers["Authorization"] = token
    r = urllib.request.Request(
        BASE + path,
        data=json.dumps(body).encode() if body is not None else None,
        method=method,
        headers=headers,
    )
    try:
        with urllib.request.urlopen(r, timeout=120) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read())
        except Exception:
            return e.code, {}


def main():
    if not BASE or not ADMIN_PASS:
        print("请设置环境变量 OPENLIST_BASE 与 OPENLIST_ADMIN_PASS")
        sys.exit(2)
    start, max_depth, argv = "/guangyapan", 100, sys.argv[1:]
    if argv and not argv[0].startswith("--"):
        start = argv.pop(0)
    if "--max-depth" in argv:
        max_depth = int(argv[argv.index("--max-depth") + 1])

    st, body = req("POST", "/api/auth/login",
                   {"username": "admin", "password": ADMIN_PASS})
    if body.get("code") != 200:
        print("login failed", st, body.get("code"), body.get("message"))
        sys.exit(1)
    token = body["data"]["token"]

    queue, seen = [(start, 0)], set()
    dirs = files = errors = 0
    t0 = time.time()
    while queue and dirs < 10000:
        path, depth = queue.pop(0)
        if path in seen:
            continue
        seen.add(path)
        st, body = req("POST", "/api/fs/list",
                       {"path": path, "password": "", "page": 1,
                        "per_page": 0, "refresh": True}, token)
        if body.get("code") != 200:
            errors += 1
            print(f"ERR {path}: {body.get('code')} {body.get('message')}")
            continue
        content = (body.get("data") or {}).get("content") or []
        dirs += 1
        files += sum(1 for x in content if not x["is_dir"])
        print(f"[{dirs}] {path} -> {len(content)} 项 ({time.time()-t0:.0f}s)")
        if depth < max_depth:
            for x in content:
                if x["is_dir"]:
                    queue.append((path.rstrip("/") + "/" + x["name"],
                                  depth + 1))
    print(f"同步完成：{dirs} 层目录，{files} 个文件，{errors} 个错误，"
          f"耗时 {time.time()-t0:.0f}s")


if __name__ == "__main__":
    main()
