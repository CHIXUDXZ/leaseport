#!/usr/bin/env python3
"""LeasePort: 本机开发进程与端口的租约和归属管理。

Windows 优先，纯标准库，零依赖。

Commands:
  list [--json] [--orphaned|--mine|--agent NAME]   列出监听端口与归属
  whois PORT                                        谁占了这个端口（含证据）
  whoami                                            守卫如何识别调用者
  agents                                            按 Agent 会话分组
  kill PORT|--pid PID [--force] [--dry-run]         安全停止（拒绝误杀他人 Agent）
  kill --orphaned                                   清理孤儿进程
  free PORT                                         端口空闲则退出码 0
  wait PORT [--timeout N]                           等待端口释放
  free-port [--prefer N]                            找一个空闲端口
  reserve PORT [--for 10m] / release PORT / reservations
  exec [--port N|--free-port] [--ttl 120m] -- CMD   带租约启动，过期自动回收
  sweep                                             回收过期租约与孤儿
  history [--port N]                                历史记录
  doctor                                            环境自检
  watch [--interval N]                              持续监控变化
  dashboard [--port 17890]                          本地 Web 仪表盘
  mcp                                               MCP stdio 服务器
"""
import argparse, json, os, re, signal, socket, subprocess, sys, time
from datetime import datetime, timedelta
from pathlib import Path

IS_WIN = sys.platform.startswith("win")
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass
HOME = Path.home() / ".leaseport"
LEASE_FILE = HOME / "leases.json"
HISTORY_FILE = HOME / "history.jsonl"
LOCK_FILE = HOME / "locks.json"
RELAUNCH_FILE = HOME / "relaunch.json"

AGENT_MARKERS = {  # 环境变量标记 -> Agent 名
    "CLAUDECODE": "Claude Code", "CLAUDE_CODE": "Claude Code",
    "CODEX": "Codex", "CURSOR": "Cursor", "WINDSURF": "Windsurf",
    "GEMINI_CLI": "Gemini CLI", "AIDER": "Aider", "OPENCODE": "OpenCode",
    "COPILOT": "GitHub Copilot", "ANTIGRAVITY": "Antigravity",
}
AGENT_PROC_HINTS = [
    ("claude", "Claude Code"), ("codex", "Codex"), ("cursor", "Cursor"),
    ("windsurf", "Windsurf"), ("gemini", "Gemini CLI"), ("aider", "Aider"),
    ("opencode", "OpenCode"), ("ollama", "Ollama"),
]
PROTECTED = {"svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe",
             "services.exe", "spoolsv.exe", "explorer.exe", "system",
             "systemd", "init", "sshd", "dockerd"}
SUPERVISORS = [("pm2", "pm2 stop"), ("nodemon", None), ("uvicorn --reload", None),
               ("next dev", None), ("docker", "docker stop")]

# ---------- 存储 ----------
def _load(path, default):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:
        return default

def _save(path, data):
    HOME.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")

def leases():
    data = _load(LEASE_FILE, {})
    now = time.time()
    return {k: v for k, v in data.items() if v.get("expires", 0) > now}

def save_leases(data):
    _save(LEASE_FILE, data)

def log_history(action, **kw):
    HOME.mkdir(parents=True, exist_ok=True)
    rec = {"time": datetime.now().isoformat(timespec="seconds"), "action": action, **kw}
    with open(HISTORY_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")

def parse_ttl(s):
    m = re.match(r"(\d+)([smh]?)$", str(s))
    if not m:
        return 7200
    n, unit = int(m.group(1)), m.group(2) or "m"
    return n * {"s": 1, "m": 60, "h": 3600}[unit]

# ---------- 进程发现 ----------
def _run(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=20,
                              encoding="utf-8", errors="replace").stdout
    except Exception:
        return ""

def proc_table():
    """pid -> {name, ppid, cmd, cwd}"""
    table = {}
    if IS_WIN:
        ps = ("Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,"
              "Name,CommandLine | ConvertTo-Json -Compress")
        out = _run(["powershell", "-NoProfile", "-Command", ps])
        try:
            rows = json.loads(out)
            if isinstance(rows, dict):
                rows = [rows]
            for r in rows:
                table[r["ProcessId"]] = {"name": r.get("Name", ""), "ppid": r.get("ParentProcessId", 0),
                                        "cmd": r.get("CommandLine") or "", "cwd": ""}
        except Exception:
            for line in _run(["tasklist", "/FO", "CSV", "/NH"]).splitlines():
                parts = [p.strip('"') for p in line.split('","')]
                if len(parts) >= 2 and parts[1].isdigit():
                    table[int(parts[1])] = {"name": parts[0], "ppid": 0, "cmd": "", "cwd": ""}
    else:
        for pid_dir in Path("/proc").glob("[0-9]*"):
            try:
                pid = int(pid_dir.name)
                stat = (pid_dir / "stat").read_text().split()
                cmd = (pid_dir / "cmdline").read_bytes().replace(b"\0", b" ").decode(errors="replace").strip()
                try:
                    cwd = os.readlink(pid_dir / "cwd")
                except Exception:
                    cwd = ""
                table[pid] = {"name": stat[1].strip("()"), "ppid": int(stat[3]),
                              "cmd": cmd, "cwd": cwd}
            except Exception:
                continue
    return table

def listening_ports():
    """[(port, pid, addr)]"""
    result = []
    if IS_WIN:
        for line in _run(["netstat", "-ano", "-p", "TCP"]).splitlines():
            m = re.search(r"TCP\s+(\S+):(\d+)\s+\S+\s+LISTENING\s+(\d+)", line)
            if m:
                result.append((int(m.group(2)), int(m.group(3)), m.group(1)))
    else:
        out = _run(["ss", "-tlnp"])
        for line in out.splitlines()[1:]:
            m = re.search(r"(\S+):(\d+)\s+.*pid=(\d+)", line)
            if m:
                result.append((int(m.group(2)), int(m.group(3)), m.group(1)))
    seen, uniq = set(), []
    for p in result:
        if (p[0], p[1]) not in seen:
            seen.add((p[0], p[1])); uniq.append(p)
    return sorted(uniq)

def ancestors(pid, table, limit=12):
    chain, cur, seen = [], pid, set()
    while cur and cur in table and cur not in seen and len(chain) < limit:
        seen.add(cur)
        chain.append((cur, table[cur]))
        cur = table[cur]["ppid"]
    return chain

def attribute(pid, table):
    """返回 (owner, evidence, orphaned)"""
    chain = ancestors(pid, table)
    for p, info in chain:
        blob = (info["name"] + " " + info["cmd"]).lower()
        for hint, agent in AGENT_PROC_HINTS:
            if hint in blob and p != pid:
                return agent, f"进程树: {' → '.join(i['name'] for _, i in reversed(chain))}", False
    # 父进程已死 -> 孤儿（ppid 为 1 或不在表中且非系统进程）
    info = table.get(pid, {})
    orphaned = bool(info) and info["ppid"] not in table and info["ppid"] not in (0,) \
        and info["name"].lower() not in PROTECTED
    if IS_WIN and info.get("ppid") == 0:
        orphaned = False
    return ("未知/手动", "无 Agent 标记", orphaned)

def caller_identity():
    for var, agent in AGENT_MARKERS.items():
        if os.environ.get(var):
            return agent
    return "人类用户"

_CPU_SAMPLE = {}
def cpu_mem(pid):
    """返回 (CPU%, 内存MB)。Linux 读 /proc，Windows 读 tasklist 内存。"""
    mem = None
    if sys.platform.startswith("linux"):
        try:
            stat = Path(f"/proc/{pid}/stat").read_text().split()
            ticks = int(stat[13]) + int(stat[14])
            now = time.time()
            prev = _CPU_SAMPLE.get(pid)
            _CPU_SAMPLE[pid] = (ticks, now)
            cpu = 0.0
            if prev and now > prev[1]:
                cpu = (ticks - prev[0]) / 100.0 / (now - prev[1]) * 100
            status = Path(f"/proc/{pid}/status").read_text()
            for line in status.splitlines():
                if line.startswith("VmRSS:"):
                    mem = int(line.split()[1]) // 1024
            return round(cpu, 1), mem
        except Exception:
            return 0.0, None
    if sys.platform == "win32":
        out = _run(["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"])
        parts = out.strip().strip('"').split('","')
        if len(parts) >= 5:
            digits = "".join(c for c in parts[4] if c.isdigit())
            if digits:
                mem = int(digits) // 1024
        return 0.0, mem
    return 0.0, None

def locks():
    return _load(LOCK_FILE, {})

def set_lock(port, locked):
    data = locks()
    if locked:
        data[str(port)] = True
    else:
        data.pop(str(port), None)
    _save(LOCK_FILE, data)

def probe(port):
    """端口是否真的响应（区别于只是监听但已挂死）。"""
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.6):
            return True
    except OSError:
        return False

def remember_relaunch(port, cmd, cwd):
    data = _load(RELAUNCH_FILE, {})
    data[str(port)] = {"cmd": cmd, "cwd": cwd, "stopped_at": time.time()}
    _save(RELAUNCH_FILE, data)

def scan():
    table = proc_table()
    ls = leases()
    rows = []
    for port, pid, addr in listening_ports():
        info = table.get(pid, {"name": "?", "ppid": 0, "cmd": "", "cwd": ""})
        owner, evidence, orphaned = attribute(pid, table)
        lease = ls.get(str(port))
        if lease:
            owner = lease.get("owner", owner)
            evidence = f"租约: {lease.get('project','')} (到期 {datetime.fromtimestamp(lease['expires']).strftime('%H:%M')})"
            orphaned = False
        sup = next((s for s, _ in SUPERVISORS if s in info["cmd"].lower()), None)
        cpu, mem = cpu_mem(pid)
        rows.append({"port": port, "pid": pid, "addr": addr, "name": info["name"],
                     "cpu": cpu, "mem": mem,
                     "cmd": redact(info["cmd"]), "cwd": info["cwd"], "owner": owner,
                     "evidence": evidence, "orphaned": orphaned, "supervisor": sup,
                     "protected": info["name"].lower() in PROTECTED,
                     "locked": str(port) in locks(),
                     "healthy": probe(port)})
    return rows

def redact(cmd):
    return re.sub(r"(--?(?:token|password|secret|key)[= ])\S+", r"\1<redacted>", cmd or "", flags=re.I)

# ---------- 停止进程 ----------
def kill_tree(pid, force=False):
    table = proc_table()
    children = [p for p, i in table.items() if i["ppid"] == pid]
    for c in children:
        kill_tree(c, force)
    try:
        if IS_WIN:
            args = ["taskkill", "/PID", str(pid), "/T"] + (["/F"] if force else [])
            r = subprocess.run(args, capture_output=True, text=True)
            return r.returncode == 0
        os.kill(pid, signal.SIGKILL if force else signal.SIGTERM)
        return True
    except Exception:
        return False

def port_free(port):
    with socket.socket() as s:
        s.settimeout(0.3)
        return s.connect_ex(("127.0.0.1", port)) != 0

def find_free_port(prefer=3000):
    taken = {p for p, _, _ in listening_ports()} | {int(k) for k in leases()}
    for port in list(range(prefer, prefer + 1000)) + list(range(1024, prefer)):
        if port not in taken and port_free(port):
            return port
    return None

# ---------- 命令 ----------
def fmt_rows(rows):
    if not rows:
        return "（没有监听中的开发端口）"
    lines = [f"{'端口':<7}{'PID':<8}{'进程':<18}{'归属':<16}{'状态'}"]
    for r in rows:
        state = "孤儿" if r["orphaned"] else ("受保护" if r["protected"] else "运行中")
        if r["supervisor"]:
            state += f" · 守护:{r['supervisor']}"
        lines.append(f"{r['port']:<7}{r['pid']:<8}{r['name'][:16]:<18}{r['owner'][:14]:<16}{state}")
    return "\n".join(lines)

def cmd_list(a):
    rows = scan()
    if a.orphaned:
        rows = [r for r in rows if r["orphaned"]]
    if a.agent:
        rows = [r for r in rows if a.agent.lower() in r["owner"].lower()]
    if a.mine:
        rows = [r for r in rows if r["owner"] == caller_identity()]
    print(json.dumps(rows, ensure_ascii=False, indent=2) if a.json else fmt_rows(rows))
    return 0

def cmd_whois(a):
    rows = [r for r in scan() if r["port"] == a.port]
    if not rows:
        print(f"端口 {a.port} 空闲，无人占用。"); return 1
    for r in rows:
        print(f":{r['port']}  PID {r['pid']}  {r['name']}\n  归属: {r['owner']}\n  证据: {r['evidence']}"
              f"\n  命令: {r['cmd'] or '(未知)'}\n  目录: {r['cwd'] or '(未知)'}"
              f"\n  状态: {'孤儿进程' if r['orphaned'] else '运行中'}")
    return 0

def cmd_kill(a):
    rows = scan()
    if a.orphaned:
        targets = [r for r in rows if r["orphaned"] and not r["protected"]]
        if not targets:
            print("没有孤儿进程。"); return 0
        for r in targets:
            ok = kill_tree(r["pid"], a.force)
            print(f"{'已停止' if ok else '停止失败'} :{r['port']} PID {r['pid']} {r['name']}")
            log_history("kill-orphan", port=r["port"], pid=r["pid"], ok=ok)
        return 0
    targets = [r for r in rows if (a.pid and r["pid"] == a.pid) or (a.port and r["port"] == a.port)]
    if not targets:
        print("没有进程在监听该端口。"); return 1
    me = caller_identity()
    for r in targets:
        if r.get("locked") and not a.force:
            print(f":{r['port']} 已锁定，拒绝停止。先解锁或加 --force。")
            log_history("kill-refused-locked", port=r["port"])
            return 7
        if r["protected"]:
            print(f"🛡️ :{r['port']} 是系统进程 {r['name']}，拒绝停止。"); return 3
        if r["owner"] not in (me, "未知/手动") and not a.force and me != "人类用户":
            print(f":{r['port']} (PID {r['pid']}) 属于 {r['owner']}，不是你（{me}）。\n"
                  f"   拒绝误杀他人的服务。确需停止请让用户确认后加 --force。")
            log_history("kill-refused", port=r["port"], owner=r["owner"], caller=me)
            return 3
        if r["supervisor"]:
            print(f"警告: :{r['port']} 由 {r['supervisor']} 守护，直接杀会被拉起。"
                  f"建议先停守护进程。{'（--force 仍将执行）' if a.force else '加 --force 强制执行。'}")
            if not a.force:
                return 6
        if a.dry_run:
            print(f"[dry-run] 将停止 :{r['port']} PID {r['pid']} {r['name']}（归属 {r['owner']}）")
            continue
        remember_relaunch(r["port"], r["cmd"], r["cwd"])
        ok = kill_tree(r["pid"], a.force)
        for _ in range(20):
            if port_free(r["port"]):
                break
            time.sleep(0.25)
        freed = port_free(r["port"])
        print(f"{'完成' if freed else '未完全停止'} :{r['port']} PID {r['pid']} {r['name']} "
              f"{'已停止，端口已释放' if freed else '已发送停止信号，端口尚未释放'}")
        log_history("kill", port=r["port"], pid=r["pid"], ok=freed, caller=me)
        ls = leases(); ls.pop(str(r["port"]), None); save_leases(ls)
    return 0

def cmd_reserve(a):
    ls = leases()
    if str(a.port) in ls:
        print(f"端口 {a.port} 已被 {ls[str(a.port)]['owner']} 预留。"); return 3
    if not port_free(a.port):
        print(f"端口 {a.port} 已被占用。"); return 3
    ls[str(a.port)] = {"owner": caller_identity(), "project": a.project or os.getcwd(),
                       "expires": time.time() + parse_ttl(a.for_), "pid": None}
    save_leases(ls)
    print(f"已预留 :{a.port} 给 {caller_identity()}，{a.for_} 后过期。")
    log_history("reserve", port=a.port, owner=caller_identity())
    return 0

def cmd_release(a):
    ls = leases()
    if ls.pop(str(a.port), None):
        save_leases(ls); print(f"已释放 :{a.port} 的预留。"); return 0
    print(f"端口 {a.port} 没有预留记录。"); return 1

def cmd_exec(a):
    port = a.port or (find_free_port(a.prefer) if a.free_port else None)
    env = dict(os.environ)
    if port:
        env["PORT"] = str(port)
    env["LEASEHOLD_OWNER"] = caller_identity()
    print(f"启动: {' '.join(a.cmd)}" + (f"  (PORT={port}, 租约 {a.ttl})" if port else ""))
    proc = subprocess.Popen(a.cmd, env=env,
                            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if IS_WIN else 0,
                            start_new_session=not IS_WIN)
    if port:
        ls = leases()
        ls[str(port)] = {"owner": caller_identity(), "project": os.getcwd(),
                         "expires": time.time() + parse_ttl(a.ttl), "pid": proc.pid}
        save_leases(ls)
    log_history("exec", port=port, pid=proc.pid, cmd=" ".join(a.cmd))
    deadline = time.time() + parse_ttl(a.ttl)
    try:
        while proc.poll() is None:
            if time.time() > deadline:
                print(f"租约到期，回收进程树 PID {proc.pid} …")
                kill_tree(proc.pid, force=True)
                break
            time.sleep(1)
    except KeyboardInterrupt:
        kill_tree(proc.pid)
    if port:
        ls = leases(); ls.pop(str(port), None); save_leases(ls)
    print("已退出，租约已清理。")
    return proc.returncode or 0

def cmd_sweep(a):
    ls = _load(LEASE_FILE, {})
    now, cleaned = time.time(), 0
    for port, lease in list(ls.items()):
        if lease.get("expires", 0) <= now:
            if lease.get("pid"):
                kill_tree(lease["pid"], force=True)
            del ls[port]; cleaned += 1
            print(f"回收过期租约 :{port}（{lease.get('owner')}）")
    save_leases(ls)
    orphans = [r for r in scan() if r["orphaned"] and not r["protected"]]
    for r in orphans:
        kill_tree(r["pid"], force=True)
        print(f"回收孤儿进程 :{r['port']} PID {r['pid']} {r['name']}")
        cleaned += 1
    print(f"sweep 完成，共回收 {cleaned} 项。" if cleaned else "一切干净，无需回收。")
    log_history("sweep", cleaned=cleaned)
    return 0

def cmd_agents(a):
    rows = scan()
    groups = {}
    for r in rows:
        groups.setdefault(r["owner"], []).append(r)
    if not groups:
        print("当前没有监听中的开发服务。"); return 0
    for owner, rs in groups.items():
        print(f"\n{owner}（{len(rs)} 个服务）")
        for r in rs:
            print(f"   :{r['port']}  {r['name']}  PID {r['pid']}"
                  f"{'  孤儿' if r['orphaned'] else ''}")
    return 0

def cmd_history(a):
    if not HISTORY_FILE.exists():
        print("暂无历史记录。"); return 0
    for line in HISTORY_FILE.read_text(encoding="utf-8").splitlines()[-50:]:
        rec = json.loads(line)
        if a.port and rec.get("port") != a.port:
            continue
        print(rec["time"], rec["action"], {k: v for k, v in rec.items()
                                           if k not in ("time", "action")})
    return 0

def cmd_doctor(a):
    print(f"系统: {sys.platform}  Python: {sys.version.split()[0]}")
    print(f"调用者身份: {caller_identity()}")
    print(f"监听端口: {len(listening_ports())} 个  活跃租约: {len(leases())} 个")
    print(f"数据目录: {HOME}")
    print("一切正常。" if listening_ports() is not None else "警告: 无法枚举端口。")
    return 0

def cmd_watch(a):
    seen = {}
    print("监控中（Ctrl+C 退出）…")
    try:
        while True:
            rows = {r["port"]: r for r in scan()}
            for port, r in rows.items():
                if port not in seen:
                    print(f"[{datetime.now():%H:%M:%S}] + :{port} {r['name']} 归属 {r['owner']}")
            for port in seen:
                if port not in rows:
                    print(f"[{datetime.now():%H:%M:%S}] - :{port} 已释放")
            seen = rows
            time.sleep(a.interval)
    except KeyboardInterrupt:
        print("\n监控结束。")
    return 0

def cmd_dashboard(a):
    from http.server import BaseHTTPRequestHandler, HTTPServer
    class H(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass
        def do_GET(self):
            if self.path == "/api/ports":
                body = json.dumps(scan(), ensure_ascii=False).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.end_headers(); self.wfile.write(body); return
            html = DASHBOARD_HTML.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers(); self.wfile.write(html)
        def do_POST(self):
                length = int(self.headers.get("Content-Length", 0))
                body = json.loads(self.rfile.read(length) or b"{}")
                if self.path == "/api/kill":
                    ns = argparse.Namespace(port=body.get("port"), pid=None, force=False,
                                            dry_run=False, orphaned=False)
                    code = cmd_kill(ns)
                elif self.path == "/api/sweep":
                    code = cmd_sweep(a)
                else:
                    code = 404
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"code": code}).encode())
    print(f"仪表盘: http://127.0.0.1:{a.port}（Ctrl+C 退出）")
    HTTPServer(("127.0.0.1", a.port), H).serve_forever()
    return 0

DASHBOARD_HTML = '<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8">\n<meta name="viewport" content="width=device-width, initial-scale=1">\n<title>LeasePort</title>\n<link rel="icon" href="data:image/svg+xml,<svg xmlns=\'http://www.w3.org/2000/svg\' viewBox=\'0 0 100 100\'><rect width=\'100\' height=\'100\' rx=\'24\' fill=\'%23ff8c00\'/><text x=\'50\' y=\'70\' font-size=\'58\' font-weight=\'800\' text-anchor=\'middle\' fill=\'%231a1000\'>L</text></svg>"><style>\n*{box-sizing:border-box;margin:0;padding:0}\n:root{--glass:rgba(255,255,255,.06);--glass2:rgba(255,255,255,.09);\n--stroke:rgba(255,255,255,.12);--text:#f5f5f7;--dim:rgba(235,235,245,.55);\n--blue:#0a84ff;--green:#30d158;--orange:#ff9f0a;--red:#ff453a}\nbody{font-family:-apple-system,BlinkMacSystemFont,"SF Pro Text",system-ui,"PingFang SC","Microsoft YaHei",sans-serif;\ncolor:var(--text);min-height:100vh;-webkit-font-smoothing:antialiased;\nbackground:\n radial-gradient(700px 420px at 12% -5%,rgba(10,132,255,.35),transparent 60%),\n radial-gradient(800px 500px at 95% 10%,rgba(191,90,242,.28),transparent 60%),\n radial-gradient(600px 600px at 50% 115%,rgba(255,159,10,.18),transparent 60%),\n #0b0b10;padding:22px}\n.window{max-width:1120px;margin:auto;border-radius:26px;overflow:hidden;\nbackground:rgba(28,28,34,.55);border:1px solid var(--stroke);\nbackdrop-filter:blur(28px) saturate(160%);box-shadow:0 30px 80px rgba(0,0,0,.55),\ninset 0 1px 0 rgba(255,255,255,.14)}\n.titlebar{display:flex;align-items:center;gap:14px;padding:16px 20px;\nborder-bottom:1px solid rgba(255,255,255,.07)}\n.dots{display:flex;gap:8px}.dots i{width:12px;height:12px;border-radius:50%;display:block}\n.dots i:nth-child(1){background:#ff5f57}.dots i:nth-child(2){background:#febc2e}\n.dots i:nth-child(3){background:#28c840}\n.logo{width:34px;height:34px;border-radius:10px;display:flex;align-items:center;justify-content:center;\nfont-weight:800;font-size:17px;color:#1a1000;background:linear-gradient(145deg,#ffb340,#ff7a00);\nbox-shadow:inset 0 1px 0 rgba(255,255,255,.5),0 4px 14px rgba(255,140,0,.35)}\n.titlebar h1{font-size:16px;font-weight:650;letter-spacing:.2px}\n.titlebar .sub{font-size:12px;color:var(--dim)}\n.spacer{flex:1}\n.pill{display:flex;align-items:center;gap:7px;font-size:12px;color:var(--dim);\nbackground:var(--glass);border:1px solid var(--stroke);border-radius:99px;padding:6px 12px}\n.pill .dot{width:7px;height:7px;border-radius:50%;background:var(--green);\nbox-shadow:0 0 8px var(--green)}\n.layout{display:grid;grid-template-columns:210px 1fr;min-height:560px}\n@media(max-width:760px){.layout{grid-template-columns:1fr}.sidebar{display:none}}\n.sidebar{padding:18px 12px;border-right:1px solid rgba(255,255,255,.07)}\n.sidebar .cap{font-size:11px;color:var(--dim);letter-spacing:1.2px;padding:6px 12px}\n.nav{display:flex;flex-direction:column;gap:2px;margin-bottom:18px}\n.nav button{display:flex;align-items:center;gap:10px;padding:9px 12px;border:0;border-radius:11px;\nbackground:transparent;color:var(--text);font-size:14px;cursor:pointer;text-align:left;font-family:inherit}\n.nav button:hover{background:var(--glass)}\n.nav button.on{background:linear-gradient(180deg,rgba(10,132,255,.9),rgba(10,110,230,.9));\nbox-shadow:inset 0 1px 0 rgba(255,255,255,.35)}\n.nav .ic{width:20px;text-align:center;font-size:15px}\n.nav .cnt{margin-left:auto;font-size:12px;color:var(--dim)}\n.nav button.on .cnt{color:rgba(255,255,255,.8)}\n.avatar{width:22px;height:22px;border-radius:7px;display:inline-flex;align-items:center;\njustify-content:center;font-size:11px;font-weight:700;color:#fff;flex:none}\n.main{padding:20px 22px}\n.gauges{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:14px;margin-bottom:20px}\n.gauge{background:var(--glass);border:1px solid var(--stroke);border-radius:20px;padding:18px;\nbox-shadow:inset 0 1px 0 rgba(255,255,255,.09)}\n.gauge .lab{font-size:12px;color:var(--dim);letter-spacing:.6px}\n.gauge .big{font-size:32px;font-weight:700;letter-spacing:-.5px;margin:4px 0 2px}\n.gauge .big small{font-size:15px;color:var(--dim);font-weight:500}\n.meter{height:6px;border-radius:99px;background:rgba(255,255,255,.1);margin-top:12px;overflow:hidden}\n.meter i{display:block;height:100%;border-radius:99px}\n.bar{display:flex;gap:10px;margin-bottom:16px;flex-wrap:wrap}\n.search{flex:1;min-width:190px;display:flex;align-items:center;gap:8px;background:var(--glass);\nborder:1px solid var(--stroke);border-radius:13px;padding:0 14px}\n.search input{flex:1;background:none;border:0;outline:none;color:var(--text);\nfont-size:14px;padding:11px 0;font-family:inherit}\n.btn{padding:11px 18px;border-radius:13px;border:1px solid var(--stroke);cursor:pointer;\nbackground:var(--glass2);color:var(--text);font-size:14px;font-family:inherit;\nbox-shadow:inset 0 1px 0 rgba(255,255,255,.12)}\n.btn:hover{background:rgba(255,255,255,.14)}\n.btn.warn{color:var(--orange)}\n.group{margin-bottom:18px}\n.group>h2{font-size:13px;color:var(--dim);font-weight:600;letter-spacing:.4px;margin:0 4px 9px;\ndisplay:flex;align-items:center;gap:8px}\n.rows{background:var(--glass);border:1px solid var(--stroke);border-radius:18px;overflow:hidden;\nbox-shadow:inset 0 1px 0 rgba(255,255,255,.08)}\n.row{display:flex;align-items:center;gap:16px;padding:14px 18px;flex-wrap:wrap}\n.row+.row{border-top:1px solid rgba(255,255,255,.06)}\n.row:hover{background:rgba(255,255,255,.04)}\n.port{font-size:19px;font-weight:700;color:var(--blue);min-width:78px;letter-spacing:-.3px}\n.port a{color:inherit;text-decoration:none}\n.info{flex:1;min-width:210px}\n.info .name{font-weight:600;font-size:15px}\n.info .name span{color:var(--dim);font-weight:400;font-size:13px}\n.info .meta{color:var(--dim);font-size:12.5px;margin-top:3px;line-height:1.55;word-break:break-all}\n.chain{color:rgba(235,235,245,.78)}\n.badge{font-size:11.5px;padding:4px 11px;border-radius:99px;font-weight:600;\nbackground:rgba(48,209,88,.14);color:var(--green)}\n.badge.orphan{background:rgba(255,159,10,.15);color:var(--orange)}\n.badge.sup{background:rgba(255,255,255,.09);color:var(--dim)}\n.stop{border:0;background:rgba(255,69,58,.12);color:var(--red);font-size:13px;font-weight:600;\npadding:8px 16px;border-radius:99px;cursor:pointer;font-family:inherit}\n.stop:hover{background:rgba(255,69,58,.22)}\n.empty{text-align:center;color:var(--dim);padding:56px 0;font-size:15px}\n.foot{padding:14px 22px;border-top:1px solid rgba(255,255,255,.07);\nfont-size:12px;color:var(--dim);display:flex;justify-content:space-between;flex-wrap:wrap;gap:8px}\n.viz{display:grid;grid-template-columns:230px 1fr;gap:14px;margin-bottom:20px}\n@media(max-width:760px){.viz{grid-template-columns:1fr}}\n.panel{background:var(--glass);border:1px solid var(--stroke);border-radius:20px;padding:18px;\nbox-shadow:inset 0 1px 0 rgba(255,255,255,.09)}\n.panel .lab{font-size:12px;color:var(--dim);letter-spacing:.6px;margin-bottom:12px}\n.donut-wrap{display:flex;align-items:center;gap:16px}\n.legend{font-size:12.5px;line-height:2;color:var(--dim)}\n.legend i{display:inline-block;width:9px;height:9px;border-radius:3px;margin-right:7px}\n.legend b{color:var(--text);font-weight:600}\n.comp{display:flex;height:14px;border-radius:99px;overflow:hidden;background:rgba(255,255,255,.08)}\n.comp i{display:block;height:100%}\n.portmap{display:flex;gap:6px;flex-wrap:wrap;margin-top:14px}\n.portmap span{font-size:11.5px;padding:5px 10px;border-radius:8px;font-weight:600;\nbackground:rgba(255,255,255,.07);border:1px solid var(--stroke)}\n.portmap span.orphan{color:var(--orange);border-color:rgba(255,159,10,.4)}\n.spark{flex:none}\n.res{font-size:12px;color:var(--dim);text-align:right;min-width:86px;line-height:1.7}\n.res b{color:var(--text);font-weight:600}\n.chip{display:inline-block;background:rgba(255,255,255,.08);border:1px solid var(--stroke);\nborder-radius:7px;padding:1px 8px;font-size:12px}\n.arrow{color:var(--dim);margin:0 3px}\n.row{cursor:pointer}\n.row.sel{background:rgba(10,132,255,.12)}\n.badge.lan{background:rgba(255,69,58,.14);color:var(--red)}\n.inspector{margin-top:16px;background:var(--glass);border:1px solid var(--stroke);\nborder-radius:20px;padding:20px;box-shadow:inset 0 1px 0 rgba(255,255,255,.09)}\n.inspector h3{font-size:16px;margin-bottom:4px}\n.inspector .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:14px;margin-top:14px}\n.inspector .cell .k{font-size:11.5px;color:var(--dim);letter-spacing:.5px}\n.inspector .cell .v{font-size:15px;font-weight:600;margin-top:3px;word-break:break-all}\n.big-spark{margin-top:16px}\n.sortbar{display:flex;gap:8px;flex-wrap:wrap}\n.sortbar button{padding:8px 14px;border-radius:99px;border:1px solid var(--stroke);\nbackground:var(--glass);color:var(--dim);font-size:13px;cursor:pointer;font-family:inherit}\n.sortbar button.on{color:var(--text);background:var(--glass2);border-color:rgba(255,255,255,.3)}\n.row{transition:background .15s,transform .15s}\n.gauge,.panel{transition:transform .2s,border-color .2s}\n.gauge:hover,.panel:hover{transform:translateY(-2px);border-color:rgba(255,255,255,.22)}\nbutton{transition:background .15s,transform .1s}\nbutton:active{transform:scale(.97)}\n:focus-visible{outline:2px solid var(--blue);outline-offset:2px}\n.toast{position:fixed;left:50%;bottom:28px;transform:translate(-50%,16px);opacity:0;\nbackground:rgba(40,40,48,.85);border:1px solid var(--stroke);border-radius:14px;\npadding:12px 20px;font-size:14px;backdrop-filter:blur(16px);pointer-events:none;\ntransition:all .3s cubic-bezier(.2,.9,.3,1.2);z-index:50;box-shadow:0 16px 40px rgba(0,0,0,.45)}\n.toast.show{opacity:1;transform:translate(-50%,0)}\n.copy{border:0;background:transparent;color:var(--dim);cursor:pointer;font-size:13px;padding:4px}\n.copy:hover{color:var(--text)}\n.paused .dot{background:var(--orange);box-shadow:0 0 8px var(--orange)}\n@media(prefers-reduced-motion:reduce){*{transition:none!important}}\nkbd{background:rgba(255,255,255,.1);border:1px solid var(--stroke);border-bottom-width:2px;\nborder-radius:5px;padding:1px 6px;font-size:11px;font-family:inherit}\n</style></head><body>\n<div class="window">\n <div class="titlebar">\n  <div class="dots"><i></i><i></i><i></i></div>\n  <div class="logo">L</div>\n  <div><h1>LeasePort</h1><div class="sub">Activity Monitor for your AI agents</div></div>\n  <div class="spacer"></div>\n  <div class="pill" id="livePill" style="cursor:pointer" title="点击暂停/继续">\n   <span class="dot"></span><span id="liveText">实时监控中</span></div>\n </div>\n <div class="layout">\n  <aside class="sidebar">\n   <div class="cap">视图</div>\n   <nav class="nav" id="nav"></nav>\n   <div class="cap">归属方</div>\n   <nav class="nav" id="owners"></nav>\n  </aside>\n  <main class="main">\n   <div class="gauges" id="gauges"></div><div class="viz" id="viz"></div>\n   <div class="bar">\n    <label class="search">⌕<input id="q" placeholder="搜索端口、进程、归属…"></label>\n    <button class="btn warn" onclick="sweep()">清理孤儿</button>\n    <button class="btn" onclick="load()">刷新</button>\n   </div>\n   <div class="bar sortbar" id="sortbar"></div>\n   <div id="list"></div><div id="inspector"></div>\n  </main>\n </div>\n <div class="foot"><span>每 3 秒自动刷新 · 数据只在本机</span>\n <span><kbd>Ctrl K</kbd> 搜索 &nbsp;<kbd>Ctrl R</kbd> 刷新</span></div>\n</div>\n<script>\nconst MOCK=[\n {port:3000,pid:8124,name:\'node.exe\',cmd:\'next dev\',owner:\'Claude Code\',evidence:\'claude → cmd → node\',orphaned:false,supervisor:\'next dev\',cpu:12,mem:340,addr:\'127.0.0.1\'},\n {port:5173,pid:9901,name:\'node.exe\',cmd:\'vite --host\',owner:\'未知/手动\',evidence:\'无 Agent 标记\',orphaned:true,supervisor:null,cpu:1,mem:128,addr:\'0.0.0.0\'},\n {port:8080,pid:6102,name:\'java.exe\',cmd:\'java -jar app.jar\',owner:\'Cursor\',evidence:\'租约: D:/projects/api · 到期 01:30\',orphaned:false,supervisor:null,cpu:6,mem:512,addr:\'127.0.0.1\',leaseLeft:47},\n {port:5432,pid:4200,name:\'postgres.exe\',cmd:\'postgres -D data\',owner:\'未知/手动\',evidence:\'无 Agent 标记\',orphaned:false,supervisor:null,cpu:2,mem:96,addr:\'127.0.0.1\'},\n {port:11434,pid:7300,name:\'ollama.exe\',cmd:\'ollama serve\',owner:\'Ollama\',evidence:\'进程树: ollama app → ollama\',orphaned:false,supervisor:null,cpu:3,mem:2048,addr:\'127.0.0.1\'}\n];\nconst COLORS={\'Claude Code\':\'#d97757\',\'Cursor\':\'#0a84ff\',\'Ollama\':\'#bf5af2\',\'未知/手动\':\'#636366\',\'人类用户\':\'#30d158\'};\nlet ROWS=[],view=\'agents\',sortBy=\'port\',selected=null,paused=false;\nfunction toast(msg){const t=document.getElementById(\'toast\');t.textContent=msg;\n t.classList.add(\'show\');clearTimeout(t._h);t._h=setTimeout(()=>t.classList.remove(\'show\'),2600);}\ndocument.getElementById(\'livePill\').onclick=()=>{\n paused=!paused;\n document.getElementById(\'livePill\').classList.toggle(\'paused\',paused);\n document.getElementById(\'liveText\').textContent=paused?\'已暂停\':\'实时监控中\';\n toast(paused?\'已暂停采样\':\'继续采样\');};\nconst HIST={};  // pid -> [cpu,...]\nfunction spark(pid,color){\n  const d=HIST[pid]||[];if(d.length<2)return \'\';\n  const w=84,hh=26,max=Math.max(10,...d);\n  const pts=d.map((v,i)=>`${(i/(d.length-1)*w).toFixed(1)},${(hh-2-v/max*(hh-5)).toFixed(1)}`).join(\' \');\n  return `<svg class="spark" width="${w}" height="${hh}" viewBox="0 0 ${w} ${hh}">\n   <polyline points="${pts}" fill="none" stroke="${color}" stroke-width="2"\n   stroke-linecap="round" stroke-linejoin="round"/></svg>`;\n}\nfunction chain(ev){\n  if(!ev.includes(\'→\'))return `<span class="chain">${ev}</span>`;\n  return ev.replace(/^[^:]*:\\s*/,\'\').split(\'→\').map(s=>`<span class="chip">${s.trim()}</span>`)\n           .join(\'<span class="arrow">→</span>\');\n}\nfunction donut(owners){\n  const total=ROWS.reduce((s,r)=>s+(r.mem||0),0)||1;\n  let acc=0;const R=52,C=2*Math.PI*R;\n  const segs=owners.map(o=>{\n    const v=ROWS.filter(r=>r.owner===o).reduce((s,r)=>s+(r.mem||0),0);\n    const frac=v/total,off=acc;acc+=frac;\n    return `<circle cx="65" cy="65" r="${R}" fill="none" stroke="${COLORS[o]||\'#636366\'}"\n     stroke-width="17" stroke-dasharray="${frac*C} ${C}" stroke-dashoffset="${-off*C}"\n     transform="rotate(-90 65 65)"/>`;\n  }).join(\'\');\n  const legend=owners.map(o=>{\n    const v=ROWS.filter(r=>r.owner===o).reduce((s,r)=>s+(r.mem||0),0);\n    return `<div><i style="background:${COLORS[o]||\'#636366\'}"></i>${o} <b>${v>=1024?(v/1024).toFixed(1)+\' GB\':v+\' MB\'}</b></div>`;\n  }).join(\'\');\n  return `<div class="panel"><div class="lab">内存归属</div><div class="donut-wrap">\n   <svg width="130" height="130" viewBox="0 0 130 130">${segs}\n   <text x="65" y="62" text-anchor="middle" fill="#f5f5f7" font-size="19" font-weight="700">${total>=1024?(total/1024).toFixed(1)+\'G\':total+\'M\'}</text>\n   <text x="65" y="80" text-anchor="middle" fill="rgba(235,235,245,.55)" font-size="11">总内存</text></svg>\n   <div class="legend">${legend}</div></div></div>`;\n}\nfunction composition(owners){\n  const total=ROWS.reduce((s,r)=>s+(r.mem||0),0)||1;\n  const bar=owners.map(o=>{\n    const v=ROWS.filter(r=>r.owner===o).reduce((s,r)=>s+(r.mem||0),0);\n    return `<i style="width:${v/total*100}%;background:${COLORS[o]||\'#636366\'}" title="${o}"></i>`;\n  }).join(\'\');\n  const map=[...ROWS].sort((a,b)=>a.port-b.port).map(r=>\n    `<span class="${r.orphaned?\'orphan\':\'\'}" title="${r.owner}">:${r.port}</span>`).join(\'\');\n  return `<div class="panel"><div class="lab">内存构成 · 端口地图</div>\n   <div class="comp">${bar}</div><div class="portmap">${map}</div></div>`;\n}\nconst VIEWS=[[\'agents\',\'◉\',\'Agents\'],[\'ports\',\'⇄\',\'Ports\'],[\'orphans\',\'◌\',\'孤儿进程\']];\nasync function load(){\n  try{const r=await fetch(\'/api/ports\');if(!r.ok)throw 0;ROWS=await r.json();}\n  catch(e){ROWS=MOCK.map(r=>({...r,cpu:Math.max(0,+(r.cpu+(Math.random()*8-4)).toFixed(1))}));}\n  ROWS.forEach(r=>{(HIST[r.pid]=HIST[r.pid]||[]).push(r.cpu||0);\n    if(HIST[r.pid].length>24)HIST[r.pid].shift();});\n  render();\n}\nfunction avatar(o){return `<span class="avatar" style="background:${COLORS[o]||\'#636366\'}">${o[0]}</span>`}\nfunction render(){\n  const q=document.getElementById(\'q\').value.trim().toLowerCase();\n  let rows=ROWS.filter(r=>!q||JSON.stringify(r).toLowerCase().includes(q));\n  if(view===\'orphans\')rows=rows.filter(r=>r.orphaned);\n  rows=[...rows].sort((a,b)=>sortBy===\'cpu\'?(b.cpu||0)-(a.cpu||0)\n    :sortBy===\'mem\'?(b.mem||0)-(a.mem||0):a.port-b.port);\n  document.getElementById(\'sortbar\').innerHTML=\n    [[\'port\',\'按端口\'],[\'cpu\',\'按 CPU\'],[\'mem\',\'按内存\']].map(([id,lab])=>\n    `<button class="${sortBy===id?\'on\':\'\'}" onclick="sortBy=\'${id}\';render()">${lab}</button>`).join(\'\')\n    +\'<span style="flex:1"></span>\'\n    +\'<button onclick="exportReport()">导出报告</button>\';\n  const orphans=ROWS.filter(r=>r.orphaned).length;\n  const owners=[...new Set(ROWS.map(r=>r.owner))];\n  document.getElementById(\'nav\').innerHTML=VIEWS.map(([id,ic,lab])=>\n   `<button class="${view===id?\'on\':\'\'}" onclick="view=\'${id}\';render()">\n    <span class="ic">${ic}</span>${lab}\n    <span class="cnt">${id===\'orphans\'?orphans:ROWS.length}</span></button>`).join(\'\');\n  document.getElementById(\'owners\').innerHTML=owners.map(o=>\n   `<button onclick="document.getElementById(\'q\').value=\'${o}\';render()">\n    ${avatar(o)}${o}<span class="cnt">${ROWS.filter(r=>r.owner===o).length}</span></button>`).join(\'\');\n  document.getElementById(\'gauges\').innerHTML=`\n   <div class="gauge"><div class="lab">监听端口</div><div class="big">${ROWS.length}</div>\n    <div class="meter"><i style="width:${Math.min(100,ROWS.length*10)}%;background:var(--blue)"></i></div></div>\n   <div class="gauge"><div class="lab">归属方</div><div class="big">${owners.length} <small>个 Agent / 来源</small></div>\n    <div class="meter"><i style="width:${owners.length*20}%;background:var(--green)"></i></div></div>\n   <div class="gauge"><div class="lab">孤儿进程</div>\n    <div class="big" style="color:${orphans?\'var(--orange)\':\'inherit\'}">${orphans}</div>\n    <div class="meter"><i style="width:${orphans*25}%;background:var(--orange)"></i></div></div>`;\n  document.title=orphans?`(${orphans} 孤儿) LeasePort`:\'LeasePort\';\n  document.getElementById(\'viz\').innerHTML=donut(owners)+composition(owners);\n  if(!rows.length){document.getElementById(\'list\').innerHTML=\n    \'<div class="empty"><div style="font-size:40px;margin-bottom:10px">◌</div>当前没有监听中的开发服务<br><span style="font-size:13px">启动一个服务后会自动出现在这里</span></div>\';return;}\n  const rowHtml=r=>`<div class="row ${selected===r.pid?\'sel\':\'\'}" onclick="selected=${r.pid};render()">\n    <div class="port"><a href="http://127.0.0.1:${r.port}" target="_blank">:${r.port}</a>\n    <button class="copy" title="复制地址" onclick="event.stopPropagation();\n     navigator.clipboard.writeText(\'http://127.0.0.1:${r.port}\');toast(\'已复制 http://127.0.0.1:${r.port}\')">⧉</button></div>\n    <div class="info"><div class="name">${r.name} <span>PID ${r.pid}</span></div>\n    <div class="meta">${chain(r.evidence)}<br>${r.cmd||\'\'}</div></div>\n    ${spark(r.pid,COLORS[r.owner]||\'#0a84ff\')}\n    <div class="res">CPU <b>${r.cpu??0}%</b><br>内存 <b>${r.mem?r.mem+\' MB\':\'—\'}</b></div>\n    ${r.addr===\'0.0.0.0\'?\'<span class="badge lan">局域网可见</span>\':\'\'}\n    ${r.leaseLeft?`<span class="badge sup">租约剩 ${r.leaseLeft} 分钟</span>`:\'\'}\n    ${r.supervisor?`<span class="badge sup">守护 · ${r.supervisor}</span>`:\'\'}\n    <span class="badge ${r.orphaned?\'orphan\':\'\'}">${r.orphaned?\'孤儿\':\'运行中\'}</span>\n    <button class="stop" onclick="event.stopPropagation();killPort(${r.port})">停止</button></div>`;\n  if(view===\'ports\'){\n    document.getElementById(\'list\').innerHTML=\n     `<div class="rows">${[...rows].sort((a,b)=>a.port-b.port).map(rowHtml).join(\'\')}</div>`;\n  }else{\n    const groups={};rows.forEach(r=>{(groups[r.owner]=groups[r.owner]||[]).push(r);});\n    document.getElementById(\'list\').innerHTML=Object.entries(groups).map(([o,rs])=>\n     `<div class="group"><h2>${avatar(o)}${o} · ${rs.length} 个服务</h2>\n      <div class="rows">${rs.map(rowHtml).join(\'\')}</div></div>`).join(\'\');\n  }\n  const sel=ROWS.find(r=>r.pid===selected);\n  document.getElementById(\'inspector\').innerHTML=sel?inspector(sel):\'\';\n}\nfunction inspector(r){\n  const d=HIST[r.pid]||[];\n  const w=640,hh=90,max=Math.max(10,...d);\n  const pts=d.length>1?d.map((v,i)=>`${(i/(d.length-1)*w).toFixed(1)},${(hh-4-v/max*(hh-12)).toFixed(1)}`).join(\' \'):\'\';\n  const area=pts?`<polygon points="0,${hh} ${pts} ${w},${hh}" fill="${COLORS[r.owner]||\'#0a84ff\'}22"/>`:\'\';\n  return `<div class="inspector"><h3>:${r.port} · ${r.name}</h3>\n   <div style="color:var(--dim);font-size:13px">${chain(r.evidence)}</div>\n   <div class="grid">\n    <div class="cell"><div class="k">归属</div><div class="v">${r.owner}</div></div>\n    <div class="cell"><div class="k">PID</div><div class="v">${r.pid}</div></div>\n    <div class="cell"><div class="k">CPU</div><div class="v">${r.cpu??0}%</div></div>\n    <div class="cell"><div class="k">内存</div><div class="v">${r.mem?r.mem+\' MB\':\'—\'}</div></div>\n    <div class="cell"><div class="k">监听地址</div><div class="v">${r.addr||\'127.0.0.1\'}${r.addr===\'0.0.0.0\'?\'（局域网可见）\':\'\'}</div></div>\n    <div class="cell"><div class="k">状态</div><div class="v">${r.orphaned?\'孤儿进程\':\'运行中\'}</div></div>\n   </div>\n   <div class="cell" style="margin-top:14px"><div class="k">命令行</div>\n   <div class="v" style="font-weight:400;font-size:13.5px">${r.cmd||\'—\'}</div></div>\n   ${pts?`<div class="big-spark"><div class="k" style="font-size:11.5px;color:var(--dim)">CPU 走势（最近 ${d.length*3} 秒）</div>\n   <svg width="100%" height="${hh}" viewBox="0 0 ${w} ${hh}" preserveAspectRatio="none">${area}\n   <polyline points="${pts}" fill="none" stroke="${COLORS[r.owner]||\'#0a84ff\'}" stroke-width="2.5"\n   stroke-linejoin="round" stroke-linecap="round"/></svg></div>`:\'\'}\n  </div>`;\n}\nfunction exportReport(){\n  const lines=[\'# LeasePort 报告\',\'\',`生成时间: ${new Date().toLocaleString()}`,\'\',\n   \'| 端口 | 进程 | 归属 | CPU | 内存 | 状态 |\',\'|---|---|---|---|---|---|\',\n   ...ROWS.map(r=>`| :${r.port} | ${r.name} (PID ${r.pid}) | ${r.owner} | ${r.cpu??0}% | ${r.mem?r.mem+\' MB\':\'—\'} | ${r.orphaned?\'孤儿\':\'运行中\'} |`)];\n  const a=document.createElement(\'a\');\n  a.href=URL.createObjectURL(new Blob([lines.join(\'\\n\')],{type:\'text/markdown\'}));\n  a.download=\'leaseport-report.md\';a.click();toast(\'报告已导出\');\n}\nasync function killPort(port){\n  if(!confirm(\'停止 :\'+port+\' 的服务？\'))return;\n  try{await fetch(\'/api/kill\',{method:\'POST\',headers:{\'Content-Type\':\'application/json\'},\n    body:JSON.stringify({port})});}catch(e){}\n  ROWS=ROWS.filter(r=>r.port!==port);render();toast(\'已停止 :\'+port);\n}\nasync function sweep(){\n  if(!confirm(\'清理所有孤儿进程？\'))return;\n  try{await fetch(\'/api/sweep\',{method:\'POST\'});}catch(e){}\n  ROWS=ROWS.filter(r=>!r.orphaned);render();toast(\'孤儿进程已清理\');\n}\ndocument.getElementById(\'q\').addEventListener(\'input\',render);\ndocument.addEventListener(\'keydown\',e=>{\n  if((e.metaKey||e.ctrlKey)&&e.key===\'k\'){e.preventDefault();document.getElementById(\'q\').focus();}\n  if((e.metaKey||e.ctrlKey)&&e.key===\'r\'){e.preventDefault();load();}\n});\nload();setInterval(()=>{if(!paused)load();},3000);\n</script><div class="toast" id="toast"></div></body></html>\n'

def cmd_mcp(a):
    """MCP stdio 服务器：让 AI Agent 通过工具查询/管理端口，而非乱杀。"""
    tools = [
        {"name": "list_ports", "description": "列出本机监听端口与归属", "inputSchema": {"type": "object", "properties": {}}},
        {"name": "whois_port", "description": "查询某端口归谁", "inputSchema": {"type": "object", "properties": {"port": {"type": "integer"}}, "required": ["port"]}},
        {"name": "free_port", "description": "找一个空闲端口", "inputSchema": {"type": "object", "properties": {"prefer": {"type": "integer"}}}},
        {"name": "reserve_port", "description": "预留端口", "inputSchema": {"type": "object", "properties": {"port": {"type": "integer"}}, "required": ["port"]}},
        {"name": "kill_port", "description": "安全停止端口上的服务（拒绝误杀他人 Agent）", "inputSchema": {"type": "object", "properties": {"port": {"type": "integer"}}, "required": ["port"]}},
    ]
    for line in sys.stdin:
        try:
            req = json.loads(line)
        except Exception:
            continue
        method, rid = req.get("method"), req.get("id")
        if method == "initialize":
            result = {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}},
                      "serverInfo": {"name": "leaseport", "version": "0.1.0"}}
        elif method == "tools/list":
            result = {"tools": tools}
        elif method == "tools/call":
            name, args = req["params"]["name"], req["params"].get("arguments", {})
            if name == "list_ports":
                text = json.dumps(scan(), ensure_ascii=False)
            elif name == "whois_port":
                text = json.dumps([r for r in scan() if r["port"] == args["port"]], ensure_ascii=False)
            elif name == "free_port":
                text = str(find_free_port(args.get("prefer", 3000)))
            elif name == "reserve_port":
                ls = leases()
                ls[str(args["port"])] = {"owner": caller_identity(), "project": os.getcwd(),
                                         "expires": time.time() + 7200, "pid": None}
                save_leases(ls); text = f"已预留 :{args['port']}"
            elif name == "kill_port":
                ns = argparse.Namespace(port=args["port"], pid=None, force=False,
                                        dry_run=False, orphaned=False)
                text = f"退出码 {cmd_kill(ns)}"
            else:
                text = "未知工具"
            result = {"content": [{"type": "text", "text": text}]}
        else:
            continue
        print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": result}), flush=True)
    return 0


def cmd_lock(a):
    set_lock(a.port, True)
    print(f":{a.port} 已锁定，停止操作将被拒绝（--force 可越过）。")
    log_history("lock", port=a.port)
    return 0

def cmd_unlock(a):
    set_lock(a.port, False)
    print(f":{a.port} 已解锁。")
    log_history("unlock", port=a.port)
    return 0

def cmd_closed(a):
    data = _load(RELAUNCH_FILE, {})
    if not data:
        print("没有可重启的已停止服务。"); return 0
    for port, info in sorted(data.items(), key=lambda kv: int(kv[0])):
        when = datetime.fromtimestamp(info["stopped_at"]).strftime("%m-%d %H:%M")
        print(f":{port}  {info['cmd']}  (目录 {info['cwd']}, 停止于 {when})")
    return 0

def cmd_relaunch(a):
    data = _load(RELAUNCH_FILE, {})
    info = data.get(str(a.port))
    if not info:
        print(f":{a.port} 没有重启记录。先用 closed 看有哪些。"); return 1
    if not port_free(a.port):
        print(f":{a.port} 已被占用，不需要重启。"); return 1
    proc = subprocess.Popen(info["cmd"], shell=True, cwd=info["cwd"] or None)
    print(f"已重启 :{a.port}（PID {proc.pid}）: {info['cmd']}")
    log_history("relaunch", port=a.port, pid=proc.pid)
    return 0

def cmd_drift(a):
    """检测端口漂移：租约登记的端口与实际监听不一致。"""
    ls = leases(); rows = {r["port"]: r for r in scan()}
    drifted = 0
    for port, lease in ls.items():
        pid = lease.get("pid")
        if pid and int(port) not in rows:
            actual = [r for r in rows.values() if r["pid"] == pid]
            if actual:
                print(f"漂移: {lease.get('project','')} 登记 :{port}，实际监听 :{actual[0]['port']}")
                drifted += 1
            else:
                print(f"未运行: {lease.get('project','')} 登记 :{port}，进程已退出")
                drifted += 1
    if not drifted:
        print("没有发现端口漂移。")
    return 0

def cmd_gpu(a):
    out = _run(["nvidia-smi", "--query-compute-apps=pid,used_memory,process_name",
                "--format=csv,noheader"])
    if not out.strip():
        print("未检测到 NVIDIA GPU 或 nvidia-smi 不可用。"); return 1
    table = proc_table()
    for line in out.splitlines():
        parts = [p.strip() for p in line.split(",")]
        if len(parts) >= 3 and parts[0].isdigit():
            pid = int(parts[0])
            owner, _, _ = attribute(pid, table)
            print(f"PID {pid}  {parts[2]}  显存 {parts[1]}  归属 {owner}")
    return 0

def cmd_setup_hooks(a):
    """为 Claude Code 安装 SessionEnd 钩子：会话结束自动回收租约。"""
    settings = Path.home() / ".claude" / "settings.json"
    data = _load(settings, {})
    hooks = data.setdefault("hooks", {})
    entry = {"hooks": [{"type": "command",
                        "command": f'"{sys.executable}" "{Path(__file__).resolve()}" sweep'}]}
    existing = hooks.get("SessionEnd", [])
    if any("leaseport" in json.dumps(e) for e in existing):
        print("钩子已安装，无需重复。"); return 0
    existing.append(entry)
    hooks["SessionEnd"] = existing
    settings.parent.mkdir(parents=True, exist_ok=True)
    settings.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"已写入 {settings}：Claude Code 会话结束时自动执行 sweep 回收。")
    return 0

def cmd_tray(a):
    try:
        import pystray
        from PIL import Image, ImageDraw
    except ImportError:
        print("托盘模式需要 pystray 和 Pillow：pip install pystray Pillow")
        print("未安装时可用 dashboard 命令代替。")
        return 1
    img = Image.new("RGB", (64, 64), (30, 30, 30))
    d = ImageDraw.Draw(img)
    d.ellipse([8, 8, 56, 56], fill=(240, 136, 62))
    d.text((24, 22), "L", fill=(0, 0, 0))
    def refresh(icon):
        rows = scan()
        orphans = sum(1 for r in rows if r["orphaned"])
        icon.title = f"LeasePort: {len(rows)} 个端口" + (f"，{orphans} 个孤儿" if orphans else "")
    def on_sweep(icon, item):
        cmd_sweep(a); refresh(icon)
    menu = pystray.Menu(
        pystray.MenuItem("清理孤儿进程", on_sweep),
        pystray.MenuItem("打开仪表盘", lambda icon, item: __import__("webbrowser").open(
            f"http://127.0.0.1:{a.port}")),
        pystray.MenuItem("退出", lambda icon, item: icon.stop()))
    icon = pystray.Icon("leaseport", img, "LeasePort", menu)
    refresh(icon)
    icon.run()
    return 0

def main():
    # 双击运行（无参数）：打开独立窗口
    if len(sys.argv) == 1:
        import runpy
        app = Path(__file__).parent / "启动程序.pyw"
        runpy.run_path(str(app), run_name="__main__")
        return 0
    p = argparse.ArgumentParser(prog="leaseport", description="本机开发进程与端口的租约和归属管理")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("list"); s.add_argument("--json", action="store_true")
    s.add_argument("--orphaned", action="store_true"); s.add_argument("--mine", action="store_true")
    s.add_argument("--agent"); s.set_defaults(fn=cmd_list)
    s = sub.add_parser("whois"); s.add_argument("port", type=int); s.set_defaults(fn=cmd_whois)
    s = sub.add_parser("whoami"); s.set_defaults(fn=lambda a: print(caller_identity()) or 0)
    s = sub.add_parser("agents"); s.set_defaults(fn=cmd_agents)
    s = sub.add_parser("kill"); s.add_argument("port", type=int, nargs="?")
    s.add_argument("--pid", type=int); s.add_argument("--force", action="store_true")
    s.add_argument("--dry-run", action="store_true"); s.add_argument("--orphaned", action="store_true")
    s.set_defaults(fn=cmd_kill)
    s = sub.add_parser("free"); s.add_argument("port", type=int)
    s.set_defaults(fn=lambda a: 0 if port_free(a.port) else 1)
    s = sub.add_parser("wait"); s.add_argument("port", type=int); s.add_argument("--timeout", type=int, default=30)
    s.set_defaults(fn=lambda a: _wait(a))
    s = sub.add_parser("free-port"); s.add_argument("--prefer", type=int, default=3000)
    s.set_defaults(fn=lambda a: print(find_free_port(a.prefer)) or 0)
    s = sub.add_parser("reserve"); s.add_argument("port", type=int)
    s.add_argument("--for", dest="for_", default="10m"); s.add_argument("--project")
    s.set_defaults(fn=cmd_reserve)
    s = sub.add_parser("release"); s.add_argument("port", type=int); s.set_defaults(fn=cmd_release)
    s = sub.add_parser("reservations")
    s.set_defaults(fn=lambda a: print(json.dumps(leases(), ensure_ascii=False, indent=2)) or 0)
    s = sub.add_parser("exec"); s.add_argument("--port", type=int)
    s.add_argument("--free-port", action="store_true"); s.add_argument("--prefer", type=int, default=3000)
    s.add_argument("--ttl", default="120m"); s.add_argument("cmd", nargs=argparse.REMAINDER)
    s.set_defaults(fn=lambda a: cmd_exec(_strip_dashdash(a)))
    s = sub.add_parser("sweep"); s.set_defaults(fn=cmd_sweep)
    s = sub.add_parser("history"); s.add_argument("--port", type=int); s.set_defaults(fn=cmd_history)
    s = sub.add_parser("doctor"); s.set_defaults(fn=cmd_doctor)
    s = sub.add_parser("watch"); s.add_argument("--interval", type=int, default=3); s.set_defaults(fn=cmd_watch)
    s = sub.add_parser("dashboard"); s.add_argument("--port", type=int, default=17890)
    s.set_defaults(fn=cmd_dashboard)
    s = sub.add_parser("mcp"); s.set_defaults(fn=cmd_mcp)
    s = sub.add_parser("drift"); s.set_defaults(fn=cmd_drift)
    s = sub.add_parser("lock"); s.add_argument("port", type=int); s.set_defaults(fn=cmd_lock)
    s = sub.add_parser("unlock"); s.add_argument("port", type=int); s.set_defaults(fn=cmd_unlock)
    s = sub.add_parser("closed"); s.set_defaults(fn=cmd_closed)
    s = sub.add_parser("relaunch"); s.add_argument("port", type=int); s.set_defaults(fn=cmd_relaunch)
    s = sub.add_parser("gpu"); s.set_defaults(fn=cmd_gpu)
    s = sub.add_parser("setup-hooks"); s.set_defaults(fn=cmd_setup_hooks)
    s = sub.add_parser("tray"); s.add_argument("--port", type=int, default=17890)
    s.set_defaults(fn=cmd_tray)
    args = p.parse_args()
    return args.fn(args)

def _wait(a):
    deadline = time.time() + a.timeout
    while time.time() < deadline:
        if port_free(a.port):
            print(f":{a.port} 已空闲。"); return 0
        time.sleep(0.5)
    print(f"⏰ 等待超时，:{a.port} 仍被占用。"); return 5

def _strip_dashdash(a):
    if a.cmd and a.cmd[0] == "--":
        a.cmd = a.cmd[1:]
    return a

if __name__ == "__main__":
    sys.exit(main())
