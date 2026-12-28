"""LeasePort 独立窗口版。双击运行，纯原生窗口，不打开浏览器。

需要 Python 3.9+（自带 tkinter，无需安装任何第三方库）。
"""
import sys
import tkinter as tk
from pathlib import Path
from tkinter import messagebox, ttk

sys.path.insert(0, str(Path(__file__).parent))
import leaseport_core as lh

BG = "#10131f"
PANEL = "#1e2436"
PANEL2 = "#262e45"
TEXT = "#f5f5f7"
DIM = "#9a9aa5"
ORANGE = "#ff9f0a"
RED = "#ff453a"
OWNER_COLORS = {
    "Claude Code": "#d97757", "Cursor": "#0a84ff", "Ollama": "#bf5af2",
    "Codex": "#30d158", "未知/手动": "#636366", "人类用户": "#30d158",
}
FONT = "Microsoft YaHei UI"


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("LeasePort")
        self.geometry("1120x760")
        self.minsize(900, 600)
        self.configure(bg=BG)
        self.rows = []
        self.history = {}
        self._style()
        self._build()
        self.refresh()
        self.after(3000, self._tick)

    def _style(self):
        s = ttk.Style(self)
        s.theme_use("clam")
        s.configure("Treeview", background=PANEL, fieldbackground=PANEL,
                    foreground=TEXT, rowheight=36, borderwidth=0,
                    font=(FONT, 10))
        s.configure("Treeview.Heading", background=PANEL2, foreground=DIM,
                    borderwidth=0, font=(FONT, 10, "bold"))
        s.map("Treeview", background=[("selected", "#0a4d8f")])

    def _build(self):
        glow = tk.Canvas(self, height=5, bg=BG, highlightthickness=0)
        glow.pack(fill="x")
        self._glow = glow
        glow.bind("<Configure>", self._draw_glow)
        head = tk.Frame(self, bg=BG)
        head.pack(fill="x", padx=22, pady=(20, 4))
        tk.Label(head, text=" L ", bg="#ff8c00", fg="#1a1000",
                 font=(FONT, 16, "bold")).pack(side="left", padx=(0, 12), ipady=4)
        tk.Label(head, text="LeasePort", bg=BG, fg=TEXT,
                 font=(FONT, 22, "bold")).pack(side="left")
        tk.Label(head, text="  本机开发进程与端口的租约和归属", bg=BG, fg=DIM,
                 font=(FONT, 11)).pack(side="left", pady=(9, 0))
        self.stats = tk.Label(head, text="", bg=BG, fg=DIM, font=(FONT, 11))
        self.stats.pack(side="right", pady=(9, 0))

        cards = tk.Frame(self, bg=BG)
        cards.pack(fill="x", padx=22, pady=12)
        self.card_labels = []
        for title in ("监听端口", "归属方", "孤儿进程"):
            card = tk.Frame(cards, bg=PANEL, highlightthickness=1,
                            highlightbackground="#3d4a6b")
            card.pack(side="left", fill="both", expand=True, padx=(0, 12))
            tk.Label(card, text=title, bg=PANEL, fg=DIM,
                     font=(FONT, 10)).pack(anchor="w", padx=16, pady=(12, 0))
            num = tk.Label(card, text="0", bg=PANEL, fg=TEXT,
                           font=(FONT, 28, "bold"))
            num.pack(anchor="w", padx=16, pady=(0, 4))
            tk.Frame(card, bg="#3d4a6b", height=1).pack(
                fill="x", padx=16, pady=(0, 12))
            self.card_labels.append(num)
        donut_card = tk.Frame(cards, bg=PANEL, highlightthickness=1,
                              highlightbackground="#3d4a6b")
        donut_card.pack(side="left", fill="both", expand=True)
        tk.Label(donut_card, text="内存归属", bg=PANEL, fg=DIM,
                 font=(FONT, 10)).pack(anchor="w", padx=16, pady=(12, 0))
        self.donut = tk.Canvas(donut_card, width=220, height=86, bg=PANEL,
                               highlightthickness=0)
        self.donut.pack(padx=10, pady=(0, 8))

        bar = tk.Frame(self, bg=BG)
        bar.pack(fill="x", padx=22, pady=(2, 12))
        self.query = tk.StringVar()
        self.query.trace_add("write", lambda *_: self._render())
        entry = tk.Entry(bar, textvariable=self.query, bg=PANEL, fg=TEXT,
                         insertbackground=TEXT, relief="flat", font=(FONT, 11))
        entry.pack(side="left", fill="x", expand=True, ipady=8, padx=(0, 10))
        entry.focus_set()
        self._button(bar, "停止服务", self.stop_selected, RED)
        self._button(bar, "清理孤儿", self.sweep, ORANGE)
        self._button(bar, "锁定/解锁", self.toggle_lock)
        self._button(bar, "重启服务", self.relaunch)
        self._button(bar, "刷新", self.refresh)

        cols = ("port", "name", "owner", "cpu", "mem", "state", "evidence")
        self.tree = ttk.Treeview(self, columns=cols, show="headings")
        for col, title, width in [
                ("port", "端口", 90), ("name", "进程", 170),
                ("owner", "归属", 140), ("cpu", "CPU", 80),
                ("mem", "内存", 100), ("state", "状态", 130),
                ("evidence", "归属证据", 340)]:
            self.tree.heading(col, text=title)
            self.tree.column(col, width=width, anchor="w")
        self.tree.pack(fill="both", expand=True, padx=22, pady=(0, 10))
        self.tree.tag_configure("orphan", foreground=ORANGE)
        self.tree.tag_configure("even", background="#1a2032")
        self.tree.tag_configure("odd", background=PANEL)
        self.tree.bind("<<TreeviewSelect>>", lambda _e: self._detail())

        self.detail = tk.Label(self, text="选中一行查看详情", bg=PANEL, fg=DIM,
                               font=(FONT, 10), anchor="w", justify="left",
                               padx=16, pady=12)
        self.detail.pack(fill="x", padx=22, pady=(0, 6))
        self.spark = tk.Canvas(self, height=54, bg=PANEL,
                               highlightthickness=0)
        self.spark.pack(fill="x", padx=22, pady=(0, 18))

    def _draw_glow(self, _event=None):
        c = self._glow
        w = max(c.winfo_width(), 400)
        c.delete("all")
        stops = [(0.0, (10, 132, 255)), (0.45, (191, 90, 242)),
                 (0.8, (255, 159, 10)), (1.0, (255, 122, 0))]
        steps = 90
        for i in range(steps):
            t = i / steps
            for (t0, c0), (t1, c1) in zip(stops, stops[1:]):
                if t0 <= t <= t1:
                    f = (t - t0) / (t1 - t0) if t1 > t0 else 0
                    rgb = tuple(int(c0[k] + (c1[k] - c0[k]) * f) for k in range(3))
                    break
            color = "#%02x%02x%02x" % rgb
            x0 = i * w / steps
            c.create_rectangle(x0, 0, x0 + w / steps + 1, 5,
                               fill=color, outline="")

    def _button(self, parent, text, cmd, color=TEXT):
        b = tk.Button(parent, text=text, command=cmd, bg=PANEL, fg=color,
                      relief="flat", padx=18, pady=8, cursor="hand2",
                      font=(FONT, 10), activebackground=PANEL2,
                      activeforeground=color)
        b.pack(side="left", padx=(0, 8))
        b.bind("<Enter>", lambda _e: b.config(bg="#2e3a58"))
        b.bind("<Leave>", lambda _e: b.config(bg=PANEL))
        return b

    def _tick(self):
        self.refresh()
        self.after(3000, self._tick)

    def refresh(self):
        self.rows = lh.scan()
        for r in self.rows:
            h = self.history.setdefault(r["pid"], [])
            h.append(r.get("cpu") or 0)
            del h[:-24]
        self._render()

    def _render(self):
        q = self.query.get().strip().lower()
        selected = self.tree.selection()
        self.tree.delete(*self.tree.get_children())
        orphans = sum(1 for r in self.rows if r["orphaned"])
        owners = {r["owner"] for r in self.rows}
        for r in sorted(self.rows, key=lambda x: x["port"]):
            if q and q not in str(r).lower():
                continue
            state = "孤儿" if r["orphaned"] else "运行中"
            if not r.get("healthy", True):
                state += " · 无响应"
            if r.get("locked"):
                state += " · 已锁定"
            if r.get("addr") == "0.0.0.0":
                state += " · 局域网可见"
            idx = len(self.tree.get_children())
            tags = ("orphan",) if r["orphaned"] else (("even",) if idx % 2 else ("odd",))
            self.tree.insert(
                "", "end", iid=str(r["pid"]), tags=tags,
                values=(f":{r['port']}", f"{r['name']} (PID {r['pid']})",
                        r["owner"], f"{r.get('cpu', 0)}%",
                        f"{r['mem']} MB" if r.get("mem") else "—",
                        state, r["evidence"]))
        if selected and self.tree.exists(selected[0]):
            self.tree.selection_set(selected[0])
        self.card_labels[0].config(text=str(len(self.rows)))
        self.card_labels[1].config(text=str(len(owners)))
        self.card_labels[2].config(
            text=str(orphans), fg=ORANGE if orphans else TEXT)
        self.stats.config(
            text=f"{len(self.rows)} 个端口 · {len(owners)} 个归属方 · {orphans} 个孤儿")
        self._draw_donut()

    def _draw_donut(self):
        c = self.donut
        c.delete("all")
        total = sum(r.get("mem") or 0 for r in self.rows)
        if not total:
            c.create_text(110, 43, text="暂无数据", fill=DIM, font=(FONT, 10))
            return
        by_owner = {}
        for r in self.rows:
            by_owner[r["owner"]] = by_owner.get(r["owner"], 0) + (r.get("mem") or 0)
        start = 90
        for owner, mem in sorted(by_owner.items(), key=lambda kv: -kv[1]):
            extent = -360 * mem / total
            c.create_arc(12, 6, 86, 80, start=start, extent=extent,
                         outline=OWNER_COLORS.get(owner, "#636366"),
                         width=13, style="arc")
            start += extent
        label = f"{total / 1024:.1f} GB" if total >= 1024 else f"{total} MB"
        c.create_text(49, 43, text=label, fill=TEXT, font=(FONT, 11, "bold"))
        y = 14
        for owner, mem in sorted(by_owner.items(), key=lambda kv: -kv[1])[:4]:
            c.create_rectangle(102, y - 5, 112, y + 5,
                               fill=OWNER_COLORS.get(owner, "#636366"), outline="")
            c.create_text(118, y, anchor="w", fill=DIM, font=(FONT, 9),
                          text=f"{owner} {mem} MB")
            y += 19

    def _selected(self):
        sel = self.tree.selection()
        if not sel:
            return None
        pid = int(sel[0])
        return next((r for r in self.rows if r["pid"] == pid), None)

    def _detail(self):
        r = self._selected()
        if not r:
            return
        hist = self.history.get(r["pid"], [])
        trend = ""
        self._draw_spark(r, hist)
        self.detail.config(
            fg=TEXT,
            text=(f":{r['port']} · {r['name']} (PID {r['pid']}) · 归属 {r['owner']}"
                  f" · CPU {r.get('cpu', 0)}% · 内存 {r.get('mem') or '—'} MB"
                  f" · 监听 {r.get('addr', '127.0.0.1')}\n"
                  f"证据: {r['evidence']}\n命令: {r.get('cmd') or '—'}"))

    def _draw_spark(self, r, hist):
        c = self.spark
        c.delete("all")
        w = max(c.winfo_width(), 400)
        c.create_text(16, 14, anchor="w", fill=DIM, font=(FONT, 9),
                      text=f"CPU 走势 · :{r['port']}")
        if len(hist) < 2:
            c.create_text(16, 36, anchor="w", fill=DIM, font=(FONT, 9),
                          text="采样中…")
            return
        color = OWNER_COLORS.get(r["owner"], "#0a84ff")
        top, bottom = 24, 48
        peak = max(10, max(hist))
        pts = []
        for i, v in enumerate(hist):
            x = 16 + i / (len(hist) - 1) * (w - 32)
            y = bottom - v / peak * (bottom - top)
            pts += [x, y]
        c.create_polygon(16, bottom, *pts, w - 16, bottom,
                         fill=color, stipple="gray25", outline="")
        c.create_line(*pts, fill=color, width=2, smooth=True)
        c.create_text(w - 16, 14, anchor="e", fill=color, font=(FONT, 9, "bold"),
                      text=f"{hist[-1]:g}%")

    def stop_selected(self):
        r = self._selected()
        if not r:
            messagebox.showinfo("LeasePort", "先选中一行")
            return
        if messagebox.askyesno("LeasePort", f"停止 :{r['port']} 的 {r['name']}？"):
            lh.cmd_kill(type("A", (), {
                "port": r["port"], "pid": None, "force": False,
                "dry_run": False, "orphaned": False})())
            self.refresh()

    def toggle_lock(self):
        r = self._selected()
        if not r:
            messagebox.showinfo("LeasePort", "先选中一行")
            return
        lh.set_lock(r["port"], not r.get("locked"))
        self.refresh()

    def relaunch(self):
        from tkinter import simpledialog
        data = lh._load(lh.RELAUNCH_FILE, {})
        if not data:
            messagebox.showinfo("LeasePort", "没有可重启的已停止服务")
            return
        ports = ", ".join(f":{p}" for p in sorted(data, key=int))
        port = simpledialog.askinteger(
            "重启服务", f"可重启: {ports}\n输入端口号:")
        if port:
            lh.cmd_relaunch(type("A", (), {"port": port})())
            self.refresh()

    def sweep(self):
        if messagebox.askyesno("LeasePort", "清理所有孤儿进程？"):
            lh.cmd_sweep(type("A", (), {})())
            self.refresh()


if __name__ == "__main__":
    App().mainloop()
