import argparse
import logging
import os
import queue
import shutil
import subprocess
import sys
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

import client
from client import Client, display
from common import CATEGORIES, LOCATIONS, ROLES, SERVER_TCP_PORT, SERVER_UDP_PORT, SEVERITY, STATUSES

SEV_COLORS = {"CRITICAL": "#dc3c3d", "WARNING": "#fbb315", "INFO": "#3b7dd8"}


class GuiClient(Client):
    # Normal client that also remembers the incidents it published.
    def __init__(self, args):
        super().__init__(args)
        self.my_incidents = []

    # Sends a request like the normal client and notes newly created incidents.
    def request(self, cmd, *fields):
        reply = super().request(cmd, *fields)
        if reply and reply[0] == "ALERT_ACCEPTED" and len(reply) > 2:
            self.my_incidents.append(reply[2])
        return reply


class QueueLog(logging.Handler):
    # Sends client log lines to the window.
    def __init__(self, box):
        super().__init__()
        self.box = box
        self.setFormatter(logging.Formatter("%(asctime)s  %(message)s", "%H:%M:%S"))

    # Queues one log line.
    def emit(self, record):
        self.box.put(self.format(record))


class App:
    # Builds the window.
    def __init__(self, root, opts):
        self.root = root
        self.opts = opts
        self.client = None
        self.logs = queue.Queue()
        self.known = {}
        root.title("CENRS Client")
        root.geometry("1040x720")
        root.minsize(860, 560)
        style = ttk.Style()
        if "clam" in style.theme_names():
            style.theme_use("clam")
        style.configure("Treeview", rowheight=24)
        self.build_join()
        self.banner = tk.Label(root, text="", fg="white", font=("Segoe UI", 11, "bold"), anchor="w", padx=10)
        self.tabs = ttk.Notebook(root)
        self.tabs.pack(fill="both", expand=True, padx=8, pady=(0, 8))
        self.build_alerts_tab()
        self.build_publish_tab()
        self.build_log_tab()
        self.set_connected(False)
        root.protocol("WM_DELETE_WINDOW", self.quit)
        root.after(300, self.refresh)

    # Top bar: server address, name, role, password, options and the Join button.
    def build_join(self):
        f = ttk.LabelFrame(self.root, text="Connection", padding=8)
        f.pack(fill="x", padx=8, pady=8)
        self.server = tk.StringVar(value=self.opts.server)
        self.name = tk.StringVar(value=self.opts.name or "")
        self.role = tk.StringVar(value=(self.opts.role or "SUBSCRIBER").upper())
        self.password = tk.StringVar(value=self.opts.password or "")
        self.tls = tk.BooleanVar(value=self.opts.tls)
        self.compress = tk.BooleanVar(value=self.opts.compress)
        self.share = tk.BooleanVar(value=self.opts.share)
        row = [("Server IP", ttk.Entry(f, textvariable=self.server, width=15)),
               ("Name", ttk.Entry(f, textvariable=self.name, width=16)),
               ("Role", ttk.Combobox(f, textvariable=self.role, values=ROLES, state="readonly", width=12)),
               ("Password (optional)", ttk.Entry(f, textvariable=self.password, show="*", width=14))]
        self.join_inputs = []
        for i, (label, widget) in enumerate(row):
            ttk.Label(f, text=label).grid(row=0, column=i, sticky="w", padx=4)
            widget.grid(row=1, column=i, sticky="w", padx=4)
            self.join_inputs.append(widget)
        opts = ttk.Frame(f)
        opts.grid(row=2, column=0, columnspan=4, sticky="w", pady=(6, 0))
        for text, var in (("TLS", self.tls), ("Compress", self.compress), ("Share downloads", self.share)):
            cb = ttk.Checkbutton(opts, text=text, variable=var)
            cb.pack(side="left", padx=3)
            self.join_inputs.append(cb)
        self.join_btn = ttk.Button(f, text="Join", command=self.join)
        self.join_btn.grid(row=1, column=4, padx=(12, 4))
        self.leave_btn = ttk.Button(f, text="Leave", command=self.leave)
        self.leave_btn.grid(row=1, column=5, padx=4)
        self.state_lbl = ttk.Label(f, text="Not connected", foreground="#5f5f5f")
        self.state_lbl.grid(row=2, column=4, columnspan=2, sticky="w", padx=(12, 4), pady=(6, 0))

    # Alerts tab: subscriptions, alert list, sync, download and safety status.
    def build_alerts_tab(self):
        tab = ttk.Frame(self.tabs, padding=8)
        self.tabs.add(tab, text="Alerts")
        sub = ttk.LabelFrame(tab, text="My subscriptions", padding=8)
        sub.pack(side="left", fill="y", padx=(0, 8))
        self.sub_loc = tk.StringVar(value="ALL")
        self.sub_cat = tk.StringVar(value="ALL")
        ttk.Label(sub, text="Location").pack(anchor="w")
        ttk.Combobox(sub, textvariable=self.sub_loc, values=LOCATIONS, state="readonly", width=14).pack(anchor="w")
        ttk.Label(sub, text="Category").pack(anchor="w", pady=(6, 0))
        ttk.Combobox(sub, textvariable=self.sub_cat, values=CATEGORIES, state="readonly", width=14).pack(anchor="w")
        self.sub_btn = ttk.Button(sub, text="Subscribe", command=lambda: self.run(self.client.cmd_subscribe, [self.sub_loc.get(), self.sub_cat.get()]))
        self.sub_btn.pack(fill="x", pady=(8, 2))
        self.unsub_btn = ttk.Button(sub, text="Unsubscribe", command=lambda: self.run(self.client.cmd_subscribe, [self.sub_loc.get(), self.sub_cat.get()], True))
        self.unsub_btn.pack(fill="x")
        self.sub_list = tk.Listbox(sub, height=10, width=18)
        self.sub_list.pack(fill="both", expand=True, pady=(8, 0))

        main = ttk.Frame(tab)
        main.pack(side="left", fill="both", expand=True)
        cols = ("id", "ver", "severity", "where", "title", "description", "status", "attachment")
        self.tree = ttk.Treeview(main, columns=cols, show="headings", selectmode="browse")
        widths = (70, 40, 80, 120, 150, 200, 70, 120)
        for c, w in zip(cols, widths):
            self.tree.heading(c, text=c.capitalize())
            self.tree.column(c, width=w, anchor="w")
        for sev, color in (("CRITICAL", "#c62828"), ("WARNING", "#9a6700"), ("INFO", "#1f5fb8")):
            self.tree.tag_configure(sev, foreground=color)
        self.tree.tag_configure("CLOSED", foreground="#8a8a8a")
        self.tree.pack(fill="both", expand=True)
        bar = ttk.Frame(main)
        bar.pack(fill="x", pady=(8, 0))
        self.sync_btn = ttk.Button(bar, text="Sync from server", command=lambda: self.run(self.client.cmd_sync, []))
        self.sync_btn.pack(side="left")
        self.dl_btn = ttk.Button(bar, text="Download attachment", command=self.download)
        self.dl_btn.pack(side="left", padx=6)
        ttk.Button(bar, text="Open downloads folder", command=self.open_downloads).pack(side="left")
        self.status = tk.StringVar(value="SAFE")
        self.status_btn = ttk.Button(bar, text="Report status", command=self.report_status)
        self.status_btn.pack(side="right")
        ttk.Combobox(bar, textvariable=self.status, values=STATUSES, state="readonly", width=11).pack(side="right", padx=6)

    # Publish tab: create incidents, then update or close your own.
    def build_publish_tab(self):
        tab = ttk.Frame(self.tabs, padding=12)
        self.tabs.add(tab, text="Publish")
        new = ttk.LabelFrame(tab, text="New incident", padding=10)
        new.pack(fill="x")
        self.p_cat, self.p_loc, self.p_sev = tk.StringVar(value="FIRE"), tk.StringVar(value="HALL"), tk.StringVar(value="CRITICAL")
        self.p_title, self.p_desc, self.p_file = tk.StringVar(), tk.StringVar(), tk.StringVar()
        fields = [("Category", ttk.Combobox(new, textvariable=self.p_cat, values=[c for c in CATEGORIES if c != "ALL"], state="readonly", width=14)),
                  ("Location", ttk.Combobox(new, textvariable=self.p_loc, values=LOCATIONS, state="readonly", width=14)),
                  ("Severity", ttk.Combobox(new, textvariable=self.p_sev, values=SEVERITY, state="readonly", width=14)),
                  ("Title", ttk.Entry(new, textvariable=self.p_title, width=50)),
                  ("Description", ttk.Entry(new, textvariable=self.p_desc, width=50))]
        for i, (label, widget) in enumerate(fields):
            ttk.Label(new, text=label).grid(row=i, column=0, sticky="w", pady=3)
            widget.grid(row=i, column=1, sticky="w", pady=3)
        ttk.Label(new, text="Attachment").grid(row=5, column=0, sticky="w", pady=3)
        af = ttk.Frame(new)
        af.grid(row=5, column=1, sticky="w")
        ttk.Entry(af, textvariable=self.p_file, width=38, state="readonly").pack(side="left")
        ttk.Button(af, text="Choose...", command=self.choose_file).pack(side="left", padx=4)
        ttk.Button(af, text="None", command=lambda: self.p_file.set("")).pack(side="left")
        self.pub_btn = ttk.Button(new, text="Publish", command=self.publish)
        self.pub_btn.grid(row=6, column=1, sticky="w", pady=(8, 0))

        mine = ttk.LabelFrame(tab, text="Update or close one of my incidents", padding=10)
        mine.pack(fill="x", pady=(12, 0))
        self.m_id, self.m_sev = tk.StringVar(), tk.StringVar(value="WARNING")
        self.m_title, self.m_desc, self.m_reason = tk.StringVar(), tk.StringVar(), tk.StringVar(value="Incident resolved")
        self.m_combo = ttk.Combobox(mine, textvariable=self.m_id, width=14, postcommand=lambda: self.m_combo.configure(values=self.client.my_incidents if self.client else []))
        rows = [("Incident ID", self.m_combo),
                ("New severity", ttk.Combobox(mine, textvariable=self.m_sev, values=SEVERITY, state="readonly", width=14)),
                ("New title", ttk.Entry(mine, textvariable=self.m_title, width=40)),
                ("New description", ttk.Entry(mine, textvariable=self.m_desc, width=40))]
        for i, (label, widget) in enumerate(rows):
            ttk.Label(mine, text=label).grid(row=i, column=0, sticky="w", pady=3)
            widget.grid(row=i, column=1, sticky="w", pady=3)
        self.upd_btn = ttk.Button(mine, text="Update", command=self.update)
        self.upd_btn.grid(row=4, column=1, sticky="w", pady=(6, 0))
        ttk.Label(mine, text="Close reason").grid(row=0, column=2, sticky="w", padx=(24, 4))
        ttk.Entry(mine, textvariable=self.m_reason, width=30).grid(row=1, column=2, sticky="w", padx=(24, 4))
        self.close_btn = ttk.Button(mine, text="Close incident", command=self.close)
        self.close_btn.grid(row=2, column=2, sticky="w", padx=(24, 4))

    # Log tab: every message sent and received.
    def build_log_tab(self):
        tab = ttk.Frame(self.tabs, padding=8)
        self.tabs.add(tab, text="Messages log")
        self.log_text = tk.Text(tab, wrap="none", font=("Consolas", 9), state="disabled")
        scroll = ttk.Scrollbar(tab, command=self.log_text.yview)
        self.log_text.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.log_text.pack(fill="both", expand=True)

    # Enables or disables buttons depending on whether we are connected.
    def set_connected(self, on):
        for w in self.join_inputs:
            w.configure(state="disabled" if on else ("readonly" if isinstance(w, ttk.Combobox) else "normal"))
        self.join_btn.configure(state="disabled" if on else "normal")
        for b in (self.leave_btn, self.sub_btn, self.unsub_btn, self.sync_btn, self.dl_btn, self.status_btn,
                  self.pub_btn, self.upd_btn, self.close_btn):
            b.configure(state="normal" if on else "disabled")

    # Runs a client command in the background so the window never freezes.
    def run(self, fn, *args, after=None):
        def work():
            try:
                fn(*args)
            except Exception as e:
                self.logs.put(f"Error: {e}")
            if after:
                self.root.after(0, after)
        threading.Thread(target=work, daemon=True).start()

    # Starts the client and registers with the server.
    def join(self):
        name = self.name.get().strip()
        if not name:
            messagebox.showwarning("CENRS", "Please enter a name.")
            return
        args = argparse.Namespace(server=self.server.get().strip() or "127.0.0.1", server_port=self.opts.server_port,
                                  server_tcp_port=self.opts.server_tcp_port, name=name, role=self.role.get(),
                                  password=self.password.get() or None, ip=self.opts.ip, udp_port=self.opts.udp_port,
                                  tcp_port=self.opts.tcp_port, loss=self.opts.loss, tls=self.tls.get(),
                                  compress=self.compress.get(), share=self.share.get(), retries=self.opts.retries)
        try:
            if self.client is None:
                self.client = GuiClient(args)
                self.client.log.addHandler(QueueLog(self.logs))
                threading.Thread(target=self.client.udp_loop, daemon=True).start()
                threading.Thread(target=self.client.tcp_loop, daemon=True).start()
        except OSError as e:
            messagebox.showerror("CENRS", f"Could not start: {e}")
            self.client = None
            return
        self.join_btn.configure(state="disabled")
        self.state_lbl.configure(text="Registering...")
        self.run(self.client.cmd_register, [name, self.role.get()] + ([self.password.get()] if self.password.get() else []),
                 after=self.after_join)

    # Shows whether registration worked.
    def after_join(self):
        if self.client.registered:
            self.set_connected(True)
            self.state_lbl.configure(text=f"Connected as {self.client.name} ({self.client.role})", foreground="#006c10")
        else:
            self.join_btn.configure(state="normal")
            self.state_lbl.configure(text="Registration failed, see the Messages log", foreground="#dc3c3d")
            self.tabs.select(2)

    # De-registers from the server.
    def leave(self):
        self.client.cmd_deregister([])
        self.set_connected(False)
        self.state_lbl.configure(text="Not connected", foreground="#5f5f5f")

    # Returns the alert selected in the list, or None.
    def selected(self):
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo("CENRS", "Select an alert in the list first.")
            return None
        return sel[0]

    # Downloads the selected alert's attachment.
    def download(self):
        inc = self.selected()
        if inc:
            att = self.known.get(inc, {}).get("attachment", "NONE")
            if att == "NONE":
                messagebox.showinfo("CENRS", "This alert has no attachment.")
                return
            self.run(self.client.cmd_download, [inc, client.decode_field(att)])
            self.tabs.select(2)

    # Opens this user's downloads folder.
    def open_downloads(self):
        path = client.DOWNLOAD_DIR / (self.client.name if self.client and self.client.name else "")
        path.mkdir(parents=True, exist_ok=True)
        if sys.platform == "win32":
            os.startfile(path)
        else:
            subprocess.Popen(["open" if sys.platform == "darwin" else "xdg-open", str(path)])

    # Reports SAFE, NEED_HELP or LEFT_AREA for the selected alert.
    def report_status(self):
        inc = self.selected()
        if inc:
            self.run(self.client.cmd_status, [inc, self.status.get()])

    # Picks a file to attach and copies it into attachments/ if needed.
    def choose_file(self):
        path = filedialog.askopenfilename(title="Choose attachment")
        if not path:
            return
        client.ATTACHMENT_DIR.mkdir(exist_ok=True)
        target = client.ATTACHMENT_DIR / os.path.basename(path)
        if os.path.abspath(path) != os.path.abspath(target):
            shutil.copy2(path, target)
        self.p_file.set(target.name)

    # Publishes a new incident.
    def publish(self):
        if not self.p_title.get().strip() or not self.p_desc.get().strip():
            messagebox.showwarning("CENRS", "Please enter a title and a description.")
            return
        args = [self.p_cat.get(), self.p_loc.get(), self.p_sev.get(), self.p_title.get().strip(), self.p_desc.get().strip()]
        if self.p_file.get():
            args.append(self.p_file.get())
        self.run(self.client.cmd_publish, args)

    # Updates one of my incidents.
    def update(self):
        if not self.m_id.get() or not self.m_title.get().strip() or not self.m_desc.get().strip():
            messagebox.showwarning("CENRS", "Choose an incident and enter the new title and description.")
            return
        self.run(self.client.cmd_update, [self.m_id.get(), self.m_sev.get(), self.m_title.get().strip(), self.m_desc.get().strip()])

    # Closes one of my incidents.
    def close(self):
        if not self.m_id.get() or not self.m_reason.get().strip():
            messagebox.showwarning("CENRS", "Choose an incident and enter a reason.")
            return
        self.run(self.client.cmd_close, [self.m_id.get(), self.m_reason.get().strip()])

    # Every 300 ms: shows new log lines, redraws alerts and flags new CRITICAL alerts.
    def refresh(self):
        lines = []
        while not self.logs.empty():
            lines.append(self.logs.get())
        if lines:
            self.log_text.configure(state="normal")
            self.log_text.insert("end", "\n".join(lines) + "\n")
            self.log_text.see("end")
            self.log_text.configure(state="disabled")
        if self.client:
            with self.client.alerts_lock:
                alerts = {k: dict(v) for k, v in self.client.alerts.items()}
            if alerts != self.known:
                self.show_new(alerts)
                self.known = alerts
                self.redraw()
            subs = [f"{l} / {c}" for l, c in sorted(self.client.subscriptions)]
            if list(self.sub_list.get(0, "end")) != subs:
                self.sub_list.delete(0, "end")
                for s in subs:
                    self.sub_list.insert("end", s)
        self.root.after(300, self.refresh)

    # Shows a colored banner for a new or changed alert.
    def show_new(self, alerts):
        for key, inc in alerts.items():
            old = self.known.get(key)
            if old == inc:
                continue
            if inc["status"] == "CLOSED":
                text, color = f"ALL CLEAR  {key}", "#0aac23"
            else:
                text = f"{inc['severity']} {'ALERT' if not old else 'UPDATE'}  {key}: {display(inc['title'])} ({inc['category']} at {inc['location']})"
                color = SEV_COLORS.get(inc["severity"], "#3b7dd8")
            self.banner.configure(text=text, bg=color, fg="#0b0b0b" if color == "#fbb315" else "white")
            self.banner.pack(fill="x", padx=8, pady=(0, 8), before=self.tabs)
            if inc["severity"] == "CRITICAL" and inc["status"] == "ACTIVE":
                self.root.bell()
                self.root.deiconify()
                self.root.lift()

    # Redraws the alert list.
    def redraw(self):
        sel = self.tree.selection()
        self.tree.delete(*self.tree.get_children())
        order = {"CRITICAL": 0, "WARNING": 1, "INFO": 2}
        for key, inc in sorted(self.known.items(), key=lambda kv: (kv[1]["status"] != "ACTIVE", order.get(kv[1]["severity"], 3), kv[0])):
            att = inc.get("attachment", "NONE")
            self.tree.insert("", "end", iid=key, tags=(inc["status"] if inc["status"] == "CLOSED" else inc["severity"],),
                             values=(key, inc["version"], inc["severity"], f"{inc['category']} / {inc['location']}",
                                     display(inc["title"]), display(inc["description"]), inc["status"],
                                     "-" if att == "NONE" else display(att)))
        if sel and self.tree.exists(sel[0]):
            self.tree.selection_set(sel[0])

    # De-registers and closes the window.
    def quit(self):
        if self.client:
            if self.client.registered:
                self.client.cmd_deregister([])
            self.client.udp.close()
            self.client.tcp.close()
        self.root.destroy()


# Reads options (same as client.py) and opens the window.
def main():
    p = argparse.ArgumentParser(description="CENRS client with a graphical interface")
    p.add_argument("--server", default="127.0.0.1")
    p.add_argument("--server-port", type=int, default=SERVER_UDP_PORT)
    p.add_argument("--server-tcp-port", type=int, default=SERVER_TCP_PORT)
    p.add_argument("--name")
    p.add_argument("--role")
    p.add_argument("--password")
    p.add_argument("--ip")
    p.add_argument("--udp-port", type=int, default=0, help="0 = pick a free port automatically")
    p.add_argument("--tcp-port", type=int, default=0, help="0 = pick a free port automatically")
    p.add_argument("--loss", type=float, default=0.0)
    p.add_argument("--tls", action="store_true")
    p.add_argument("--compress", action="store_true")
    p.add_argument("--share", action="store_true")
    p.add_argument("--retries", type=int, default=1)
    root = tk.Tk()
    App(root, p.parse_args())
    root.mainloop()


if __name__ == "__main__":
    main()
