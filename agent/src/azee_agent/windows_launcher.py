"""Visible, opt-in portable Windows endpoint launcher; no persistence/service."""
from __future__ import annotations

from contextlib import contextmanager
import json
import os
from pathlib import Path
import queue
import sys
import threading
from urllib.parse import urlsplit
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from .bundle import bundle_summary, read_bundle, validate_bundle
from .core import Agent, AgentError, connection_failure_message, enroll, local_ocr_status, private, reject_links, validate_server
from .cli import watch


@contextmanager
def launcher_lock(config):
    """Serialize launch/enrollment for this user's protected agent state."""
    folder = reject_links(config.parent)
    folder.mkdir(parents=True, exist_ok=True)
    private(folder, directory=True)
    path = reject_links(folder / "launcher.lock")
    stream = path.open("a+b")
    try:
        private(path)
        stream.seek(0)
        if os.name == "nt":
            import msvcrt
            try:
                msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
            except OSError:
                raise AgentError("Azee-DLP is already running for this Windows account") from None
        else:
            import fcntl
            try:
                fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                raise AgentError("Azee-DLP is already running for this account") from None
        yield
    finally:
        stream.close()


def endpoint_ocr_message():
    state = local_ocr_status()
    if state["status"] == "configured":
        return "Image OCR: enabled and configured on this Windows account. Model readiness is checked when inspecting a document."
    if state["status"] == "disabled":
        return "Image OCR: disabled on this Windows account. Use the agent + OCR download and its Start-Azee-DLP launcher under this account. Text-file monitoring can still run. Server OCR settings do not enable endpoint OCR."
    if state["status"] == "client_unavailable":
        return "Image OCR: this connector is missing the OCR client. Download the current Windows connector. Text-file monitoring can still run."
    return "Image OCR: local runtime or model paths are unavailable. Use the agent + OCR download and its Start-Azee-DLP launcher under this Windows account. Text-file monitoring can still run. Server OCR settings do not enable endpoint OCR."


def wizard(payload, config, install_mode=False):
    existing = Agent(config) if config.exists() else None
    if existing and validate_server(payload["server_url"]) != existing.config["server"]:
        raise AgentError("This account is already enrolled with another server; the existing configuration was preserved")
    if not existing:
        validate_bundle(payload)
    roots = list(existing.config["roots"]) if existing else []
    result = []
    work = queue.Queue()
    busy = False
    window = tk.Tk()
    window.title("Azee-DLP | Authorized endpoint connection")
    window.geometry("730x580")
    window.minsize(650, 560)
    container = ttk.Frame(window)
    container.pack(fill="both", expand=True)
    canvas = tk.Canvas(container, highlightthickness=0)
    scrollbar = ttk.Scrollbar(container, orient="vertical", command=canvas.yview)
    canvas.configure(yscrollcommand=scrollbar.set)
    scrollbar.pack(side="right", fill="y")
    canvas.pack(side="left", fill="both", expand=True)
    frame = ttk.Frame(canvas, padding=24)
    content = canvas.create_window((0, 0), window=frame, anchor="nw")
    frame.bind("<Configure>", lambda event: canvas.configure(scrollregion=canvas.bbox("all")))
    canvas.bind("<Configure>", lambda event: canvas.itemconfigure(content, width=event.width))
    ttk.Label(frame, text="Connect your authorized endpoint", font=("Segoe UI", 19, "bold")).pack(anchor="w")
    ttk.Label(frame, text="Azee-DLP · Visible folder monitoring", font=("Segoe UI", 11)).pack(anchor="w", pady=(5, 16))
    ttk.Label(frame, text="Server: " + payload["server_url"], wraplength=650).pack(anchor="w")
    if urlsplit(payload["server_url"]).hostname in {"localhost", "127.0.0.1", "::1"}:
        ttk.Label(frame, text="Local-computer download: a loopback address cannot connect to a server on another computer. Ask for a new download using the server's reachable HTTPS address.", wraplength=650).pack(anchor="w", pady=4)
    identity = str(existing.config["endpoint_id"]) if existing else payload["name"]
    ttk.Label(frame, text=("Enrolled endpoint ID: " if existing else "Endpoint: ") + identity, wraplength=650).pack(anchor="w", pady=4)
    ttk.Label(frame, text=("This account is already enrolled. Review its authorized folders below." if existing else
              "Single-use enrollment expires: " + payload["expires_at"]), wraplength=650).pack(anchor="w", pady=(0, 14))
    ttk.Label(frame, text=endpoint_ocr_message(), wraplength=650, justify="left").pack(anchor="w", pady=(0, 14))
    ttk.Label(frame, text="Authorized folders", font=("Segoe UI", 11, "bold")).pack(anchor="w")
    listing = tk.Listbox(frame, height=6, selectmode=tk.SINGLE)
    listing.pack(fill="x", pady=6)
    for root in roots:
        listing.insert(tk.END, root)
    controls = ttk.Frame(frame)
    controls.pack(fill="x")

    def add_folder():
        chosen = filedialog.askdirectory(parent=window, title="Choose a folder you authorize Azee-DLP to monitor", mustexist=True)
        if chosen:
            try:
                candidate = reject_links(Path(chosen))
                if not candidate.is_dir():
                    raise AgentError("Choose an existing directory")
                value = str(candidate)
                if value not in roots:
                    roots.append(value)
                    listing.insert(tk.END, value)
            except (AgentError, OSError):
                messagebox.showerror("Folder unavailable", "Use an existing folder without symbolic links or reparse points.", parent=window)

    def remove_folder():
        selected = listing.curselection()
        if selected:
            roots.pop(selected[0])
            listing.delete(selected[0])

    add = ttk.Button(controls, text="Add folder…", command=add_folder)
    add.pack(side="left")
    remove = ttk.Button(controls, text="Remove selected", command=remove_folder)
    remove.pack(side="left", padx=8)
    if existing:
        add.configure(state="disabled")
        remove.configure(state="disabled")
    ttk.Label(frame, text="Only changes in these folders are inspected. Extracted content is sent to the displayed server for policy evaluation; file metadata and protected investigation evidence may be stored.\n\nThis watcher observes file activity. It does not block arbitrary USB, browser, clipboard, or other application transfers. No screen, camera, or microphone capture.", wraplength=650, justify="left").pack(anchor="w", pady=16)
    consent = tk.BooleanVar(value=False)
    consent_check = ttk.Checkbutton(frame, text="I am authorized to monitor these folders and send their security events to this server.", variable=consent)
    consent_check.pack(anchor="w")
    managed = tk.BooleanVar(value=True if install_mode else existing.device_management_enabled() if existing else False)
    service_package = bool(payload.get("service_sha256"))
    ttk.Checkbutton(frame, text="Allow organization-managed device inventory and USB/WPD restrictions (administrator approval).", variable=managed).pack(anchor="w", pady=8)
    explanation = "Setup installs an automatic Windows device-control service with one administrator approval. Dashboard restrictions affect all users. OCR and folder monitoring remain in this user process. Closing this window does not remove machine restrictions." if service_package else "A separate visible device-control window requests Windows administrator approval. Dashboard settings apply to all users. Keep it open for automatic updates; it stops when this agent closes. Existing restrictions remain until restored."
    ttk.Label(frame, text=explanation, wraplength=650).pack(anchor="w")
    status = tk.StringVar(value="Monitoring remains off until you explicitly start it.")
    ttk.Label(frame, textvariable=status, wraplength=650).pack(anchor="w", pady=12)

    def connect():
        nonlocal busy
        if not consent.get() or not roots:
            messagebox.showwarning("Authorization required", "Choose at least one folder and confirm your authorization before starting.", parent=window)
            return
        busy = True
        start.configure(state="disabled")
        add.configure(state="disabled")
        remove.configure(state="disabled")
        consent_check.configure(state="disabled")
        status.set("Connecting securely… Monitoring is still off.")
        selected_roots = tuple(roots)
        manage_devices = managed.get()

        def perform():
            try:
                if existing:
                    agent = existing
                    approved_ca = payload.get("ca_certificate", existing.config.get("ca_certificate"))
                    agent.refresh_connection(approved_ca)
                else:
                    validate_bundle(payload)
                    enroll(config, payload["server_url"], payload["token"], list(selected_roots), payload["name"], ca_certificate=payload.get("ca_certificate"))
                    agent = Agent(config)
                agent.set_device_management(manage_devices)
                agent.start_device_controls = manage_devices
                work.put((agent, None))
            except (AgentError, OSError, ValueError, KeyError) as exc:
                # Never expose tokens, remote content, or a traceback in the UI.
                work.put((None, connection_failure_message(exc, payload["server_url"])))

        threading.Thread(target=perform, daemon=True).start()

    start = ttk.Button(frame, text="Start monitoring" if existing else "Connect and start monitoring", command=connect)
    start.pack(anchor="e")

    def poll():
        nonlocal busy
        try:
            agent, error = work.get_nowait()
        except queue.Empty:
            window.after(100, poll)
            return
        busy = False
        if error:
            status.set(error)
            # A partially completed enrollment is safely resumed by reopening.
            start.configure(text="Close and retry by reopening", command=window.destroy, state="normal")
        else:
            result.append(agent)
            window.destroy()

    def close():
        if busy:
            messagebox.showinfo("Connection in progress", "Wait for the connection result before closing. Monitoring has not started.", parent=window)
        else:
            window.destroy()

    window.protocol("WM_DELETE_WINDOW", close)
    window.after(100, poll)
    window.mainloop()
    return result[0] if result else None


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    executable = Path(sys.executable if getattr(sys, "frozen", False) else sys.argv[0])
    try:
        if args == ["--uninstall-device-service"]:
            choice = messagebox.askyesnocancel("Uninstall Azee-DLP device controls", "Remove Azee-owned USB/WPD restrictions before uninstalling?\n\nYes: restore Azee-owned settings and uninstall.\nNo: keep restrictions and uninstall.\nCancel: leave installation unchanged.")
            if choice is not None:
                from .service_install import elevate
                elevate(["--remove-device-service", "restore" if choice else "keep"])
            return 0
        if len(args) == 2 and args[0] in {"--install-device-service", "--remove-device-service"}:
            from .service_install import install, uninstall
            if args[0] == "--install-device-service":
                payload = read_bundle(executable, allow_expired=True)
                result = install(Path(args[1]), payload, executable)
            else:
                if args[1] not in {"restore", "keep"}:
                    raise AgentError("Choose restore or keep when removing the service")
                result = uninstall(args[1] == "restore")
            print(json.dumps(result))
            messagebox.showinfo("Azee-DLP device controls", "Device-control service installed and started." if args[0] == "--install-device-service" else "Device-control service removed. Per-user OCR and agent files were preserved.")
            return 0
        if args == ["--bundle-check"]:
            print(json.dumps(bundle_summary(read_bundle(executable)), ensure_ascii=True))
            return 0
        if args and args[0] in {'mail-filter', 'managed-text', 'm365-scan'}:
            if args[0] == 'mail-filter':
                from .mail_filter import main as adapter_main
            elif args[0] == 'managed-text':
                from .managed_actions import main as adapter_main
            else:
                from .cloud_scan import main as adapter_main
            return adapter_main(args[1:])
        command_index = 0
        if args and args[0] == "--config":
            command_index = 2
        elif args and args[0].startswith("--config="):
            command_index = 1
        if (args and args[0] in {"device-inventory", "device-control", "labels", "inspect-buffer"}) or (
            len(args) > command_index and args[command_index] in {"controlled-copy", "heartbeat", "flush"}
        ):
            from .cli import main as cli_main
            return cli_main(args)
        if len(args) == 3 and args[0] == "--device-policy-worker":
            from .device_worker import run
            payload = read_bundle(executable, allow_expired=True)
            return run(Path(args[1]), payload, int(args[2]))
        install_mode = args == ["--setup"]
        if args and not install_mode:
            raise AgentError("Launch without arguments, or use --bundle-check, controlled-copy, heartbeat or flush")
        payload = read_bundle(executable, allow_expired=True)
        config = Path.home() / ".azee-dlp" / "agent.json"
        with launcher_lock(config):
            agent = wizard(payload, config, install_mode=install_mode)
            if agent:
                if getattr(agent, "start_device_controls", False):
                    try:
                        if payload.get("service_sha256"):
                            if install_mode:
                                from .service_install import elevate
                                elevate(["--install-device-service", str(config)])
                        else:
                            from .device_worker import launch
                            launch(config)
                    except AgentError as error:
                        messagebox.showwarning("Device controls pending", str(error))
                print("Azee-DLP: authorized monitoring only. Keep this console visible; Ctrl+C stops monitoring.", flush=True)
                watch(agent)
        return 0
    except (AgentError, OSError, ValueError, KeyError) as exc:
        error = str(exc) if isinstance(exc, AgentError) else "Configuration or file access failed; monitoring did not start"
        print("Azee-DLP: " + error, file=sys.stderr)
        if not args or args[0] in {"--setup", "--install-device-service", "--remove-device-service", "--uninstall-device-service"}:
            root = tk.Tk()
            root.withdraw()
            messagebox.showerror("Azee-DLP could not start", error, parent=root)
            root.destroy()
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
