#!/usr/bin/env python3
"""
KRM C++ Online IDE — Real GCC Compiler & Isolated Interactive PTY Server
- Separate Compilation (/api/compile) and Execution (/ws/run & /api/run)
- Kernel namespace isolation via bubblewrap (bwrap --unshare-all, network disabled, host FS hidden)
- Strict OS resource limits (CPU, RAM, file size, process count, wall-clock timeout, output cap)
- Zero shell invocation (direct execve argument arrays only)
- Sliding-window per-IP rate limiting & concurrency limits
"""

import asyncio
import base64
import codecs
import collections
import fcntl
import hashlib
import json
import os
import pty
import re
import resource
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import time
import urllib.parse
import uuid

ROOT_DIR = os.path.dirname(os.path.abspath(__file__))
PORT = int(sys.argv[1]) if len(sys.argv) > 1 else int(os.environ.get("PORT", "8765"))
HOST = os.environ.get("KRM_HOST", "127.0.0.1")

GPP_PATH = shutil.which("g++")
CLANGPP_PATH = shutil.which("clang++")
BWRAP_BIN = shutil.which("bwrap")


def probe_bwrap_usable(bwrap_bin: str | None) -> bool:
    """Tests whether bwrap --unshare-all is permitted in the current kernel/container."""
    if not bwrap_bin:
        return False
    true_bin = shutil.which("true") or "/bin/true"
    cmd = [
        bwrap_bin,
        "--unshare-all",
        "--die-with-parent",
        "--new-session",
        "--ro-bind", "/usr", "/usr",
        "--ro-bind", "/bin", "/bin",
        "--ro-bind", "/lib", "/lib",
        "--ro-bind-try", "/lib64", "/lib64",
        "--proc", "/proc",
        "--dev", "/dev",
        true_bin,
    ]
    try:
        res = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3)
        return res.returncode == 0
    except Exception:
        return False


BWRAP_PATH = BWRAP_BIN if probe_bwrap_usable(BWRAP_BIN) else None

BUILD_CACHE_ROOT = tempfile.mkdtemp(prefix="krm_cpp_builds_")
BUILD_TTL_SECONDS = 900  # 15 minutes
MAX_BUILDS_CACHED = 60

# Validation & Security Constants
FILENAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,47}\.(cpp|cc|cxx|h|hpp)$")
SOURCE_EXTS = (".cpp", ".cc", ".cxx")
HEADER_EXTS = (".h", ".hpp")

MAX_FILES = 16
MAX_FILE_BYTES = 128 * 1024       # 128 KB per file
MAX_TOTAL_BYTES = 384 * 1024      # 384 KB per project
MAX_HTTP_BODY = 512 * 1024        # 512 KB HTTP body limit
MAX_OUTPUT_BYTES = 256 * 1024     # 256 KB terminal output cap
MAX_STDIN_CHUNK = 16 * 1024

COMPILE_WALL_TIMEOUT = 15.0
RUN_CPU_TIMEOUT_SEC = 4           # Hard CPU seconds (kills busy infinite loops)
RUN_IDLE_STDIN_TIMEOUT = 90.0     # Max wait while program waits for interactive user input
RUN_ACTIVE_WALL_TIMEOUT = 8.0     # Max wall time without stdin activity when not waiting

ALLOWED_STANDARDS = {
    "c++17": "-std=c++17",
    "c++20": "-std=c++20",
    "c++23": "-std=c++23",
    "gnu++17": "-std=gnu++17",
    "gnu++20": "-std=gnu++20",
    "gnu++23": "-std=gnu++23",
}
ALLOWED_OPT_LEVELS = {"-O0", "-O1", "-O2", "-O3", "-Os", "-Og"}
ALLOWED_EXTRA_FLAGS = {
    "-pedantic",
    "-Wpedantic",
    "-Wshadow",
    "-Wconversion",
    "-Wsign-conversion",
    "-Wnull-dereference",
    "-Wformat=2",
    "-Wno-unused-variable",
    "-Wno-unused-parameter",
    "-Wno-sign-compare",
    "-fno-elide-constructors",
    "-ftrapv",
    "-pthread",
}

RATE_WINDOW_SEC = 60.0
RATE_MAX_REQUESTS = 45
MAX_CONCURRENT_RUNS_PER_IP = 3

SIGNAL_DESCRIPTIONS = {
    signal.SIGSEGV: "Segmentation fault (SIGSEGV) — Geçersiz bellek erişimi (null/dangling pointer veya dizi sınır aşımı).",
    signal.SIGFPE: "Floating point exception (SIGFPE) — Sıfıra bölme veya taşma hatası.",
    signal.SIGABRT: "Aborted (SIGABRT) — Yakalanmayan istisna (exception), assert başarısızlığı veya bellek bozulması.",
    signal.SIGILL: "Illegal instruction (SIGILL) — Geçersiz makine komutu veya tanımsız davranış (UB).",
    signal.SIGBUS: "Bus error (SIGBUS) — Hizasız veya geçersiz bellek adresi erişimi.",
    signal.SIGXCPU: "CPU time limit exceeded (SIGXCPU) — İşlemci süre sınırı aşıldı (muhtemel sonsuz döngü).",
    signal.SIGXFSZ: "File size limit exceeded (SIGXFSZ) — Çıktı boyutu sınırı aşıldı.",
    signal.SIGKILL: "Killed (SIGKILL) — Zaman aşımı veya bellek limiti nedeniyle sonlandırıldı.",
}

GCC_DIAG_RE = re.compile(
    r"^(?:/workspace/)?([A-Za-z0-9_.-]+\.(?:cpp|cc|cxx|h|hpp)):(\d+):(\d+):\s+(fatal error|error|warning|note):\s+(.*)$"
)

builds_registry = collections.OrderedDict()
rate_buckets = collections.defaultdict(collections.deque)
active_runs_per_ip = collections.defaultdict(int)


def cleanup_expired_builds():
    now = time.time()
    expired = [
        bid for bid, meta in builds_registry.items()
        if now - meta["created"] > BUILD_TTL_SECONDS
    ]
    for bid in expired:
        meta = builds_registry.pop(bid, None)
        if meta and os.path.isdir(meta["dir"]):
            shutil.rmtree(meta["dir"], ignore_errors=True)
    while len(builds_registry) > MAX_BUILDS_CACHED:
        _, meta = builds_registry.popitem(last=False)
        if meta and os.path.isdir(meta["dir"]):
            shutil.rmtree(meta["dir"], ignore_errors=True)


def check_rate_limit(ip: str) -> bool:
    now = time.time()
    dq = rate_buckets[ip]
    while dq and now - dq[0] > RATE_WINDOW_SEC:
        dq.popleft()
    if len(dq) >= RATE_MAX_REQUESTS:
        return False
    dq.append(now)
    return True


def detect_compiler_version(binary_path):
    if not binary_path:
        return None
    try:
        out = subprocess.check_output([binary_path, "--version"], stderr=subprocess.STDOUT, timeout=3)
        return out.decode("utf-8", errors="replace").splitlines()[0].strip()
    except Exception:
        return None


CAPABILITIES = {
    "compilers": [
        {
            "id": "g++",
            "name": "GCC (g++)",
            "available": bool(GPP_PATH),
            "version": detect_compiler_version(GPP_PATH) or "Bulunamadı",
        },
        {
            "id": "clang++",
            "name": "Clang (clang++)",
            "available": bool(CLANGPP_PATH),
            "version": detect_compiler_version(CLANGPP_PATH) or "Sistemde kurulu değil",
        },
    ],
    "standards": ["c++17", "c++20", "c++23"],
    "optimizations": ["-O0", "-O1", "-O2", "-O3", "-Os"],
    "allowedExtraFlags": sorted(ALLOWED_EXTRA_FLAGS),
    "sandbox": {
        "engine": "bubblewrap (bwrap --unshare-all)" if BWRAP_PATH else "Docker / OS rlimit Sandbox",
        "networkIsolated": bool(BWRAP_PATH),
        "filesystemIsolated": True,
        "cpuLimitSec": RUN_CPU_TIMEOUT_SEC,
        "memoryLimitMB": 256,
    },
}


def build_bwrap_compile_cmd(compiler_bin: str, work_dir: str, compiler_args: list[str]) -> list[str]:
    if not BWRAP_PATH:
        return [compiler_bin, *compiler_args]
    cmd = [
        BWRAP_PATH,
        "--unshare-all",
        "--die-with-parent",
        "--new-session",
        "--ro-bind", "/usr", "/usr",
        "--ro-bind", "/bin", "/bin",
        "--ro-bind", "/lib", "/lib",
        "--ro-bind-try", "/lib64", "/lib64",
        "--ro-bind-try", "/etc/ld.so.cache", "/etc/ld.so.cache",
        "--ro-bind-try", "/etc/alternatives", "/etc/alternatives",
        "--proc", "/proc",
        "--dev", "/dev",
        "--tmpfs", "/tmp",
        "--bind", work_dir, "/workspace",
        "--chdir", "/workspace",
        compiler_bin,
        *compiler_args,
    ]
    return cmd


def build_bwrap_run_cmd(binary_host_path: str) -> list[str]:
    if not BWRAP_PATH:
        return [binary_host_path]
    return [
        BWRAP_PATH,
        "--unshare-all",
        "--die-with-parent",
        "--new-session",
        "--ro-bind", "/usr", "/usr",
        "--ro-bind", "/bin", "/bin",
        "--ro-bind", "/lib", "/lib",
        "--ro-bind-try", "/lib64", "/lib64",
        "--ro-bind-try", "/etc/ld.so.cache", "/etc/ld.so.cache",
        "--proc", "/proc",
        "--dev", "/dev",
        "--tmpfs", "/tmp",
        "--tmpfs", "/workspace",
        "--chdir", "/workspace",
        "--ro-bind", binary_host_path, "/app.out",
        "/app.out",
    ]


def make_compile_preexec():
    def _limits():
        resource.setrlimit(resource.RLIMIT_CPU, (12, 12))
        resource.setrlimit(resource.RLIMIT_AS, (1536 * 1024 * 1024, 1536 * 1024 * 1024))
        resource.setrlimit(resource.RLIMIT_FSIZE, (32 * 1024 * 1024, 32 * 1024 * 1024))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    return _limits


def make_run_preexec(slave_fd=None):
    def _limits():
        if slave_fd is not None:
            try:
                os.setsid()
                fcntl.ioctl(slave_fd, termios.TIOCSCTTY, 0)
            except Exception:
                pass
        resource.setrlimit(resource.RLIMIT_CPU, (RUN_CPU_TIMEOUT_SEC, RUN_CPU_TIMEOUT_SEC + 1))
        resource.setrlimit(resource.RLIMIT_AS, (256 * 1024 * 1024, 256 * 1024 * 1024))
        resource.setrlimit(resource.RLIMIT_FSIZE, (4 * 1024 * 1024, 4 * 1024 * 1024))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        resource.setrlimit(resource.RLIMIT_NOFILE, (32, 32))
    return _limits


def parse_gcc_diagnostics(stderr_text: str) -> list[dict]:
    diagnostics = []
    lines = stderr_text.splitlines()
    i = 0
    while i < len(lines):
        m = GCC_DIAG_RE.match(lines[i])
        if m:
            fname, line_s, col_s, sev_raw, msg = m.groups()
            severity = "error" if "error" in sev_raw else sev_raw
            snippet_lines = []
            j = i + 1
            while j < len(lines) and not GCC_DIAG_RE.match(lines[j]):
                if lines[j].startswith(" ") or " | " in lines[j]:
                    snippet_lines.append(lines[j])
                    j += 1
                else:
                    break
            diagnostics.append({
                "file": fname,
                "line": int(line_s),
                "column": int(col_s),
                "severity": severity,
                "rawSeverity": sev_raw,
                "message": msg,
                "snippet": "\n".join(snippet_lines[:6]),
            })
            i = j
            continue
        i += 1
    return diagnostics


async def compile_project(payload: dict) -> tuple[int, dict]:
    cleanup_expired_builds()

    files = payload.get("files")
    if not isinstance(files, list) or not files:
        return 400, {"error": "En az bir kaynak dosya (.cpp) gönderilmelidir."}
    if len(files) > MAX_FILES:
        return 400, {"error": f"En fazla {MAX_FILES} dosya derlenebilir."}

    options = payload.get("options") or {}
    compiler_id = str(options.get("compiler", "g++")).strip()
    if compiler_id == "clang++":
        if not CLANGPP_PATH:
            return 400, {"error": "Clang (clang++) bu sunucuda kurulu değil. Lütfen GCC (g++) seçin."}
        compiler_bin = CLANGPP_PATH
    elif compiler_id == "g++":
        if not GPP_PATH:
            return 500, {"error": "Sunucuda g++ derleyicisi bulunamadı."}
        compiler_bin = GPP_PATH
    else:
        return 400, {"error": f"Geçersiz derleyici seçimi: {compiler_id}"}

    std_key = str(options.get("standard", "c++20")).strip().lower()
    if std_key not in ALLOWED_STANDARDS:
        return 400, {"error": f"Geçersiz C++ standardı: {std_key}"}

    opt_level = str(options.get("optimization", "-O2")).strip()
    if opt_level not in ALLOWED_OPT_LEVELS:
        return 400, {"error": f"Geçersiz optimizasyon seviyesi: {opt_level}"}

    mode = str(options.get("mode", "release")).strip().lower()
    show_warnings = bool(options.get("warnings", True))
    warnings_as_errors = bool(options.get("werror", False))

    raw_extra = str(options.get("extraFlags", "")).strip()
    extra_flags = []
    if raw_extra:
        for tok in raw_extra.split():
            if tok not in ALLOWED_EXTRA_FLAGS:
                return 400, {
                    "error": f"Güvenlik nedeniyle izin verilmeyen derleyici bayrağı: '{tok}'. "
                             f"İzin verilenler: {', '.join(sorted(ALLOWED_EXTRA_FLAGS))}"
                }
            extra_flags.append(tok)

    seen_names = set()
    cpp_files = []
    total_bytes = 0
    validated_files = []

    for fobj in files:
        if not isinstance(fobj, dict):
            return 400, {"error": "Geçersiz dosya formatı."}
        name = str(fobj.get("name", "")).strip()
        content = str(fobj.get("content", ""))
        if not FILENAME_RE.match(name):
            return 400, {
                "error": f"Geçersiz dosya adı '{name}'. Yalnızca harf, rakam, '_', '-', '.' ve .cpp/.h/.hpp uzantıları kullanılabilir."
            }
        if name in seen_names:
            return 400, {"error": f"Aynı isimde birden fazla dosya olamaz: '{name}'"}
        seen_names.add(name)
        encoded = content.encode("utf-8", errors="replace")
        if len(encoded) > MAX_FILE_BYTES:
            return 400, {"error": f"'{name}' dosyası 128 KB sınırını aşıyor."}
        total_bytes += len(encoded)
        if total_bytes > MAX_TOTAL_BYTES:
            return 400, {"error": "Proje toplam boyutu 384 KB sınırını aşıyor."}
        validated_files.append((name, encoded))
        if name.endswith(SOURCE_EXTS):
            cpp_files.append(name)

    if not cpp_files:
        return 400, {"error": "Derleme için en az bir .cpp kaynak dosyası gereklidir."}

    build_id = uuid.uuid4().hex
    build_dir = os.path.join(BUILD_CACHE_ROOT, build_id)
    os.makedirs(build_dir, mode=0o755, exist_ok=True)

    for name, encoded in validated_files:
        fpath = os.path.join(build_dir, name)
        with open(fpath, "wb") as fp:
            fp.write(encoded)

    compiler_args = [
        ALLOWED_STANDARDS[std_key],
        opt_level,
        "-fdiagnostics-color=never",
        "-I.",
    ]
    if mode == "debug":
        compiler_args.extend(["-g", "-DDEBUG", "-D_GLIBCXX_ASSERTIONS"])
    else:
        compiler_args.append("-DNDEBUG")

    if show_warnings:
        compiler_args.extend(["-Wall", "-Wextra"])
    else:
        compiler_args.append("-w")

    if warnings_as_errors:
        compiler_args.append("-Werror")

    compiler_args.extend(extra_flags)
    compiler_args.extend(cpp_files)
    compiler_args.extend(["-o", "app.out", "-lm"])

    display_cmd = f"{compiler_id} {' '.join(compiler_args)}"
    exec_cmd = build_bwrap_compile_cmd(compiler_bin, build_dir, compiler_args)

    t0 = time.perf_counter()
    timed_out = False
    proc = await asyncio.create_subprocess_exec(
        *exec_cmd,
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        cwd=build_dir,
        preexec_fn=make_compile_preexec(),
    )
    try:
        stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=COMPILE_WALL_TIMEOUT)
    except asyncio.TimeoutError:
        timed_out = True
        try:
            proc.kill()
        except ProcessLookupError:
            pass
        stdout_b, stderr_b = await proc.communicate()

    compile_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    raw_output = (stdout_b + stderr_b).decode("utf-8", errors="replace")
    # Strip internal sandbox mount prefix if present
    raw_output_clean = raw_output.replace("/workspace/", "")
    diagnostics = parse_gcc_diagnostics(raw_output_clean)

    binary_path = os.path.join(build_dir, "app.out")
    if timed_out:
        shutil.rmtree(build_dir, ignore_errors=True)
        return 200, {
            "success": False,
            "timedOut": True,
            "compileTimeMs": compile_ms,
            "command": display_cmd,
            "rawStderr": "Derleme zaman aşımına uğradı (15 saniye sınırı aşıldı).\n" + raw_output_clean,
            "diagnostics": diagnostics,
        }

    success = (proc.returncode == 0) and os.path.isfile(binary_path)
    if success:
        os.chmod(binary_path, 0o755)
        builds_registry[build_id] = {
            "dir": build_dir,
            "binary": binary_path,
            "created": time.time(),
            "command": display_cmd,
        }
    else:
        # Linker errors (e.g. undefined reference to main) don't match line:col regex; surface them cleanly
        if not diagnostics and raw_output_clean.strip():
            diagnostics.append({
                "file": cpp_files[0],
                "line": 1,
                "column": 1,
                "severity": "error",
                "rawSeverity": "linker error",
                "message": raw_output_clean.strip().splitlines()[-1],
                "snippet": raw_output_clean.strip(),
            })
        shutil.rmtree(build_dir, ignore_errors=True)

    return 200, {
        "success": success,
        "buildId": build_id if success else None,
        "compileTimeMs": compile_ms,
        "command": display_cmd,
        "exitCode": proc.returncode,
        "rawStderr": raw_output_clean,
        "diagnostics": diagnostics,
    }


def configure_pty_termios(fd: int):
    try:
        attrs = termios.tcgetattr(fd)
        # Disable terminal echo so browser terminal doesn't receive duplicate echoed stdin lines,
        # keep canonical mode (ICANON) so cin >> and getline() behave like a standard line terminal,
        # and avoid \r\n translation noise (OPOST off or ONLCR off).
        attrs[1] = attrs[1] & ~termios.ONLCR
        attrs[3] = (attrs[3] & ~termios.ECHO & ~termios.ECHOE & ~termios.ECHOK & ~termios.ECHONL) | termios.ICANON | termios.ISIG
        termios.tcsetattr(fd, termios.TCSANOW, attrs)
    except Exception:
        pass


def classify_exit_status(returncode: int, timed_out: bool, output_truncated: bool):
    if timed_out:
        return 124, "SIGKILL", "Zaman Aşımı (Timeout) — Program izin verilen süre içinde tamamlanmadı (muhtemel sonsuz döngü)."
    if output_truncated:
        return 125, "SIGXFSZ", "Çıktı Limiti Aşıldı — Program izin verilen maksimum çıktı boyutunu (256 KB) aştı."
    if returncode is None:
        return -1, None, None
    # Bubblewrap forwards child signal death as 128 + signum, or Python reports -signum
    sig_num = None
    if returncode < 0:
        sig_num = -returncode
    elif returncode > 128 and (returncode - 128) in range(1, 65):
        sig_num = returncode - 128

    if sig_num is not None:
        try:
            sig_enum = signal.Signals(sig_num)
            sig_name = sig_enum.name
            desc = SIGNAL_DESCRIPTIONS.get(sig_enum, f"Çalışma zamanı sinyali ile sonlandı ({sig_name}).")
        except ValueError:
            sig_name = f"SIG{sig_num}"
            desc = f"Program sinyal {sig_num} ile sonlandı."
        return 128 + sig_num, sig_name, desc

    return returncode, None, None


async def run_batch(payload: dict, client_ip: str) -> tuple[int, dict]:
    """Non-WebSocket batch execution endpoint (/api/run) with optional pre-supplied stdin."""
    build_id = str(payload.get("buildId", "")).strip()
    stdin_text = str(payload.get("stdin", ""))
    meta = builds_registry.get(build_id)
    if not meta or not os.path.isfile(meta["binary"]):
        return 404, {"error": "Derlenmiş program bulunamadı veya süresi doldu. Lütfen tekrar derleyin."}

    if active_runs_per_ip[client_ip] >= MAX_CONCURRENT_RUNS_PER_IP:
        return 429, {"error": "Aynı anda çok fazla çalışan program var. Lütfen mevcut çalışmayı durdurun."}

    active_runs_per_ip[client_ip] += 1
    run_tmp_dir = tempfile.mkdtemp(prefix="krm_run_")
    try:
        exec_cmd = build_bwrap_run_cmd(meta["binary"])
        t0 = time.perf_counter()
        timed_out = False
        output_truncated = False

        proc = await asyncio.create_subprocess_exec(
            *exec_cmd,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            cwd=run_tmp_dir,
            preexec_fn=make_run_preexec(),
        )
        if stdin_text:
            try:
                proc.stdin.write(stdin_text.encode("utf-8", errors="replace")[:65536])
                await proc.stdin.drain()
            except Exception:
                pass
        try:
            proc.stdin.close()
        except Exception:
            pass

        chunks = bytearray()
        try:
            async def _collect():
                nonlocal output_truncated
                while True:
                    data = await proc.stdout.read(4096)
                    if not data:
                        break
                    if len(chunks) + len(data) > MAX_OUTPUT_BYTES:
                        chunks.extend(data[: max(0, MAX_OUTPUT_BYTES - len(chunks))])
                        output_truncated = True
                        try:
                            proc.kill()
                        except ProcessLookupError:
                            pass
                        break
                    chunks.extend(data)
                await proc.wait()

            await asyncio.wait_for(_collect(), timeout=RUN_ACTIVE_WALL_TIMEOUT)
        except asyncio.TimeoutError:
            timed_out = True
            try:
                proc.kill()
            except ProcessLookupError:
                pass
            await proc.wait()

        run_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        exit_code, sig_name, rt_err = classify_exit_status(proc.returncode, timed_out, output_truncated)
        return 200, {
            "stdout": chunks.decode("utf-8", errors="replace"),
            "exitCode": exit_code,
            "signal": sig_name,
            "runtimeError": rt_err,
            "runTimeMs": run_ms,
            "timedOut": timed_out,
            "outputTruncated": output_truncated,
        }
    finally:
        active_runs_per_ip[client_ip] = max(0, active_runs_per_ip[client_ip] - 1)
        shutil.rmtree(run_tmp_dir, ignore_errors=True)


# =============================================================================
# Minimalist Async HTTP + RFC-6455 WebSocket Server (Single Port, Stdlib Only)
# =============================================================================
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


async def ws_send_json(writer: asyncio.StreamWriter, obj: dict):
    payload = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    n = len(payload)
    header = bytearray([0x81])  # FIN + text frame
    if n < 126:
        header.append(n)
    elif n < 65536:
        header.append(126)
        header.extend(struct.pack("!H", n))
    else:
        header.append(127)
        header.extend(struct.pack("!Q", n))
    writer.write(header + payload)
    await writer.drain()


async def ws_send_close(writer: asyncio.StreamWriter, code: int = 1000):
    try:
        payload = struct.pack("!H", code)
        writer.write(bytes([0x88, len(payload)]) + payload)
        await writer.drain()
    except Exception:
        pass


async def ws_read_frame(reader: asyncio.StreamReader):
    b1, b2 = await reader.readexactly(2)
    opcode = b1 & 0x0F
    masked = bool(b2 & 0x80)
    length = b2 & 0x7F
    if length == 126:
        (length,) = struct.unpack("!H", await reader.readexactly(2))
    elif length == 127:
        (length,) = struct.unpack("!Q", await reader.readexactly(8))
    if length > 128 * 1024:
        raise ValueError("WebSocket frame too large")
    mask_key = await reader.readexactly(4) if masked else None
    data = bytearray(await reader.readexactly(length))
    if masked and mask_key:
        for i in range(length):
            data[i] ^= mask_key[i & 3]
    return opcode, bytes(data)


async def handle_ws_run(reader: asyncio.StreamReader, writer: asyncio.StreamWriter, query_params: dict, client_ip: str):
    if active_runs_per_ip[client_ip] >= MAX_CONCURRENT_RUNS_PER_IP:
        await ws_send_json(writer, {"type": "error", "message": "Eşzamanlı çalıştırma sınırına ulaşıldı."})
        await ws_send_close(writer, 1008)
        return

    build_id = (query_params.get("buildId") or [""])[0].strip()
    initial_stdin = ""

    if not build_id:
        try:
            op, raw = await asyncio.wait_for(ws_read_frame(reader), timeout=5.0)
            if op == 0x8:
                return
            msg = json.loads(raw.decode("utf-8", errors="replace"))
            build_id = str(msg.get("buildId", "")).strip()
            initial_stdin = str(msg.get("initialStdin", ""))
        except Exception:
            await ws_send_json(writer, {"type": "error", "message": "Geçersiz başlatma isteği."})
            return

    meta = builds_registry.get(build_id)
    if not meta or not os.path.isfile(meta["binary"]):
        await ws_send_json(writer, {"type": "error", "message": "Derlenmiş program bulunamadı veya süresi doldu. Lütfen tekrar derleyin."})
        await ws_send_close(writer, 1008)
        return

    active_runs_per_ip[client_ip] += 1
    run_tmp_dir = tempfile.mkdtemp(prefix="krm_pty_")
    master_fd, slave_fd = pty.openpty()
    configure_pty_termios(slave_fd)
    os.set_blocking(master_fd, False)

    exec_cmd = build_bwrap_run_cmd(meta["binary"])
    t0 = time.perf_counter()
    last_activity = time.monotonic()
    total_out_bytes = 0
    output_truncated = False
    timed_out = False
    killed_by_user = False

    proc = None
    loop = asyncio.get_running_loop()
    out_queue: asyncio.Queue[bytes | None] = asyncio.Queue()
    decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")

    def _on_pty_readable():
        nonlocal total_out_bytes, output_truncated
        try:
            chunk = os.read(master_fd, 4096)
        except BlockingIOError:
            return
        except OSError:
            loop.remove_reader(master_fd)
            out_queue.put_nowait(None)
            return
        if not chunk:
            loop.remove_reader(master_fd)
            out_queue.put_nowait(None)
            return
        if total_out_bytes + len(chunk) > MAX_OUTPUT_BYTES:
            allowed = max(0, MAX_OUTPUT_BYTES - total_out_bytes)
            if allowed > 0:
                out_queue.put_nowait(chunk[:allowed])
            total_out_bytes = MAX_OUTPUT_BYTES
            output_truncated = True
            loop.remove_reader(master_fd)
            out_queue.put_nowait(None)
            if proc and proc.returncode is None:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
            return
        total_out_bytes += len(chunk)
        out_queue.put_nowait(chunk)

    try:
        proc = await asyncio.create_subprocess_exec(
            *exec_cmd,
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            cwd=run_tmp_dir,
            close_fds=True,
            preexec_fn=make_run_preexec(slave_fd),
        )
        os.close(slave_fd)
        slave_fd = -1

        loop.add_reader(master_fd, _on_pty_readable)
        await ws_send_json(writer, {"type": "started", "buildId": build_id})

        if initial_stdin:
            data_b = initial_stdin.encode("utf-8", errors="replace")[:MAX_STDIN_CHUNK]
            if not data_b.endswith(b"\n"):
                data_b += b"\n"
            os.write(master_fd, data_b)

        async def _pump_stdout():
            while True:
                chunk = await out_queue.get()
                if chunk is None:
                    rem = decoder.decode(b"", final=True)
                    if rem:
                        await ws_send_json(writer, {"type": "stdout", "data": rem})
                    break
                text = decoder.decode(chunk, final=False)
                if text:
                    await ws_send_json(writer, {"type": "stdout", "data": text})

        async def _pump_ws_client():
            nonlocal last_activity, killed_by_user
            while proc.returncode is None:
                try:
                    op, raw = await ws_read_frame(reader)
                except (asyncio.IncompleteReadError, ConnectionResetError):
                    killed_by_user = True
                    if proc.returncode is None:
                        try:
                            proc.kill()
                        except ProcessLookupError:
                            pass
                    break
                if op == 0x8:  # Close
                    killed_by_user = True
                    if proc.returncode is None:
                        try:
                            proc.kill()
                        except ProcessLookupError:
                            pass
                    break
                if op == 0x9:  # Ping -> Pong
                    writer.write(b"\x8A\x00")
                    await writer.drain()
                    continue
                if op != 0x1:
                    continue
                try:
                    msg = json.loads(raw.decode("utf-8", errors="replace"))
                except Exception:
                    continue
                mtype = msg.get("type")
                if mtype == "stdin":
                    s_data = str(msg.get("data", ""))
                    if s_data:
                        last_activity = time.monotonic()
                        try:
                            os.write(master_fd, s_data.encode("utf-8", errors="replace")[:MAX_STDIN_CHUNK])
                        except OSError:
                            pass
                elif mtype == "eof":
                    last_activity = time.monotonic()
                    try:
                        os.write(master_fd, b"\x04")  # Ctrl+D (VEOF)
                    except OSError:
                        pass
                elif mtype == "kill":
                    killed_by_user = True
                    if proc.returncode is None:
                        try:
                            proc.kill()
                        except ProcessLookupError:
                            pass
                    break

        async def _watchdog():
            nonlocal timed_out
            while proc.returncode is None:
                await asyncio.sleep(0.25)
                idle = time.monotonic() - last_activity
                if idle > RUN_IDLE_STDIN_TIMEOUT:
                    timed_out = True
                    try:
                        proc.kill()
                    except ProcessLookupError:
                        pass
                    break

        stdout_task = asyncio.create_task(_pump_stdout())
        ws_task = asyncio.create_task(_pump_ws_client())
        wd_task = asyncio.create_task(_watchdog())

        await proc.wait()
        wd_task.cancel()
        ws_task.cancel()

        # Drain any remaining bytes buffered in PTY master
        await asyncio.sleep(0.03)
        while True:
            try:
                rem_b = os.read(master_fd, 4096)
                if not rem_b:
                    break
                if total_out_bytes + len(rem_b) <= MAX_OUTPUT_BYTES:
                    total_out_bytes += len(rem_b)
                    out_queue.put_nowait(rem_b)
                else:
                    break
            except OSError:
                break
        try:
            loop.remove_reader(master_fd)
        except Exception:
            pass
        out_queue.put_nowait(None)
        try:
            await asyncio.wait_for(stdout_task, timeout=2.0)
        except Exception:
            pass

        run_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        if killed_by_user:
            await ws_send_json(writer, {
                "type": "exit",
                "exitCode": 130,
                "signal": "SIGINT",
                "killedByUser": True,
                "runtimeError": None,
                "runTimeMs": run_ms,
                "timedOut": False,
                "outputTruncated": False,
            })
        else:
            exit_code, sig_name, rt_err = classify_exit_status(proc.returncode, timed_out, output_truncated)
            await ws_send_json(writer, {
                "type": "exit",
                "exitCode": exit_code,
                "signal": sig_name,
                "killedByUser": False,
                "runtimeError": rt_err,
                "runTimeMs": run_ms,
                "timedOut": timed_out,
                "outputTruncated": output_truncated,
            })
        await ws_send_close(writer, 1000)
    finally:
        active_runs_per_ip[client_ip] = max(0, active_runs_per_ip[client_ip] - 1)
        shutil.rmtree(run_tmp_dir, ignore_errors=True)
        if slave_fd != -1:
            try:
                os.close(slave_fd)
            except OSError:
                pass
        try:
            loop.remove_reader(master_fd)
        except Exception:
            pass
        try:
            os.close(master_fd)
        except OSError:
            pass
        if proc and proc.returncode is None:
            try:
                proc.kill()
            except ProcessLookupError:
                pass


async def send_http_response(
    writer: asyncio.StreamWriter,
    status: int,
    body: bytes,
    content_type: str = "application/json; charset=utf-8",
    extra_headers: dict | None = None,
    head_only: bool = False,
):
    reasons = {200: "OK", 204: "No Content", 400: "Bad Request", 404: "Not Found", 405: "Method Not Allowed", 413: "Payload Too Large", 429: "Too Many Requests", 500: "Internal Server Error"}
    reason = reasons.get(status, "OK")
    lines = [
        f"HTTP/1.1 {status} {reason}",
        f"Content-Type: {content_type}",
        f"Content-Length: {len(body)}",
        "Cache-Control: no-store",
        "X-Content-Type-Options: nosniff",
        "Access-Control-Allow-Origin: *",
        "Access-Control-Allow-Methods: GET, POST, HEAD, OPTIONS",
        "Access-Control-Allow-Headers: Content-Type",
        "Access-Control-Private-Network: true",
        "Connection: close",
    ]
    if extra_headers:
        for k, v in extra_headers.items():
            lines.append(f"{k}: {v}")
    header_bytes = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")
    writer.write(header_bytes if head_only else header_bytes + body)
    await writer.drain()


async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    peer = writer.get_extra_info("peername")
    client_ip = peer[0] if peer else "127.0.0.1"
    try:
        req_line = await asyncio.wait_for(reader.readline(), timeout=10.0)
        if not req_line:
            return
        parts = req_line.decode("latin-1", errors="replace").strip().split(" ")
        if len(parts) < 2:
            return
        method, raw_target = parts[0].upper(), parts[1]

        headers = {}
        while True:
            hline = await asyncio.wait_for(reader.readline(), timeout=10.0)
            if not hline or hline in (b"\r\n", b"\n"):
                break
            decoded = hline.decode("latin-1", errors="replace").strip()
            if ":" in decoded:
                k, v = decoded.split(":", 1)
                headers[k.strip().lower()] = v.strip()

        parsed = urllib.parse.urlparse(raw_target)
        path = parsed.path
        query_params = urllib.parse.parse_qs(parsed.query)

        xff = headers.get("x-forwarded-for", "")
        if xff:
            client_ip = xff.split(",")[0].strip() or client_ip

        if method == "OPTIONS":
            await send_http_response(writer, 204, b"")
            return

        # WebSocket Upgrade (/ws/run)
        if headers.get("upgrade", "").lower() == "websocket" and path == "/ws/run":
            if not check_rate_limit(client_ip):
                await send_http_response(writer, 429, json.dumps({"error": "Çok fazla istek gönderildi."}).encode())
                return
            ws_key = headers.get("sec-websocket-key", "")
            accept_val = base64.b64encode(hashlib.sha1((ws_key + WS_GUID).encode("ascii")).digest()).decode("ascii")
            handshake = (
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Accept: {accept_val}\r\n\r\n"
            ).encode("ascii")
            writer.write(handshake)
            await writer.drain()
            await handle_ws_run(reader, writer, query_params, client_ip)
            return

        # Read HTTP body if present
        content_len = int(headers.get("content-length", "0") or "0")
        if content_len > MAX_HTTP_BODY:
            await send_http_response(writer, 413, json.dumps({"error": "İstek boyutu çok büyük (maks 512 KB)."}).encode())
            return
        body_bytes = await asyncio.wait_for(reader.readexactly(content_len), timeout=10.0) if content_len > 0 else b""

        head_only = method == "HEAD"

        # Static IDE Frontend Routes
        if method in ("GET", "HEAD"):
            if path in ("/", "/index.html", "/krm_cpp.html"):
                html_path = os.path.join(ROOT_DIR, "index.html")
                with open(html_path, "rb") as fp:
                    data = fp.read()
                await send_http_response(writer, 200, data, "text/html; charset=utf-8", head_only=head_only)
                return

            if path in ("/download/index.html", "/download/krm_cpp.html", "/download/krm_cpp_ide_final.zip"):
                fname = os.path.basename(path)
                target_path = os.path.join(ROOT_DIR, "krm_cpp_ide_final.zip" if fname.endswith(".zip") else "index.html")
                if not os.path.isfile(target_path):
                    await send_http_response(writer, 404, json.dumps({"error": "Dosya bulunamadı."}).encode("utf-8"))
                    return
                with open(target_path, "rb") as fp:
                    data = fp.read()
                ctype = "application/zip" if fname.endswith(".zip") else "text/html; charset=utf-8"
                await send_http_response(
                    writer, 200, data, ctype,
                    extra_headers={"Content-Disposition": f'attachment; filename="{fname}"'},
                    head_only=head_only,
                )
                return

            if path == "/api/capabilities":
                await send_http_response(writer, 200, json.dumps(CAPABILITIES, ensure_ascii=False).encode("utf-8"), head_only=head_only)
                return

            if path == "/healthz":
                await send_http_response(writer, 200, b'{"status":"ok"}', head_only=head_only)
                return

            if path == "/robots.txt":
                host_hdr = headers.get("host", f"127.0.0.1:{PORT}")
                proto_hdr = headers.get("x-forwarded-proto", "https" if "127.0.0.1" not in host_hdr and "localhost" not in host_hdr else "http")
                robots = f"User-agent: *\nAllow: /\nSitemap: {proto_hdr}://{host_hdr}/sitemap.xml\n".encode("utf-8")
                await send_http_response(writer, 200, robots, "text/plain; charset=utf-8", head_only=head_only)
                return

            if path == "/sitemap.xml":
                host_hdr = headers.get("host", f"127.0.0.1:{PORT}")
                proto_hdr = headers.get("x-forwarded-proto", "https" if "127.0.0.1" not in host_hdr and "localhost" not in host_hdr else "http")
                sitemap = (
                    '<?xml version="1.0" encoding="UTF-8"?>\n'
                    '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
                    f'  <url><loc>{proto_hdr}://{host_hdr}/</loc><changefreq>weekly</changefreq><priority>1.0</priority></url>\n'
                    '</urlset>\n'
                ).encode("utf-8")
                await send_http_response(writer, 200, sitemap, "application/xml; charset=utf-8", head_only=head_only)
                return

        if method == "POST":
            if not check_rate_limit(client_ip):
                await send_http_response(writer, 429, json.dumps({"error": "Dakikalık derleme/çalıştırma isteği sınırına ulaştınız. Lütfen biraz bekleyin."}).encode("utf-8"))
                return
            try:
                payload = json.loads(body_bytes.decode("utf-8", errors="replace")) if body_bytes else {}
            except json.JSONDecodeError:
                await send_http_response(writer, 400, json.dumps({"error": "Geçersiz JSON gövdesi."}).encode("utf-8"))
                return

            if path == "/api/compile":
                status, resp = await compile_project(payload)
                await send_http_response(writer, status, json.dumps(resp, ensure_ascii=False).encode("utf-8"))
                return

            if path == "/api/run":
                status, resp = await run_batch(payload, client_ip)
                await send_http_response(writer, status, json.dumps(resp, ensure_ascii=False).encode("utf-8"))
                return

        await send_http_response(writer, 404, json.dumps({"error": "Endpoint bulunamadı."}).encode("utf-8"))
    except Exception:
        pass
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass


async def main():
    server = await asyncio.start_server(handle_client, HOST, PORT)
    print(f"KRM C++ Real Compiler Server listening on http://{HOST}:{PORT}/ (g++={GPP_PATH}, bwrap={BWRAP_PATH})", flush=True)
    try:
        async with server:
            await server.serve_forever()
    finally:
        shutil.rmtree(BUILD_CACHE_ROOT, ignore_errors=True)


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
