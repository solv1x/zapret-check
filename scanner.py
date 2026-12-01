import hashlib
import os
import platform
import sys
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import List, Optional

import psutil

from matcher import Matcher
from models import Detection, ScanResult, Signature
from normalizer import normalize

FORBIDDEN_DIRS = {"/proc", "/sys", "/dev", "/run", "/snap"}

JAR_MIN_SIZE = 100 * 1024
JAR_MAX_SIZE = 50 * 1024 * 1024

# Кроссплатформенные пропуска для deep-scan
SKIP_DIRS = {
    # Общие
    ".cache", ".gradle", ".m2", "node_modules", ".thumbnails", ".dbus",
    # Linux
    ".local", ".config", ".mozilla", ".steam",
    # Windows
    "AppData", "Application Data", "Google", "Microsoft", "Mozilla",
    "Opera Software", "BraveSoftware", "Yandex", "Temp", "Temporary",
    ".nuget", "packages", "__pycache__", ".git",
}

# Включаем ANSI на Windows
if platform.system() == "Windows":
    os.system("")  # активирует ANSI в Windows 10+


class Scanner:
    def __init__(self, matcher: Matcher, result: ScanResult, extra_roots: Optional[List[str]] = None):
        self.matcher = matcher
        self.result = result
        self.search_roots = self._build_search_roots(extra_roots)

    def run_full_scan(self, deep_scan: bool = True):
        print("[*] Сканирование процессов...")
        self._scan_processes()

        print("[*] Сканирование файловой системы...")
        self._scan_filesystem()

        if deep_scan:
            self._scan_all_jars_parallel(workers=4)

        if platform.system() == "Windows":
            print("[*] Сканирование реестра...")
            self._scan_registry()

    # ---------- Процессы ----------
    def _scan_processes(self):
        for proc in psutil.process_iter(["pid", "name", "exe"]):
            self.result.stats.processes += 1
            try:
                name = proc.info["name"] or ""
                exe = proc.info["exe"] or name
                for sig in self.matcher.find_matches(name, "process"):
                    self._add_detection(sig, "process", exe)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass

            # Модули: Linux и Windows по-разному
            if platform.system() == "Linux":
                self._scan_linux_modules(proc)
            elif platform.system() == "Windows":
                self._scan_windows_modules(proc)

    def _scan_linux_modules(self, proc):
        try:
            maps_path = f"/proc/{proc.pid}/maps"
            if not os.path.exists(maps_path):
                return
            with open(maps_path, "r", errors="ignore") as f:
                seen = set()
                for line in f:
                    parts = line.strip().split()
                    if len(parts) < 6:
                        continue
                    path = parts[-1]
                    if not path or path in seen:
                        continue
                    seen.add(path)
                    if path.startswith("["):
                        continue
                    self.result.stats.modules += 1
                    mod_name = os.path.basename(path)
                    for sig in self.matcher.find_matches(mod_name, "module"):
                        self._add_detection(sig, "module", path)
        except (PermissionError, FileNotFoundError, ProcessLookupError):
            pass

    def _scan_windows_modules(self, proc):
        """Сканирует DLL модули процесса на Windows через psutil."""
        try:
            # psutil даёт memory_maps, но для модулей лучше использовать
            # proc.memory_info() + перечисление через ctypes
            # Простой вариант: используем proc.exe и окружение
            # Надёжный вариант — через ctypes EnumProcessModules
            try:
                import ctypes
                from ctypes import wintypes

                PROCESS_QUERY_INFORMATION = 0x0400
                PROCESS_VM_READ = 0x0010

                hproc = ctypes.windll.kernel32.OpenProcess(
                    PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
                    False, proc.pid
                )
                if not hproc:
                    return

                try:
                    hmods = (ctypes.c_void_p * 1024)()
                    cb_needed = wintypes.DWORD()
                    if ctypes.windll.psapi.EnumProcessModules(
                        hproc, hmods, ctypes.sizeof(hmods), ctypes.byref(cb_needed)
                    ):
                        count = cb_needed.value // ctypes.sizeof(ctypes.c_void_p)
                        for i in range(min(count, 1024)):
                            self.result.stats.modules += 1
                            mod_name_buf = ctypes.create_unicode_buffer(260)
                            if ctypes.windll.psapi.GetModuleFileNameExW(
                                hproc, hmods[i], mod_name_buf, 260
                            ):
                                mod_path = mod_name_buf.value
                                mod_name = os.path.basename(mod_path)
                                for sig in self.matcher.find_matches(mod_name, "module"):
                                    self._add_detection(sig, "module", mod_path)
                finally:
                    ctypes.windll.kernel32.CloseHandle(hproc)
            except (ImportError, OSError, AttributeError):
                # Fallback: если ctypes не сработал, пропускаем
                pass
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass

    # ---------- Файловая система ----------
    def _scan_filesystem(self):
        for root in self.search_roots:
            if not root or not os.path.isdir(root):
                continue
            if any(root.startswith(f) for f in FORBIDDEN_DIRS):
                continue
            self._walk_directory(root)

    def _walk_directory(self, root: str):
        try:
            for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
                dirnames[:] = [
                    d for d in dirnames
                    if not any(os.path.join(dirpath, d).startswith(f) for f in FORBIDDEN_DIRS)
                ]
                for fname in filenames:
                    self.result.stats.files += 1
                    full = os.path.join(dirpath, fname)
                    for sig in self.matcher.find_matches(fname, "file"):
                        self._add_detection(sig, "file", full)
        except PermissionError:
            pass
        except Exception:
            pass

    # ---------- Deep scan: ПАРАЛЛЕЛЬНЫЙ ----------
    def _scan_all_jars_parallel(self, workers: int = 4):
        print(f"[*] Глубокое сканирование JAR (потоков: {workers})...")
        home = Path.home()
        jar_list = []
        skipped_cache = 0
        skipped_size = 0

        for jar in home.rglob("*.jar"):
            if any(part in SKIP_DIRS for part in jar.parts):
                skipped_cache += 1
                continue
            try:
                size = jar.stat().st_size
            except OSError:
                continue
            if size < JAR_MIN_SIZE or size > JAR_MAX_SIZE:
                skipped_size += 1
                continue
            jar_list.append(str(jar))

        total = len(jar_list)
        print(f"    Найдено JAR для анализа: {total} (пропущено кэш: {skipped_cache}, размер: {skipped_size})")

        done = 0
        with ThreadPoolExecutor(max_workers=workers) as executor:
            futures = {executor.submit(self._inspect_jar, j): j for j in jar_list}
            for future in as_completed(futures):
                done += 1
                if done % 50 == 0 or done == total:
                    print(f"    Прогресс: {done}/{total}", flush=True)
                try:
                    future.result()
                except Exception:
                    pass

        self.result.stats.jars_inspected = total
        print(f"    ✅ JAR проверено: {total}")

    def _inspect_jar(self, jar_path: str):
        self.result.stats.files += 1
        fname = os.path.basename(jar_path)

        for sig in self.matcher.find_matches(fname, "file"):
            self._add_detection(sig, "file", jar_path)

        file_hash = self._compute_hash(jar_path)
        if file_hash:
            for sig in self.matcher.sigs:
                if sig.hashes and any(file_hash == h for h in sig.hashes if not str(h).startswith("TODO")):
                    self._add_detection(sig, "file", f"{jar_path} [hash:{file_hash[:16]}...]")

        try:
            with zipfile.ZipFile(jar_path, "r") as zf:
                names = zf.namelist()
                if "META-INF/MANIFEST.MF" in names:
                    try:
                        manifest = zf.read("META-INF/MANIFEST.MF").decode("utf-8", errors="ignore")
                        for sig in self.matcher.find_matches(manifest, "file"):
                            self._add_detection(sig, "file", f"{jar_path} [MANIFEST]")
                    except Exception:
                        pass

                for entry in names:
                    if not (entry.endswith(".class") or "/" in entry):
                        continue
                    for sig in self.matcher.find_matches(entry, "file"):
                        self._add_detection(sig, "file", f"{jar_path} :: {entry}")
                        break
        except (zipfile.BadZipFile, PermissionError, OSError):
            pass

    def _compute_hash(self, path: str) -> str:
        h = hashlib.sha256()
        try:
            with open(path, "rb") as f:
                for chunk in iter(lambda: f.read(65536), b""):
                    h.update(chunk)
            return h.hexdigest()
        except Exception:
            return ""

    # ---------- Реестр ----------
    def _scan_registry(self):
        if platform.system() != "Windows":
            return
        try:
            import winreg
        except ImportError:
            return

        run_keys = [
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        ]
        hives = [
            (winreg.HKEY_LOCAL_MACHINE, "HKLM"),
            (winreg.HKEY_CURRENT_USER, "HKCU"),
        ]
        for hive, hive_name in hives:
            for subkey in run_keys:
                self._scan_reg_key(hive, subkey, hive_name)

    def _scan_reg_key(self, hive, subkey: str, hive_name: str):
        try:
            import winreg
            key = winreg.OpenKey(hive, subkey)
            i = 0
            while True:
                try:
                    name, value, _ = winreg.EnumValue(key, i)
                    i += 1
                    self.result.stats.registry_keys += 1
                    value_str = str(value) if value else ""
                    path_str = f"{hive_name}\\{subkey}\\{name} = {value_str}"
                    for sig in self.matcher.find_matches(name, "registry"):
                        self._add_detection(sig, "registry", path_str)
                    if value_str:
                        fname = os.path.basename(value_str)
                        for sig in self.matcher.find_matches(fname, "registry"):
                            self._add_detection(sig, "registry", path_str)
                except OSError:
                    break
            winreg.CloseKey(key)
        except Exception:
            pass

    # ---------- Вспомогательное ----------
    def _add_detection(self, sig: Signature, source: str, path: str):
        if any(normalize(w) == sig.normalized_match for w in self.result.whitelist):
            return
        if any(
            d.signature.match == sig.match and d.source == source and d.path == path
            for d in self.result.detections
        ):
            return
        self.result.detections.append(Detection(signature=sig, source=source, path=path))

    def _build_search_roots(self, extra_roots: Optional[List[str]]) -> List[str]:
        roots = []
        system = platform.system()
        home = Path.home()

        if system == "Linux":
            mc = home / ".minecraft"
            roots.extend([str(mc), str(mc / "mods"), str(mc / "versions")])
        elif system == "Darwin":
            mc = home / "Library" / "Application Support" / "minecraft"
            roots.extend([str(mc), str(mc / "mods"), str(mc / "versions")])
        elif system == "Windows":
            appdata = os.environ.get("APPDATA", "")
            localapp = os.environ.get("LOCALAPPDATA", "")
            temp = os.environ.get("TEMP", "")
            if appdata:
                mc = Path(appdata) / ".minecraft"
                roots.extend([str(mc), str(mc / "mods"), str(mc / "versions")])
                roots.append(str(Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"))
                for d in ["PrismLauncher", "GDLauncher", "ATLauncher", "Curseforge", "feather"]:
                    roots.append(str(Path(appdata) / d))
            if localapp:
                roots.append(localapp)
            if temp:
                roots.append(temp)

        if extra_roots:
            roots.extend(extra_roots)

        seen = set()
        unique = []
        for r in roots:
            low = r.lower()
            if low not in seen:
                seen.add(low)
                unique.append(r)
        return unique