from models import ScanResult

COLORS = {
    "reset": "\033[0m",
    "red": "\033[91m",
    "dark_red": "\033[31m",
    "yellow": "\033[93m",
    "dark_yellow": "\033[33m",
    "cyan": "\033[96m",
    "green": "\033[92m",
    "gray": "\033[90m",
    "bold": "\033[1m",
}

def _c(name, text):
    return f"{COLORS.get(name, '')}{text}{COLORS['reset']}"


def print_report(result: ScanResult):
    print()
    print("═" * 70)
    print("  ZAPRET CHECK — ИТОГОВЫЙ ОТЧЁТ")
    print("═" * 70)
    print()

    if not result.detections:
        print(_c("green", "  [ OK ] Читов и подозрительных файлов не обнаружено."))
        _print_stats(result)
        return

    # Группировка по severity
    by_sev = {}
    for d in result.detections:
        by_sev.setdefault(d.signature.severity.lower(), []).append(d)

    has_threat = False

    for sev in ("critical", "high", "medium"):
        items = by_sev.get(sev)
        if not items:
            continue
        has_threat = True
        color = {"critical": "red", "high": "dark_red", "medium": "yellow"}[sev]
        print(_c("bold", _c(color, f"  ▸ {sev.upper()}  ({len(items)} совпадений)")))
        for d in sorted(items, key=lambda x: x.path):
            print(f"    • [{d.source:<8}] {d.signature.match}")
            print(f"      Причина:   {d.signature.reason}")
            print(f"      Путь:      {d.path}")
            if d.signature.note:
                print(f"      ℹ {d.signature.note}")
            print()

    info_items = [d for d in result.detections if d.signature.severity.lower() in ("low", "info")]
    if info_items:
        print(_c("cyan", f"  ▸ ИНФОРМАЦИОННО (не чит)  ({len(info_items)})"))
        for d in sorted(info_items, key=lambda x: x.path):
            print(f"    • [{d.source:<8}] {d.signature.match} → {d.path}")
        print()

    # ═══════════════════════════════════════════════════════════════
    # ФИНАЛЬНАЯ СВОДКА ПО ТИПАМ ФАЙЛОВ
    # ═══════════════════════════════════════════════════════════════
    print("─" * 70)
    print(_c("bold", "  СВОДКА НАЙДЕННЫХ УГРОЗ ПО ТИПАМ:"))
    print("─" * 70)

    by_source = {}
    for d in result.detections:
        if d.signature.severity.lower() in ("low", "info"):
            continue
        by_source.setdefault(d.source, []).append(d)

    # Процессы
    procs = by_source.get("process", [])
    if procs:
        print(_c("red", f"\n  🔴 Подозрительные ПРОЦЕССЫ ({len(procs)}):"))
        for d in procs:
            print(f"     • {d.signature.match}  ({d.signature.category})")
            print(f"       → {d.path}")

    # Модули/DLL/SO
    mods = by_source.get("module", [])
    if mods:
        print(_c("dark_red", f"\n  🔴 Подозрительные МОДУЛИ/DLL/SO ({len(mods)}):"))
        for d in mods:
            print(f"     • {d.signature.match}")
            print(f"       → {d.path}")

    # Файлы — разбиваем по расширениям
    files = by_source.get("file", [])
    if files:
        exe_files = [d for d in files if d.path.lower().endswith((".exe", ".bat", ".cmd", ".ps1", ".sh"))]
        jar_files = [d for d in files if d.path.lower().endswith(".jar")]
        dll_files = [d for d in files if d.path.lower().endswith((".dll", ".so", ".dylib"))]
        other_files = [d for d in files if d not in exe_files + jar_files + dll_files]

        if exe_files:
            print(_c("red", f"\n  🔴 Подозрительные EXE/скрипты ({len(exe_files)}):"))
            for d in exe_files:
                print(f"     • {d.signature.match}")
                print(f"       → {d.path}")

        if jar_files:
            print(_c("yellow", f"\n  🟡 Подозрительные JAR-файлы ({len(jar_files)}):"))
            for d in jar_files:
                print(f"     • {d.signature.match}")
                print(f"       → {d.path}")

        if dll_files:
            print(_c("dark_red", f"\n  🔴 Подозрительные DLL/SO ({len(dll_files)}):"))
            for d in dll_files:
                print(f"     • {d.signature.match}")
                print(f"       → {d.path}")

        if other_files:
            print(_c("yellow", f"\n  🟡 Другие подозрительные файлы ({len(other_files)}):"))
            for d in other_files[:20]:  # лимит вывода
                print(f"     • {d.signature.match} → {d.path}")
            if len(other_files) > 20:
                print(f"     ... и ещё {len(other_files) - 20}")

    # Реестр
    regs = by_source.get("registry", [])
    if regs:
        print(_c("dark_yellow", f"\n  🟠 Подозрительные ключи реестра ({len(regs)}):"))
        for d in regs:
            print(f"     • {d.signature.match}")
            print(f"       → {d.path}")

    # ═══════════════════════════════════════════════════════════════
    # ИТОГ
    # ═══════════════════════════════════════════════════════════════
    print()
    print("─" * 70)
    if has_threat:
        print(_c("bold", _c("red", "  [ ALERT ] ОБНАРУЖЕНЫ УГРОЗЫ. ПРОВЕРЬ СПИСОК ВЫШЕ.")))
    else:
        print(_c("green", "  [ OK ] Угроз не найдено (только информационные совпадения)."))
    print("─" * 70)

    _print_stats(result)


def _print_stats(result: ScanResult):
    s = result.stats
    print()
    print(f"  📊 Статистика:")
    print(f"     Процессы: {s.processes}")
    print(f"     Модули:   {s.modules}")
    print(f"     Файлы:    {s.files}")
    print(f"     JAR проверено: {s.jars_inspected}")
    print(f"     Ключи реестра: {s.registry_keys}")
    print(f"     Всего угроз: {len([d for d in result.detections if d.signature.severity.lower() in ('critical','high','medium')])}")