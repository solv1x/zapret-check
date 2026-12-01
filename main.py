import argparse
import sys
import os
import multiprocessing
from pathlib import Path

from loader import load_embedded, load_from_file, merge
from matcher import Matcher
from models import ScanResult
from reporter import print_report
from scanner import Scanner


def parse_args():
    p = argparse.ArgumentParser(
        description="ZAPRET CHECK — система обнаружения читов и подозрительного ПО."
    )
    p.add_argument("--rules", help="Путь к пользовательскому signatures.json")
    p.add_argument("--no-default-rules", action="store_true",
                   help="Отключить встроенную базу (требует --rules)")
    p.add_argument("--whitelist", action="append", default=[],
                   help="Имя/паттерн для игнорирования")
    p.add_argument("--scan-path", action="append", default=[],
                   help="Дополнительная директория для сканирования")
    p.add_argument("--fast", action="store_true",
                   help="Быстрый режим: без глубокого анализа JAR")
    return p.parse_args()


def main():
    # Форсируем UTF-8 на Windows
    if sys.platform == 'win32':
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
        sys.stderr.reconfigure(encoding='utf-8', errors='replace')

    print("[*] ZAPRET CHECK v1.0.0 (Python)")
    print("[*] Загрузка встроенной базы сигнатур...")

    args = parse_args()

    try:
        if args.no_default_rules:
            if not args.rules:
                print("[!] --no-default-rules требует указания --rules", file=sys.stderr)
                os._exit(2)
            db = load_from_file(args.rules)
            print(f"    Используется только пользовательская база: {args.rules}")
        else:
            embedded = load_embedded()
            print(f"    Встроено сигнатур: {len(embedded.entries)}")
            if args.rules:
                user = load_from_file(args.rules)
                db = merge(embedded, user)
                print(f"    + пользовательских правил: {len(user.entries)}")
            else:
                db = embedded
        print(f"    Итого в базе: {len(db.entries)}")
    except Exception as e:
        print(f"[FATAL] Ошибка загрузки базы: {e}", file=sys.stderr)
        os._exit(3)

    print()

    matcher = Matcher(db.entries)
    result = ScanResult(whitelist=args.whitelist)

    scanner = Scanner(matcher, result, extra_roots=args.scan_path)
    scanner.run_full_scan(deep_scan=not args.fast)

    print_report(result)

    has_threat = any(d.signature.severity.lower() in ("critical", "high") for d in result.detections)
    
    # Пауза перед завершением — чтобы пользователь успел прочитать отчёт
    print()
    print("Нажмите Enter для выхода...")
    try:
        input()
    except (EOFError, KeyboardInterrupt):
        pass
    
    os._exit(1 if has_threat else 0)


if __name__ == "__main__":
    multiprocessing.freeze_support()
    main()