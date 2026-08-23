#!/usr/bin/env python3
"""أداة Wi‑Fi تعليمية موحدة وآمنة.

الأوضاع:
  audit       جرد سلبي وتحليل حماية من NetworkManager أو JSON محلي.
  passphrase  تقييم محلي لعبارة مرور دون حفظها.
  generate    إنشاء عبارة مرور عشوائية قوية.
  simulate    محاكاة تعليمية لمراحل الأداة الأصلية دون تنفيذ هجوم.

لا تستخدم الأداة root، ولا تغيّر الواجهات، ولا ترسل حزمًا، ولا تلتقط المرور،
ولا تنفذ كسر كلمات المرور أو انتحال نقاط الوصول.
"""
from __future__ import annotations

import argparse
import getpass
import html
import json
import logging
import secrets
import sqlite3
import shutil
import string
import subprocess
import sys
import unicodedata
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

TIMEOUT = 8
MIN_PASSWORD_LENGTH = 16
MAX_PASSWORD_LENGTH = 128
COMMON = {"password", "passw0rd", "qwerty", "admin", "welcome", "internet", "wireless", "wifi", "letmein", "changeme", "123456", "12345678", "00000000", "11111111"}
SEQUENCES = ("0123456789", "9876543210", "abcdefghijklmnopqrstuvwxyz", "zyxwvutsrqponmlkjihgfedcba", "qwertyuiop", "asdfghjkl")
BLOCKED_ACTIONS = (
    "deauthentication/disassociation",
    "Evil Twin أو نقطة وصول منتحلة",
    "تغيير MAC أو وضع monitor",
    "التقاط handshake/PMKID",
    "WPS PIN/Pixie Dust",
    "aircrack-ng/hashcat أو brute force",
    "ARP flood أو استنزاف الخدمة",
    "البحث عن بيانات اعتماد خارجية",
)


@dataclass(frozen=True)
class Finding:
    code: str
    severity: str
    title: str
    details: str
    recommendation: str


def run_read_only(program: str, args: list[str]) -> tuple[str, str | None]:
    executable = shutil.which(program)
    if not executable:
        return "", f"الأمر الاختياري غير متاح: {program}"
    try:
        result = subprocess.run([executable, *args], check=False, capture_output=True, text=True, timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        return "", f"انتهت مهلة الأمر: {program}"
    except OSError as exc:
        return "", f"تعذر تشغيل {program}: {exc}"
    output = result.stdout.strip()
    if result.returncode != 0 and not output:
        return "", f"فشل الأمر {program} برمز {result.returncode}"
    return output, None


def split_terse(line: str) -> list[str]:
    fields: list[str] = []
    current: list[str] = []
    escaped = False
    for char in line.rstrip("\n"):
        if escaped:
            current.append(char)
            escaped = False
        elif char == "\\":
            escaped = True
        elif char == ":":
            fields.append("".join(current))
            current = []
        else:
            current.append(char)
    if escaped:
        current.append("\\")
    fields.append("".join(current))
    return fields


def normalize_security(value: Any) -> str:
    text = str(value or "").strip()
    return text.upper() if text and text not in {"--", "-"} else "OPEN_OR_UNKNOWN"


def normalize_network(item: dict[str, Any]) -> dict[str, Any]:
    return {
        "ssid": str(item.get("ssid") or "<hidden>").strip() or "<hidden>",
        "security": normalize_security(item.get("security")),
        "signal": item.get("signal"),
        "channel": item.get("channel"),
        "in_use": bool(item.get("in_use", item.get("active", False))),
        "wps_enabled": item.get("wps_enabled"),
    }


def load_networks(path: Path) -> list[dict[str, Any]]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"تعذر قراءة JSON: {exc}") from exc
    if isinstance(data, dict):
        data = data.get("networks", [])
    if not isinstance(data, list) or not all(isinstance(item, dict) for item in data):
        raise ValueError("يجب أن يكون JSON قائمة شبكات أو كائنًا يحوي networks")
    return [normalize_network(item) for item in data]


def scan_networks() -> tuple[list[dict[str, Any]], list[str]]:
    fields = "IN-USE,SSID,MODE,CHAN,RATE,SIGNAL,SECURITY"
    output, error = run_read_only("nmcli", ["-t", "-f", fields, "device", "wifi", "list", "--rescan", "no"])
    if error:
        return [], [error]
    networks: list[dict[str, Any]] = []
    warnings: list[str] = []
    for line in output.splitlines():
        if not line.strip():
            continue
        values = split_terse(line)
        if len(values) < 7:
            warnings.append("تم تجاهل سطر غير مكتمل من nmcli")
            continue
        networks.append(normalize_network({"in_use": values[0] == "*", "ssid": values[1], "channel": values[3], "signal": values[5], "security": values[6]}))
    return networks, warnings


def security_kind(security: str) -> str:
    value = security.upper()
    if value in {"OPEN_OR_UNKNOWN", "OPEN", "NONE"}:
        return "open"
    if "WEP" in value:
        return "wep"
    if "WPA1" in value or "TKIP" in value:
        return "legacy"
    if "WPA3" in value and "WPA2" in value:
        return "transition"
    if "WPA3" in value or "SAE" in value:
        return "wpa3"
    if "WPA2" in value or "RSN" in value:
        return "wpa2"
    if "WPA" in value:
        return "wpa"
    return "unknown"


def audit_findings(networks: list[dict[str, Any]]) -> list[Finding]:
    findings: list[Finding] = []
    for network in networks:
        ssid, security, kind = network["ssid"], network["security"], security_kind(network["security"])
        if kind == "open":
            findings.append(Finding("OPEN_NETWORK", "high" if network["in_use"] else "medium", f"شبكة غير محمية: {ssid}", "لا تظهر حماية تشفير موثوقة.", "استخدم WPA3 أو WPA2-AES عند عدم توفر WPA3."))
        elif kind == "wep":
            findings.append(Finding("WEP_NETWORK", "critical" if network["in_use"] else "high", f"حماية قديمة جدًا: {ssid}", "تستخدم الشبكة WEP.", "استبدلها بـ WPA3 أو WPA2-AES وحدّث جهاز التوجيه."))
        elif kind in {"legacy", "wpa"}:
            findings.append(Finding("LEGACY_SECURITY", "high" if network["in_use"] else "medium", f"حماية قديمة: {ssid}", f"القيمة المبلغ عنها هي {security}.", "عطّل WPA/TKIP القديم واستخدم WPA2-AES أو WPA3."))
        elif kind == "transition":
            findings.append(Finding("WPA3_TRANSITION", "info", f"وضع توافق WPA3/WPA2: {ssid}", "وضع التوافق يراعي الأجهزة القديمة.", "استخدم WPA3-only بعد التأكد من دعم الأجهزة الموثوقة."))
        elif kind == "unknown":
            findings.append(Finding("UNKNOWN_SECURITY", "low", f"تعذر تصنيف الحماية: {ssid}", f"القيمة هي {security}.", "تحقق من إعدادات جهاز التوجيه يدويًا."))
        if network.get("wps_enabled") is True:
            findings.append(Finding("WPS_ENABLED", "medium", f"WPS مفعّل: {ssid}", "تظهر البيانات المحلية أن WPS مفعّل.", "عطّل WPS إن لم توجد حاجة تشغيلية واضحة."))
    if not networks:
        findings.append(Finding("NO_SCAN_DATA", "info", "لا توجد بيانات مسح", "لم تتوفر شبكات من المصدر.", "تحقق من NetworkManager أو استخدم --input."))
    return findings


def normalize_text(value: str) -> str:
    return unicodedata.normalize("NFKC", value).casefold()


def has_sequence(value: str) -> bool:
    lowered = normalize_text(value)
    return any(sequence[index : index + 4] in lowered for sequence in SEQUENCES for index in range(len(sequence) - 3))


def has_repeated_run(value: str) -> bool:
    run = 1
    for previous, current in zip(value, value[1:]):
        run = run + 1 if previous == current else 1
        if run >= 4:
            return True
    return False


def audit_passphrase(password: str, ssid: str | None = None) -> dict[str, Any]:
    findings: list[Finding] = []
    length = len(password)
    score = 0
    if length < 12:
        findings.append(Finding("SHORT", "high", "العبارة قصيرة", f"الطول {length}.", f"استخدم {MIN_PASSWORD_LENGTH} محرفًا أو أكثر."))
    elif length < MIN_PASSWORD_LENGTH:
        findings.append(Finding("BELOW_RECOMMENDED", "medium", "الطول أقل من الموصى به", f"الطول {length}.", f"ارفع الطول إلى {MIN_PASSWORD_LENGTH} محرفًا أو أكثر."))
    else:
        score += min(45, 25 + (length - MIN_PASSWORD_LENGTH) * 2)
    categories = {"lowercase": any(c.islower() for c in password), "uppercase": any(c.isupper() for c in password), "digits": any(c.isdigit() for c in password), "symbols": any(not c.isalnum() for c in password)}
    count = sum(categories.values())
    score += count * 7
    if count < 3:
        findings.append(Finding("LOW_DIVERSITY", "medium", "تنوع محدود", f"تتوفر {count} من 4 فئات.", "استخدم عبارة طويلة وعشوائية مع تنوع مناسب."))
    if password and len(set(password)) / len(password) < 0.5:
        findings.append(Finding("REPETITION", "medium", "تكرار مرتفع", "نسبة المحارف المختلفة منخفضة.", "استبدل التكرارات بمحارف عشوائية."))
    else:
        score += 10
    lowered = normalize_text(password)
    if any(part in lowered for part in COMMON):
        findings.append(Finding("COMMON_PATTERN", "high", "نمط شائع", "تتضمن العبارة جزءًا شائعًا قابلًا للتخمين.", "استخدم عبارة مستقلة وعشوائية."))
    else:
        score += 20
    if has_sequence(password):
        findings.append(Finding("SEQUENCE", "medium", "تسلسل معروف", "تتضمن العبارة تسلسلًا رقميًا أو أبجديًا أو من لوحة المفاتيح.", "تجنب التسلسلات المتجاورة."))
    else:
        score += 10
    if has_repeated_run(password):
        findings.append(Finding("REPEATED_RUN", "low", "تكرار متتالٍ", "يوجد محرف متكرر عدة مرات.", "استبدل التكرار بمحارف مختلفة."))
    else:
        score += 5
    if ssid and normalize_text(ssid).strip() in lowered:
        findings.append(Finding("SSID_INCLUDED", "high", "احتواء SSID", "تتضمن العبارة اسم الشبكة.", "لا تربط عبارة المرور باسم الشبكة."))
        score -= 15
    score = max(0, min(100, score))
    strength = "ضعيفة" if length < 12 or score < 45 else "متوسطة" if length < MIN_PASSWORD_LENGTH or score < 70 else "جيدة" if score < 88 else "قوية"
    return {"schema_version": "1.0", "strength": strength, "score": score, "length": length, "character_categories": categories, "finding_counts": {level: sum(f.severity == level for f in findings) for level in ("high", "medium", "low")}, "findings": [asdict(f) for f in findings], "secret_included": False}


def generate_password(length: int) -> str:
    if not MIN_PASSWORD_LENGTH <= length <= MAX_PASSWORD_LENGTH:
        raise ValueError(f"الطول يجب أن يكون بين {MIN_PASSWORD_LENGTH} و{MAX_PASSWORD_LENGTH}")
    groups = (string.ascii_lowercase, string.ascii_uppercase, string.digits, "!@#$%^&*()-_=+[]{}.,?/")
    chars = [secrets.choice(group) for group in groups]
    alphabet = "".join(groups)
    chars.extend(secrets.choice(alphabet) for _ in range(length - len(chars)))
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def simulate(networks: list[dict[str, Any]]) -> dict[str, Any]:
    records: list[dict[str, Any]] = []
    for network in networks:
        records.append({"stage": "passive_discovery", "ssid": network["ssid"], "status": "simulated", "detail": "تم تسجيل شبكة من بيانات محلية فقط."})
        records.append({"stage": "security_assessment", "ssid": network["ssid"], "status": "simulated", "detail": f"تصنيف الحماية: {security_kind(network['security'])}."})
        if network.get("wps_enabled") is True:
            records.append({"stage": "wps_review", "ssid": network["ssid"], "status": "finding", "detail": "WPS مذكور كمفعّل في بيانات السيناريو؛ لم تُرسل أي محاولة PIN."})
        records.append({"stage": "credential_policy", "ssid": network["ssid"], "status": "not_attempted", "detail": "لا توجد محاولة تخمين أو كسر؛ يُستخدم passphrase mode للتقييم المحلي فقط."})
    return {"schema_version": "1.0", "mode": "isolated_training_simulation", "generated_at_utc": datetime.now(timezone.utc).isoformat(), "network_count": len(networks), "records": records, "blocked_actions": list(BLOCKED_ACTIONS), "network_packets_sent": False, "secrets_included": False}


def demo_networks() -> list[dict[str, Any]]:
    return [normalize_network({"ssid": "Training-Open", "security": "", "channel": 1, "in_use": False}), normalize_network({"ssid": "Training-WEP", "security": "WEP", "channel": 6, "in_use": False}), normalize_network({"ssid": "Training-WPA3", "security": "WPA3", "channel": 36, "in_use": True, "wps_enabled": False})]


def output_result(data: dict[str, Any], args: argparse.Namespace) -> None:
    rendered = json.dumps(data, ensure_ascii=False, indent=2) if args.format == "json" else render_text(data)
    if args.output:
        args.output.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)


def render_text(data: dict[str, Any]) -> str:
    lines = ["أداة Wi‑Fi التعليمية الموحدة", f"الوضع: {data.get('mode', data.get('source', 'local'))}", ""]
    if "findings" in data:
        lines.append(f"النتيجة: {data.get('strength', 'audit')} | الدرجة: {data.get('score', data.get('finding_counts', {}))}")
        for item in data["findings"]:
            lines.append(f"[{item['severity'].upper()}] {item['title']}: {item['details']} التوصية: {item['recommendation']}")
    elif "records" in data:
        lines.append("المحاكاة تعليمية فقط؛ لم تُرسل حزم: نعم")
        for item in data["records"]:
            lines.append(f"[{item['status']}] {item['stage']} | {item['ssid']}: {item['detail']}")
        lines.append("\nالأنشطة المحظورة في هذه النسخة:")
        lines.extend(f"- {item}" for item in data["blocked_actions"])
    else:
        lines.append(f"عدد الشبكات: {data.get('network_count', 0)}")
        for network in data.get("networks", []):
            lines.append(f"- {network['ssid']} | {network['security']} | القناة {network.get('channel') or '?'}")
        lines.append("\nالملاحظات:")
        for item in data.get("findings", []):
            lines.append(f"[{item['severity'].upper()}] {item['title']}: {item['details']} التوصية: {item['recommendation']}")
    lines.append("\nلا تتضمن الأداة كلمات مرور أو ملفات التقاط، ولا تنفذ عمليات هجومية.")
    return "\n".join(lines)


def read_password(path: Path | None) -> str:
    if path:
        try:
            return path.read_text(encoding="utf-8").rstrip("\r\n")
        except (OSError, UnicodeDecodeError) as exc:
            raise ValueError(f"تعذر قراءة ملف العبارة: {exc}") from exc
    try:
        return getpass.getpass("أدخل عبارة المرور للتقييم المحلي (لن تُحفظ): ")
    except (EOFError, KeyboardInterrupt) as exc:
        raise ValueError("لم يتم إدخال عبارة مرور") from exc


def create_database(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(path) as connection:
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                created_at_utc TEXT NOT NULL,
                source TEXT NOT NULL,
                safe_mode INTEGER NOT NULL DEFAULT 1
            );
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id INTEGER NOT NULL,
                stage TEXT NOT NULL,
                ssid TEXT NOT NULL,
                status TEXT NOT NULL,
                detail TEXT NOT NULL,
                FOREIGN KEY(session_id) REFERENCES sessions(id)
            );
            """
        )


def save_simulation_session(path: Path, name: str, source: str, simulation: dict[str, Any]) -> int:
    create_database(path)
    with sqlite3.connect(path) as connection:
        cursor = connection.execute(
            "INSERT INTO sessions(name, created_at_utc, source, safe_mode) VALUES (?, ?, ?, 1)",
            (name, simulation["generated_at_utc"], source),
        )
        session_id = int(cursor.lastrowid)
        connection.executemany(
            "INSERT INTO events(session_id, stage, ssid, status, detail) VALUES (?, ?, ?, ?, ?)",
            [(session_id, item["stage"], item["ssid"], item["status"], item["detail"]) for item in simulation["records"]],
        )
        connection.commit()
    return session_id


def write_html_report(path: Path, output: Path) -> None:
    create_database(path)
    with sqlite3.connect(path) as connection:
        sessions = connection.execute("SELECT id, name, created_at_utc, source, safe_mode FROM sessions ORDER BY id DESC").fetchall()
    sections: list[str] = []
    for session in sessions:
        session_id, name, created_at, source, safe_mode = session
        session_rows = []
        with sqlite3.connect(path) as connection:
            session_rows = connection.execute("SELECT stage, ssid, status, detail FROM events WHERE session_id = ? ORDER BY id", (session_id,)).fetchall()
        event_html = "".join(
            f"<tr><td>{html.escape(str(stage))}</td><td>{html.escape(str(ssid))}</td><td>{html.escape(str(status))}</td><td>{html.escape(str(detail))}</td></tr>"
            for stage, ssid, status, detail in session_rows
        )
        sections.append(
            f"<section><h2>{html.escape(str(name))}</h2><p>الوقت: {html.escape(str(created_at))} | المصدر: {html.escape(str(source))} | الوضع الآمن: {bool(safe_mode)}</p><table><tr><th>المرحلة</th><th>SSID</th><th>الحالة</th><th>التفاصيل</th></tr>{event_html}</table></section>"
        )
    document = "<!doctype html><html lang='ar' dir='rtl'><meta charset='utf-8'><title>Wi‑Fi Lab Report</title><style>body{font-family:system-ui;max-width:1100px;margin:2rem auto;padding:0 1rem;background:#f7f7f7;color:#222}section{background:white;padding:1rem;margin:1rem 0;border-radius:8px}table{width:100%;border-collapse:collapse}th,td{border:1px solid #ccc;padding:.5rem;text-align:right}th{background:#eee}.notice{padding:1rem;background:#fff3cd}</style><h1>تقرير مختبر Wi‑Fi التعليمي</h1><p class='notice'>هذا التقرير ناتج عن محاكاة أو تدقيق سلبي. لم تُرسل حزم ولم تُحفظ أسرار.</p>" + "".join(sections) + "</html>"
    output.write_text(document, encoding="utf-8")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="أداة Wi‑Fi موحدة للتدقيق والمحاكاة التعليمية الآمنة")
    parser.add_argument("mode", choices=("audit", "passphrase", "generate", "simulate", "session", "report-html"), help="الوضع المطلوب")
    parser.add_argument("--input", type=Path, help="ملف JSON محلي يحوي networks")
    parser.add_argument("--output", type=Path, help="حفظ الناتج في ملف")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--ssid", help="SSID اختياري لفحص ارتباطه بعبارة المرور")
    parser.add_argument("--password-file", type=Path, help="ملف محلي مؤقت لعبارة المرور")
    parser.add_argument("--length", type=int, default=24, help="طول العبارة في generate")
    parser.add_argument("--db", type=Path, default=Path("wifi_lab.sqlite3"), help="قاعدة SQLite للجلسات التعليمية")
    parser.add_argument("--session-name", default="training-session", help="اسم الجلسة في وضع session")
    parser.add_argument("--log", type=Path, help="ملف سجل محلي اختياري لا يحتوي أسرارًا")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if args.log:
        logging.basicConfig(filename=args.log, level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    logging.info("mode=%s safe_mode=true", args.mode)
    try:
        if args.mode == "report-html":
            output = args.output or Path("wifi_lab_report.html")
            write_html_report(args.db, output)
            print(f"تم إنشاء تقرير HTML آمن: {output}")
            return 0
        if args.mode == "generate":
            if args.input or args.password_file:
                raise ValueError("generate لا يقبل input أو password-file")
            secret = generate_password(args.length)
            if args.format == "json":
                output_result({"generated_password": secret, "length": len(secret), "secret_included": True}, args)
            elif args.output:
                args.output.write_text(secret + "\n", encoding="utf-8")
            else:
                print(secret)
            return 0
        if args.mode == "passphrase":
            report = audit_passphrase(read_password(args.password_file), args.ssid)
            output_result(report, args)
            return 2 if report["strength"] in {"ضعيفة", "متوسطة"} else 0
        if args.input:
            networks = load_networks(args.input)
            warnings: list[str] = []
            source = f"json:{args.input.name}"
        elif args.mode in {"simulate", "session"}:
            networks, warnings, source = demo_networks(), [], "built-in training scenario"
        else:
            networks, warnings = scan_networks()
            source = "nmcli passive scan"
        if args.mode in {"simulate", "session"}:
            simulation = simulate(networks)
            if args.mode == "session":
                session_id = save_simulation_session(args.db, args.session_name, source, simulation)
                simulation["session_id"] = session_id
                logging.info("session_saved=true session_id=%s", session_id)
            output_result(simulation, args)
            return 0
        findings = audit_findings(networks)
        report = {"schema_version": "1.0", "source": source, "passive_only": True, "network_count": len(networks), "networks": networks, "finding_counts": {level: sum(f.severity == level for f in findings) for level in ("critical", "high", "medium", "low", "info")}, "findings": [asdict(f) for f in findings], "warnings": sorted(set(warnings)), "secrets_included": False}
        output_result(report, args)
        return 2 if report["finding_counts"]["critical"] + report["finding_counts"]["high"] else 0
    except (OSError, ValueError) as exc:
        print(f"خطأ: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
