# Wi‑Fi Lab

أداة تعليمية دفاعية موحدة لتدقيق إعدادات Wi‑Fi ومحاكاة مراحل اختبار الأمان دون تنفيذ هجمات أو إرسال حزم. صُممت للتشغيل داخل مختبر معزول أو على شبكات يملك المستخدم تصريحًا مكتوبًا لتدقيقها.

> **نطاق السلامة:** لا تنفذ الأداة deauthentication أو DoS أو Evil Twin أو MITM أو التقاط Handshake/PMKID أو WPS brute force أو كسر كلمات المرور. هذه الأنشطة تظهر فقط كحالات محظورة في المحاكاة التعليمية.

## المتطلبات

Python 3.10 أو أحدث. لا توجد اعتماديات خارجية إلزامية؛ راجع `requirements.txt`.

## الاستخدام السريع

```bash
python3 wifi_lab_unified.py --help
python3 wifi_lab_unified.py simulate --input examples/wifi_audit_fixture.json --format json
python3 wifi_lab_unified.py audit --input examples/wifi_audit_fixture.json
python3 wifi_lab_unified.py generate --length 24
```

لتسجيل جلسة تعليمية وتصدير تقرير HTML:

```bash
python3 wifi_lab_unified.py session \
  --input examples/wifi_audit_fixture.json \
  --db wifi_lab.sqlite3 \
  --session-name lesson-01 \
  --format json \
  --output session.json
python3 wifi_lab_unified.py report-html \
  --db wifi_lab.sqlite3 \
  --output wifi_lab_report.html
```

للتدقيق السلبي عبر NetworkManager، يستخدم الوضع `audit` قراءة فقط مع `nmcli` إن كان متاحًا، وإلا يمكن استخدام JSON محلي. لا يحتاج هذا الوضع إلى وضع monitor أو صلاحيات root.

## الاختبارات

```bash
python3 -m py_compile wifi_lab_unified.py tests/test_wifi_lab_unified.py
PYTHONPATH=. python3 tests/test_wifi_lab_unified.py
```

## هيكل المشروع

| المسار | الغرض |
|---|---|
| `wifi_lab_unified.py` | الأداة الموحدة |
| `tests/` | اختبارات محلية قابلة لإعادة التشغيل |
| `examples/` | بيانات fixture وتقرير HTML نموذجي |
| `docs/` | نطاق المشروع، التقييم، وتقرير التحديث |
| `WIFI_LAB_PROJECT_RULES.md` | قواعد التطوير الآمن المحلية |

## الترخيص

هذا المشروع مرخص بموجب MIT. لا يمنح الترخيص إذنًا لاختبار أنظمة لا تملكها أو لا تملك تصريحًا مكتوبًا لاختبارها.
