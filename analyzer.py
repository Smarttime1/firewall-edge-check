"""محرّك مراجعة دفاعي محلي من SMART TIME."""

from collections import Counter

from datetime import datetime, timezone, timedelta

import ipaddress

import json

import re

def _constant(_):
    raise ValueError("قيم الأرقام غير المحدودة أو NaN غير مدعومة.")

def _object_pairs(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("أحد كائنات JSON يحوي مفتاحاً مكرراً.")
        out[key] = value
    return out

def _json(text):
    try:
        value = json.loads(text, parse_constant=_constant, object_pairs_hook=_object_pairs)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ValueError("المدخل ليس JSON صالحاً أو يتجاوز عمق التداخل المقبول.") from exc
    return _object(value)

def _object(value):
    if not isinstance(value, dict):
        raise ValueError("توقعت كائن JSON.")
    return value

def _list(value):
    if not isinstance(value, list):
        raise ValueError("توقعت مصفوفة JSON.")
    if len(value) > 10000:
        raise ValueError("المصفوفة تتجاوز 10,000 عنصر.")
    return value

def _object_list(value):
    return [_object(item) for item in _list(value)]

def _bounded_int(value, minimum, maximum):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError(f"أحد الحقول ليس عدداً صحيحاً بين {minimum} و{maximum}.")
    return value

def _f(severity, message, fix):
    return {"severity": severity, "message": message, "fix": fix}

class _Review:
    """Keep full finding counts and prioritize severity when viewer output is bounded."""
    _LEVELS = {"info": 0, "low": 1, "medium": 2, "high": 3}
    def __init__(self):
        self.findings = []
        self.total = 0
        self.severity_counts = Counter()

    def flag(self, severity, message, fix):
        self.total += 1
        self.severity_counts[severity] += 1
        item = _f(severity, message, fix)
        if len(self.findings) < 60:
            self.findings.append(item)
        else:
            weakest = min(self._LEVELS[f["severity"]] for f in self.findings)
            if self._LEVELS[severity] > weakest:
                for i in range(len(self.findings) - 1, -1, -1):
                    if self._LEVELS[self.findings[i]["severity"]] == weakest:
                        self.findings.pop(i)
                        self.findings.append(item)
                        break

    def result(self, summary, **details):
        return {"summary": summary, "findings": self.findings,
                "details": {"total_findings": self.total, "shown_findings": len(self.findings),
                            "severity_counts": dict(self.severity_counts), **details}}

def _port_ranges(value):
    if value == "any":
        return [(1, 65535)]
    result = []
    ports = _list(value)
    if not ports:
        raise ValueError("ports لازم تكون any أو قائمة منافذ/مديات غير فارغة.")
    for p in ports:
        if type(p) is int:
            p = _bounded_int(p, 1, 65535)
            result.append((p, p))
        else:
            n = _list(p)
            if len(n) != 2:
                raise ValueError("كل مدى منافذ يحتاج بداية ونهاية.")
            a, b = (_bounded_int(v, 1, 65535) for v in n)
            if a > b:
                raise ValueError("نهاية مدى المنافذ أقل من بدايته.")
            result.append((a, b))
    return result

def _firewall(text):
    rules = _object_list(_json(text).get("rules"))
    r = _Review()
    for i, rule in enumerate(rules, 1):
        direction, action, protocol = (rule.get(k) for k in ("direction", "action", "protocol"))
        if direction not in ("inbound", "outbound") or action not in ("allow", "deny") or protocol not in ("any", "tcp", "udp", "icmp", "icmpv6"):
            raise ValueError("direction أو action أو protocol لا يطابق صيغة قاعدة الجدار المدعومة.")
        source = rule.get("source")
        if not isinstance(source, str) or "/" not in source:
            raise ValueError("حقل source يحتاج شبكة CIDR.")
        try:
            network = ipaddress.ip_network(source, strict=True)
        except ValueError as exc:
            raise ValueError("شبكة source ليست CIDR صالحاً.") from exc
        ranges = _port_ranges(rule.get("ports", "any"))
        if direction != "inbound" or action != "allow" or network.prefixlen != 0:
            continue
        sensitive = protocol in ("any", "tcp") and any(
            lo <= p <= hi for p in (22, 3389, 5900, 5432, 3306, 6379) for lo, hi in ranges
        )
        r.flag("high" if sensitive else "low", f"القاعدة {i} تسمح بالدخول من كل عناوين IPv{network.version}."
               + (" تتضمن منافذ إدارة أو بيانات شائعة." if sensitive else ""),
               "راجع الحاجة للفتح، وضيّق المصدر بعد التأكد من ترتيب القواعد وسياسات الشبكة.")
    return r.result("مراجعة قواعد الجدار الموحّدة؛ لا تحاكي ترتيبها أو قابلية الوصول الفعلية.",
                    rules=len(rules), reachability_evaluated=False)

def audit(text: str) -> dict:
    if not isinstance(text, str) or len(text) > 2_000_000:
        raise ValueError("النص المدخل غير صالح أو يتجاوز مليوني محرف.")
    return _firewall(text)
