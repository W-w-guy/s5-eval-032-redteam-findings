# -*- coding: utf-8 -*-
"""可注入时钟。

口径（返工点 E/F）：
  · `today()` **默认取运行当天**（不是写死的常量）。写死 BASE_TODAY 时，不管哪天登记，
    found_at / confirmed_at / fixed_at / 编号年份 / 逾期判定全部落到同一天，
    逾期规则在真实运行中永远不生效。
  · 保留**可注入的时钟**：测试用 `set_today_provider()` 冻结时间，用 `reset_today_provider()`
    恢复。冻结只发生在进程内，不影响对外接口。
  · 对外 HTTP 接口**不接受调用方传 today** 来改变逾期判定（返工点 F）——
    API 一律走 `today()`，测试通过注入 provider 冻结。

日期运算仍全部走整数序数（不依赖 tzdata、不受时区影响），所以「截止日当天不算逾期、
次日起算逾期」这类边界在任何机器上结论都相同。
"""
import re
from datetime import date

ISO_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})$")

# 测试注入点：None 表示走运行当天
_TODAY_PROVIDER = None


def set_today_provider(fn):
    """注入「今天」的来源（测试冻结时间用）。fn 必须是无参可调用，返回 YYYY-MM-DD。"""
    global _TODAY_PROVIDER
    if not callable(fn):
        raise ClockError("today provider 必须是可调用对象，实得 %r" % (fn,))
    _TODAY_PROVIDER = fn
    return fn


def reset_today_provider():
    """恢复为运行当天。"""
    global _TODAY_PROVIDER
    _TODAY_PROVIDER = None


def provider_name():
    """当前时钟来源：system_date 或注入函数的 __name__（写进报告/断言便于核对）。"""
    if _TODAY_PROVIDER is None:
        return "system_date"
    return getattr(_TODAY_PROVIDER, "__name__", "injected")


def today():
    """今天（YYYY-MM-DD）。有注入用注入，否则取运行当天。"""
    v = _TODAY_PROVIDER() if _TODAY_PROVIDER is not None else date.today().isoformat()
    parse_day(v)                    # 格式不合法直接抛 ClockError，不静默兜底
    return v


class ClockError(ValueError):
    pass


def parse_day(s):
    """返回 (y, m, d)；格式必须是 YYYY-MM-DD。"""
    if not isinstance(s, str):
        raise ClockError("日期必须是字符串: %r" % (s,))
    m = ISO_RE.match(s)
    if not m:
        raise ClockError("日期必须是 YYYY-MM-DD: %r" % (s,))
    y, mo, d = int(m.group(1)), int(m.group(2)), int(m.group(3))
    if not (1 <= mo <= 12 and 1 <= d <= 31):
        raise ClockError("日期越界: %r" % (s,))
    return (y, mo, d)


def to_ordinal(s):
    """转成自 1970-01-01 起的天数序数（纯整数运算，不依赖 datetime/时区）。"""
    y, m, d = parse_day(s)
    if m <= 2:
        y -= 1
        m += 12
    era = (y if y >= 0 else y - 399) // 400
    yoe = y - era * 400
    doy = (153 * (m - 3) + 2) // 5 + d - 1
    doe = yoe * 365 + yoe // 4 - yoe // 100 + doy
    return era * 146097 + doe - 719468


def days_between(a, b):
    """b - a 的天数（正数表示 b 晚于 a）。"""
    return to_ordinal(b) - to_ordinal(a)


def add_days(day, n):
    """在 day 上加 n 天，返回 YYYY-MM-DD（用序数换算，避开时区）。"""
    z = to_ordinal(day) + n
    z += 719468
    era = (z if z >= 0 else z - 146096) // 146097
    doe = z - era * 146097
    yoe = (doe - doe // 1460 + doe // 36524 - doe // 146096) // 365
    y = yoe + era * 400
    doy = doe - (365 * yoe + yoe // 4 - yoe // 100)
    mp = (5 * doy + 2) // 153
    d = doy - (153 * mp + 2) // 5 + 1
    m = mp + 3 if mp < 10 else mp - 9
    return "%04d-%02d-%02d" % (y + (1 if m <= 2 else 0), m, d)


def is_expired(expires_on, today):
    """到期日当天仍有效，次日起失效。"""
    return days_between(expires_on, today) > 0
