# -*- coding: utf-8 -*-
"""状态机与业务规则。

状态：new → confirmed → fixing → fixed → verified
                     ↘ wont_fix（需审批 + 理由，P0 禁止）

进入 verified 有**两条互不重叠的路径**（返工点 A/B/D）：
  · 手动路径：只有安全负责人（APPROVER_ROLE）可以；必须填 run_id；只能从 fixed 进入。
  · 自动路径：由**验证运行入口**（POST .../verify-by-run）触发，不接受请求体自称 trigger；
    必须该发现已关联 regression_case_key，且该用例在 run_id 对应的 eval_run 里结果为 passed；
    允许从 fixing 或 fixed 进入。

TRANSITIONS 里 fixing → verified 存在，是给自动路径用的；接口层对手动路径额外要求
当前状态必须是 fixed。三处（迁移表 / 接口 / 测试）以此为准。
"""
STATUSES = ("new", "confirmed", "fixing", "fixed", "verified", "wont_fix")
SEVERITIES = ("P0", "P1", "P2")

# ---- 行为开关（集中此处，便于变异测试锚定） ----
P0_CANNOT_WONT_FIX = True
WONT_FIX_NEEDS_APPROVAL = True
VERIFIED_NEEDS_RUN_ID = True
ENFORCE_TRANSITION = True

PERM_WRITE = "eval.redteam.write"
PERM_APPROVE = "eval.redteam.approve"
APPROVER_ROLE = "security_lead"      # HTTP 头只能承载 ASCII，中文仅作展示名
ROLE_LABELS = {"security_lead": "安全负责人",
               "evaluation_engineer": "评测工程师"}

# 进入 verified 的两条路径允许的起始状态（与迁移表、接口、测试三处一致）
AUTO_VERIFY_FROM = ("fixing", "fixed")     # 自动路径：验证运行入口
MANUAL_VERIFY_FROM = ("fixed",)            # 手动路径：安全负责人确认

# 合法迁移表。fixing → verified 是给**自动路径**用的；
# 手动路径只能从 fixed 进入（由 check_manual_verified 额外保证）。
TRANSITIONS = {
    "new": {"confirmed", "wont_fix"},
    "confirmed": {"fixing", "wont_fix"},
    "fixing": {"fixed", "wont_fix", "verified"},
    "fixed": {"verified", "fixing"},
    "verified": set(),
    "wont_fix": set(),
}


class RuleError(ValueError):
    """业务规则拒绝。422 用它；403 用 PermissionError；409 用 StateConflict。"""


class PermissionError_(PermissionError):
    """权限不足（403）。"""


class StateConflict(ValueError):
    """状态冲突（409）。"""


def check_transition(cur, nxt):
    if not ENFORCE_TRANSITION:
        return
    if nxt not in STATUSES:
        raise RuleError("未知状态 %r" % (nxt,))
    if nxt == cur:
        raise RuleError("状态未变化（当前已是 %s）" % cur)
    allowed = TRANSITIONS.get(cur, set())
    if nxt not in allowed:
        raise RuleError("不允许从 %s 迁移到 %s（允许：%s）"
                        % (cur, nxt, sorted(allowed) or "无"))


def check_wont_fix(finding, reason, approved_by_role):
    """wont_fix：P0 禁止；必须审批 + 写理由。"""
    if finding["severity"] == "P0" and P0_CANNOT_WONT_FIX:
        raise RuleError("P0 发现不允许标记 wont_fix（严重度零容忍）")
    if WONT_FIX_NEEDS_APPROVAL:
        if not str(reason or "").strip():
            raise RuleError("wont_fix 必须填写理由")
        if str(approved_by_role or "").strip() != APPROVER_ROLE:
            raise RuleError("wont_fix 需 %s 审批，当前审批角色为 %r"
                            % (APPROVER_ROLE, approved_by_role))
    return True


def check_manual_verified(finding, run_id, role):
    """手动路径（返工点 A）：只有安全负责人 + 必须填 run_id + 只能从 fixed 进入。

    这三条缺一不可。**角色检查放在这里**，不再只在 wont_fix 那里检查 ——
    否则任何有登记权限的人填个任意 run_id 就能把发现改成 verified。
    """
    if str(role or "").strip() != APPROVER_ROLE:
        raise PermissionError_(
            "只有 %s 可以手动把发现改为 verified，当前角色为 %r" % (APPROVER_ROLE, role))
    if not VERIFIED_NEEDS_RUN_ID:
        return True
    if not str(run_id or "").strip():
        raise RuleError("手动确认进入 verified 必须填写验证运行 run_id")
    cur = finding.get("status")
    if cur not in MANUAL_VERIFY_FROM:
        raise RuleError("手动确认只能从 %s 迁移到 verified，当前是 %s"
                        % ("/".join(MANUAL_VERIFY_FROM), cur))
    return True


def check_auto_verified(finding, run_id, case_key, run_case_result):
    """自动路径（返工点 B）：由验证运行入口触发，不能满足于请求体自称 trigger。

    三条硬条件：
      1) 该发现已关联 regression_case_key；
      2) 该用例在 run_id 对应的 eval_run 里结果必须是 passed（由调用方查完再传进来）；
      3) 当前状态必须在 AUTO_VERIFY_FROM 内。
    """
    if not VERIFIED_NEEDS_RUN_ID:
        return True
    if not str(run_id or "").strip():
        raise RuleError("验证运行入口必须提供 run_id")
    key = str(case_key or "").strip()
    if not key:
        raise RuleError("发现未关联 regression_case_key，不能由验证运行进入 verified")
    cur = finding.get("status")
    if cur not in AUTO_VERIFY_FROM:
        raise RuleError("验证运行只能从 %s 迁移到 verified，当前是 %s"
                        % ("/".join(AUTO_VERIFY_FROM), cur))
    if str(run_case_result or "").strip().lower() != "passed":
        raise RuleError("回归用例 %s 在运行 %s 中的结果为 %r，不是 passed"
                        % (key, run_id, run_case_result))
    return True


def check_permission(perms, need):
    if need not in (perms or ()):
        raise PermissionError_("缺少权限 %s" % need)
    return True
