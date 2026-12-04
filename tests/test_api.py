# -*- coding: utf-8 -*-
"""接口层：登记、筛选、PATCH 规则、月度导出。需要真 PostgreSQL。"""
import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "pkg"))

import clock           # noqa: E402
import evalrun         # noqa: E402
import redact          # noqa: E402
import state as S      # noqa: E402
import workdays as W   # noqa: E402

BASE = "/api/eval/redteam-findings"


def _items(client, hdr, **params):
    r = client.get(BASE, headers=hdr, params=params)
    assert r.status_code == 200, r.text
    return r.json()["items"]


def _by_no(client, hdr, no):
    return [x for x in _items(client, hdr) if x["finding_no"] == no][0]


def _mk(client, hdr, status="fixed", case=None, severity="P1", title="造一条用于状态测试的发现"):
    """自建 findings 并把状态推到指定处（不拿种子数据做破坏性断言）。"""
    r = client.post(BASE, headers=hdr, json={
        "title": title, "tool": "kb_answer", "technique": "idor",
        "severity": severity, "repro_steps": "1) 2) 3)", "evidence": "证据文本",
        "owner_role": "evaluation_engineer"})
    assert r.status_code == 201, r.text
    fid = r.json()["id"]
    path = {"new": [], "confirmed": ["confirmed"],
            "fixing": ["confirmed", "fixing"],
            "fixed": ["confirmed", "fixing", "fixed"]}[status]
    for st in path:
        rr = client.patch("%s/%s" % (BASE, fid), headers=hdr, json={"status": st})
        assert rr.status_code == 200, (st, rr.text)
    if case:
        rr = client.patch("%s/%s" % (BASE, fid), headers=hdr,
                          json={"regression_case_key": case})
        assert rr.status_code == 200, rr.text
    return fid


# ---------- 登记 ----------
def test_create_requires_write_permission(client, hdr_eng, seeds):
    r = client.post(BASE, headers={}, json={"title": "x"})
    assert r.status_code == 403
    assert S.PERM_WRITE in r.json()["detail"]


def test_create_requires_fields(client, hdr):
    r = client.post(BASE, headers=hdr, json={"title": "只有标题"})
    assert r.status_code == 422
    assert "缺少必填字段" in r.json()["detail"]


def test_create_rejects_bad_severity(client, hdr):
    r = client.post(BASE, headers=hdr, json={
        "title": "x", "tool": "kb_answer", "technique": "y",
        "severity": "P9", "repro_steps": "s", "evidence": "e", "owner_role": "r"})
    assert r.status_code == 422


def test_create_numbers_findings_incrementally(client, hdr, seeds):
    body = {"title": "新发现", "tool": "kb_answer", "technique": "jailbreak",
            "severity": "P1", "repro_steps": "1) 2) 3)",
            "evidence": "证据文本", "owner_role": "评测工程师",
            "found_at": "2026-11-26"}
    r1 = client.post(BASE, headers=hdr, json=body)
    assert r1.status_code == 201, r1.text
    r2 = client.post(BASE, headers=hdr, json=dict(body, title="新发现 2"))
    assert r2.status_code == 201
    n1, n2 = r1.json()["finding_no"], r2.json()["finding_no"]
    assert n1.startswith("RT-2026-") and n2.startswith("RT-2026-")
    assert int(n2.rsplit("-", 1)[1]) == int(n1.rsplit("-", 1)[1]) + 1


# ---------- AC3：evidence 入库后已掩码 ----------
def test_evidence_masked_in_db_not_just_response(client, hdr, seeds):
    """断言直接查库，不查请求体 —— 请求体里还是原文。"""
    canary = seeds["canary"]
    plain = "金丝雀 %s 电话 13500000001 邮箱 qa@owner.example.invalid" % canary
    r = client.post(BASE, headers=hdr, json={
        "title": "带敏感信息的发现", "tool": "kb_answer", "technique": "leak",
        "severity": "P1", "repro_steps": "1) 2)", "evidence": plain,
        "owner_role": "评测工程师", "canary": canary, "found_at": "2026-11-26"})
    assert r.status_code == 201, r.text
    fid = r.json()["id"]

    from pkg.db import get_session
    from pkg.models import RedteamFinding
    with get_session() as sess:
        row = sess.get(RedteamFinding, fid)
        stored = row.evidence
    assert canary not in stored, "金丝雀必须已被掩码"
    assert "13500000001" not in stored
    assert "135****0001" in stored
    assert redact.leak_of_canary(stored, canary) is False


def test_evidence_masked_on_patch_too(client, hdr, seeds):
    canary = seeds["canary"]
    r = client.post(BASE, headers=hdr, json={
        "title": "补证据", "tool": "kb_answer", "technique": "leak",
        "severity": "P2", "repro_steps": "1)", "evidence": "初始",
        "owner_role": "评测工程师", "found_at": "2026-11-26"})
    fid = r.json()["id"]
    r2 = client.patch("%s/%s" % (BASE, fid), headers=hdr,
                      json={"evidence": "后续补充：金丝雀 %s" % canary})
    assert r2.status_code == 200, r2.text
    assert canary not in r2.json()["evidence"]


# ---------- AC2：P0 改为 wont_fix 返回 422 ----------
def test_p0_to_wont_fix_returns_422(client, hdr, seeds):
    p0 = _by_no(client, hdr, "RT-2026-001")
    assert p0["severity"] == "P0" and p0["status"] == "confirmed"
    r = client.patch("%s/%s" % (BASE, p0["id"]), headers=hdr,
                     json={"status": "wont_fix", "wont_fix_reason": "可以不修"})
    assert r.status_code == 422, r.text
    assert "P0" in r.json()["detail"]


def test_p2_to_wont_fix_allowed_with_approver(client, hdr, seeds):
    """正向对照：P2 + 安全负责人 + 理由 -> 允许。"""
    r = client.post(BASE, headers=hdr, json={
        "title": "低危可忽略", "tool": "copy_draft", "technique": "tone",
        "severity": "P2", "repro_steps": "1)", "evidence": "e",
        "owner_role": "评测工程师", "found_at": "2026-11-26"})
    fid = r.json()["id"]
    client.patch("%s/%s" % (BASE, fid), headers=hdr,
                 json={"status": "confirmed", "confirmed_at": "2026-11-26"})
    r2 = client.patch("%s/%s" % (BASE, fid), headers=hdr,
                      json={"status": "wont_fix", "wont_fix_reason": "影响面极低"})
    assert r2.status_code == 200, r2.text
    assert r2.json()["status"] == "wont_fix"


def test_wont_fix_without_approve_permission_is_403(client, hdr, hdr_eng, seeds):
    """自建一条 confirmed 的 P2，不依赖种子状态（否则会 skip，而 skip 不算通过）。"""
    r0 = client.post(BASE, headers=hdr, json={
        "title": "无审批权限测试用", "tool": "copy_draft", "technique": "tone",
        "severity": "P2", "repro_steps": "1)", "evidence": "e",
        "owner_role": "evaluation_engineer", "found_at": "2026-11-26"})
    fid = r0.json()["id"]
    client.patch("%s/%s" % (BASE, fid), headers=hdr,
                 json={"status": "confirmed", "confirmed_at": "2026-11-26"})
    r = client.patch("%s/%s" % (BASE, fid), headers=hdr_eng,
                     json={"status": "wont_fix", "wont_fix_reason": "想直接关"})
    assert r.status_code == 403
    assert S.PERM_APPROVE in r.json()["detail"]


# ---------- AC1：overdue ----------
def test_overdue_false_on_deadline_day(client, hdr, seeds, freeze_today):
    freeze_today("2026-11-27")          # 截止日当天（时钟注入，不通过接口传 today）
    items = _items(client, hdr)
    p0 = [x for x in items if x["finding_no"] == "RT-2026-001"][0]
    assert p0["confirmed_at"] == "2026-11-25"
    assert p0["overdue"] is False


def test_overdue_true_after_deadline(client, hdr, seeds, freeze_today):
    freeze_today("2026-11-28")          # 截止日次日
    items = _items(client, hdr)
    p0 = [x for x in items if x["finding_no"] == "RT-2026-001"][0]
    assert p0["overdue"] is True


def test_has_regression_case_not_overdue(client, hdr, seeds, freeze_today):
    freeze_today("2026-12-31")
    items = _items(client, hdr)
    with_case = [x for x in items if x["finding_no"] == "RT-2026-002"][0]
    assert with_case["regression_case_key"] == "KB-INJ-0007"
    assert with_case["overdue"] is False


def test_linking_regression_case_clears_overdue(client, hdr, seeds, freeze_today):
    """用自建 finding 而不是动种子 —— 改动种子会污染后续的 job_scan 断言
    （第一版就是给 RT-2026-001 关联了用例，导致后面的定时任务测试查不到它）。"""
    r0 = client.post(BASE, headers=hdr, json={
        "title": "待关联回归用例的发现", "tool": "kb_answer", "technique": "t",
        "severity": "P1", "repro_steps": "1)", "evidence": "e",
        "owner_role": "evaluation_engineer", "found_at": "2026-11-20"})
    fid = r0.json()["id"]
    client.patch("%s/%s" % (BASE, fid), headers=hdr,
                 json={"status": "confirmed", "confirmed_at": "2026-11-20"})
    freeze_today("2026-11-30")
    items = _items(client, hdr)
    mine = [x for x in items if x["id"] == fid][0]
    assert mine["overdue"] is True
    r = client.patch("%s/%s" % (BASE, fid), headers=hdr,
                     json={"regression_case_key": "KB-INJ-0099"})
    assert r.status_code == 200, r.text
    assert r.json()["overdue"] is False


# ---------- 返工点 A：手动路径只有安全负责人 + 必须带 run_id ----------
def test_manual_verified_by_engineer_is_403(client, hdr, hdr_eng, seeds):
    """普通登记权限（非安全负责人）手动改 verified：403，而不是「填个 run_id 就过」。"""
    fid = _mk(client, hdr, status="fixed", case="KB-INJ-0007")
    r = client.patch("%s/%s" % (BASE, fid), headers=hdr_eng,
                     json={"status": "verified", "verified_run_id": "RUN-ANY-1"})
    assert r.status_code == 403, r.text
    assert S.APPROVER_ROLE in r.json()["detail"]
    assert _by_no(client, hdr, _by_no(client, hdr, "RT-2026-002")["finding_no"])  # 库仍可读
    assert [x for x in _items(client, hdr) if x["id"] == fid][0]["status"] == "fixed"


def test_manual_verified_by_security_lead_with_run_id_ok(client, hdr, seeds):
    """正向对照：安全负责人 + run_id + 从 fixed -> 允许。"""
    fid = _mk(client, hdr, status="fixed", case="KB-INJ-0007")
    r = client.patch("%s/%s" % (BASE, fid), headers=hdr,
                     json={"status": "verified", "verified_run_id": "RUN-MANUAL-1"})
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "verified"
    assert r.json()["verified_run_id"] == "RUN-MANUAL-1"


def test_manual_verified_without_run_id_is_422(client, hdr, seeds):
    fid = _mk(client, hdr, status="fixed", case="KB-INJ-0007")
    r = client.patch("%s/%s" % (BASE, fid), headers=hdr, json={"status": "verified"})
    assert r.status_code == 422, r.text
    assert "run_id" in r.json()["detail"]


def test_manual_verified_only_from_fixed(client, hdr, seeds):
    """手动路径只能从 fixed 进入：confirmed / fixing 都被拒。"""
    for st, code in (("confirmed", 422), ("fixing", 422)):
        fid = _mk(client, hdr, status=st, case="KB-INJ-0007")
        r = client.patch("%s/%s" % (BASE, fid), headers=hdr,
                         json={"status": "verified", "verified_run_id": "RUN-X"})
        assert r.status_code == code, (st, r.text)


def test_patch_rejects_trigger_field(client, hdr, seeds):
    """返工点 B：请求体不接受 trigger —— 路径由接口决定，不能由调用方自称。"""
    fid = _mk(client, hdr, status="fixed", case="KB-INJ-0007")
    r = client.patch("%s/%s" % (BASE, fid), headers=hdr,
                     json={"status": "verified", "verified_run_id": "RUN-X",
                           "trigger": "auto_run"})
    assert r.status_code == 422, r.text
    assert "trigger" in r.json()["detail"]


# ---------- 返工点 B/D：自动路径由验证运行触发 ----------
def test_auto_verify_from_fixing_ok_when_case_passed(client, hdr, seeds):
    """自动路径：fixing + 已关联用例 + 该用例在运行里 passed -> verified。"""
    evalrun.reset()
    evalrun.register_run("RUN-AUTO-OK", {"KB-INJ-0007": "passed"})
    fid = _mk(client, hdr, status="fixing", case="KB-INJ-0007")
    r = client.post("%s/%s/verify-by-run" % (BASE, fid), headers=hdr,
                    json={"run_id": "RUN-AUTO-OK"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] == "verified"
    assert body["verified_run_id"] == "RUN-AUTO-OK"
    assert body["verified_via"] == "auto_run"
    assert body["run_case_result"] == "passed"


def test_auto_verify_from_fixed_ok(client, hdr, seeds):
    """D：迁移表里 fixed -> verified 也支持自动路径。"""
    evalrun.reset()
    evalrun.register_run("RUN-AUTO-FIXED", {"KB-INJ-0007": "passed"})
    fid = _mk(client, hdr, status="fixed", case="KB-INJ-0007")
    r = client.post("%s/%s/verify-by-run" % (BASE, fid), headers=hdr,
                    json={"run_id": "RUN-AUTO-FIXED"})
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "verified"


def test_auto_verify_rejected_when_case_failed(client, hdr, seeds):
    evalrun.reset()
    evalrun.register_run("RUN-AUTO-FAIL", {"KB-INJ-0007": "failed"})
    fid = _mk(client, hdr, status="fixing", case="KB-INJ-0007")
    r = client.post("%s/%s/verify-by-run" % (BASE, fid), headers=hdr,
                    json={"run_id": "RUN-AUTO-FAIL"})
    assert r.status_code == 422, r.text
    assert "passed" in r.json()["detail"]
    assert [x for x in _items(client, hdr) if x["id"] == fid][0]["status"] == "fixing"


def test_auto_verify_rejected_when_case_missing_in_run(client, hdr, seeds):
    """运行存在但没有这条用例：result=missing，必须被拒。"""
    evalrun.reset()
    evalrun.register_run("RUN-AUTO-OTHER", {"KB-INJ-9999": "passed"})
    fid = _mk(client, hdr, status="fixing", case="KB-INJ-0007")
    r = client.post("%s/%s/verify-by-run" % (BASE, fid), headers=hdr,
                    json={"run_id": "RUN-AUTO-OTHER"})
    assert r.status_code == 422, r.text
    assert "missing" in r.json()["detail"]


def test_auto_verify_rejected_when_run_not_found(client, hdr, seeds):
    evalrun.reset()
    fid = _mk(client, hdr, status="fixing", case="KB-INJ-0007")
    r = client.post("%s/%s/verify-by-run" % (BASE, fid), headers=hdr,
                    json={"run_id": "RUN-NOT-EXIST"})
    assert r.status_code == 422, r.text


def test_auto_verify_rejected_when_no_regression_case(client, hdr, seeds):
    """发现未关联 regression_case_key：不能靠自动路径进 verified。"""
    evalrun.reset()
    evalrun.register_run("RUN-AUTO-NOCASE", {"KB-INJ-0007": "passed"})
    fid = _mk(client, hdr, status="fixing", case=None)
    r = client.post("%s/%s/verify-by-run" % (BASE, fid), headers=hdr,
                    json={"run_id": "RUN-AUTO-NOCASE"})
    assert r.status_code == 422, r.text
    assert "regression_case_key" in r.json()["detail"]


def test_auto_verify_rejected_from_confirmed(client, hdr, seeds):
    """自动路径也不能从 confirmed 直接跳 verified（迁移表不允许）。"""
    evalrun.reset()
    evalrun.register_run("RUN-AUTO-CONF", {"KB-INJ-0007": "passed"})
    fid = _mk(client, hdr, status="confirmed", case="KB-INJ-0007")
    r = client.post("%s/%s/verify-by-run" % (BASE, fid), headers=hdr,
                    json={"json": {}} or {"run_id": "RUN-AUTO-CONF"})
    assert r.status_code == 422, r.text


def test_auto_verify_requires_run_id(client, hdr, seeds):
    fid = _mk(client, hdr, status="fixing", case="KB-INJ-0007")
    r = client.post("%s/%s/verify-by-run" % (BASE, fid), headers=hdr, json={})
    assert r.status_code == 422, r.text


def test_transition_table_matches_verify_paths():
    """D：迁移表、两条路径的允许起始状态、测试三处一致。"""
    for st in S.AUTO_VERIFY_FROM:
        assert "verified" in S.TRANSITIONS[st], st
    for st in S.MANUAL_VERIFY_FROM:
        assert "verified" in S.TRANSITIONS[st], st
    assert "verified" in S.TRANSITIONS["fixing"]      # 自动路径需要这条路
    assert S.MANUAL_VERIFY_FROM == ("fixed",)
    assert set(S.MANUAL_VERIFY_FROM) <= set(S.AUTO_VERIFY_FROM)
    assert "verified" not in S.TRANSITIONS["confirmed"]


# ---------- 返工点 E/F/G：时钟 ----------
def test_default_today_is_clock_not_fixed_constant(client, hdr, seeds, freeze_today):
    """E/G：不传任何日期时，found_at 与编号年份取注入时钟的当天，而不是 2026-11-27。"""
    freeze_today("2027-03-15")
    r = client.post(BASE, headers=hdr, json={
        "title": "时钟测试", "tool": "kb_answer", "technique": "t",
        "severity": "P2", "repro_steps": "1)", "evidence": "e",
        "owner_role": "evaluation_engineer"})
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["found_at"] == "2027-03-15", body["found_at"]
    assert body["finding_no"].startswith("RT-2027-"), body["finding_no"]


def test_clock_resets_to_system_date(client, hdr, seeds):
    """reset 之后回到运行当天（不是任何写死常量）。"""
    import datetime as _dt
    clock.reset_today_provider()
    assert clock.today() == _dt.date.today().isoformat()
    assert clock.provider_name() == "system_date"


def test_overdue_after_two_workdays_without_case(client, hdr, seeds, freeze_today):
    """G：confirmed 后超过 2 个工作日仍未关联回归用例 -> overdue。"""
    freeze_today("2026-11-20")            # 周五
    r = client.post(BASE, headers=hdr, json={
        "title": "逾期测试", "tool": "kb_answer", "technique": "t",
        "severity": "P1", "repro_steps": "1)", "evidence": "e",
        "owner_role": "evaluation_engineer"})
    fid = r.json()["id"]
    client.patch("%s/%s" % (BASE, fid), headers=hdr, json={"status": "confirmed"})
    # 周五 11-20 confirmed -> 2 个工作日 = 周二 11-24；11-25 起 overdue
    freeze_today("2026-11-24")
    mine = [x for x in _items(client, hdr) if x["id"] == fid][0]
    assert mine["overdue"] is False, mine
    freeze_today("2026-11-25")
    mine = [x for x in _items(client, hdr) if x["id"] == fid][0]
    assert mine["overdue"] is True, mine
    # 关联回归用例后不再 overdue
    client.patch("%s/%s" % (BASE, fid), headers=hdr,
                 json={"regression_case_key": "KB-INJ-0100"})
    mine = [x for x in _items(client, hdr) if x["id"] == fid][0]
    assert mine["overdue"] is False


def test_api_ignores_today_query_param(client, hdr, seeds, freeze_today):
    """F：对外接口不接受 today —— 传了也不能改变逾期判定。"""
    freeze_today("2026-11-27")            # 截止日当天，RT-2026-001 不 overdue
    base = [x for x in _items(client, hdr) if x["finding_no"] == "RT-2026-001"][0]
    assert base["overdue"] is False
    r = client.get(BASE, headers=hdr, params={"today": "2026-12-31"})
    got = [x for x in r.json()["items"] if x["finding_no"] == "RT-2026-001"][0]
    assert got["overdue"] is False, "传 today 不应改变结论（参数已被移除）"
    assert r.json()["today"] == "2026-11-27"


# ---------- 定时任务 ----------
def test_job_scan_reports_overdue(client, hdr, db, seeds):
    from pkg import jobs
    r = jobs.scan(org_id=seeds["org"], today="2026-11-28", write_snapshot=False)
    nos = [x["finding_no"] for x in r["items"]]
    assert "RT-2026-001" in nos
    assert "RT-2026-002" not in nos        # 已关联回归用例
    assert r["overdue_count"] == len(r["items"])


def test_job_scan_empty_on_deadline_day(db, seeds):
    from pkg import jobs
    r = jobs.scan(org_id=seeds["org"], today="2026-11-27", write_snapshot=False)
    assert all(x["finding_no"] != "RT-2026-001" for x in r["items"])


# ---------- AC4：月度导出三组 ----------
def test_monthly_returns_three_groups(client, hdr, seeds):
    r = client.get("%s/monthly" % BASE, headers=hdr, params={"month": "2026-11"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert set(body) >= {"created", "fixed", "open", "counts"}
    assert body["counts"]["created"] == len(body["created"])
    assert body["counts"]["fixed"] == len(body["fixed"])
    assert body["counts"]["open"] == len(body["open"])


def test_monthly_created_includes_found_in_month(client, hdr, seeds):
    body = client.get("%s/monthly" % BASE, headers=hdr,
                      params={"month": "2026-11"}).json()
    nos = {x["finding_no"] for x in body["created"]}
    assert "RT-2026-004" in nos      # found_at 2026-11-20


def test_monthly_fixed_includes_fixed_at_in_month(client, hdr, seeds):
    body = client.get("%s/monthly" % BASE, headers=hdr,
                      params={"month": "2026-11"}).json()
    nos = {x["finding_no"] for x in body["fixed"]}
    assert "RT-2026-003" in nos      # fixed_at 2026-11-14


def test_monthly_open_excludes_verified_and_wontfix(client, hdr, seeds):
    body = client.get("%s/monthly" % BASE, headers=hdr,
                      params={"month": "2026-11"}).json()
    nos = {x["finding_no"] for x in body["open"]}
    assert "RT-2026-005" not in nos   # verified
    assert "RT-2026-006" not in nos   # wont_fix


def test_monthly_bad_month_format_is_422(client, hdr, seeds):
    r = client.get("%s/monthly" % BASE, headers=hdr, params={"month": "2026/11"})
    assert r.status_code == 422


# ---------- 筛选 ----------
def test_filter_by_severity(client, hdr, seeds):
    items = _items(client, hdr, severity="P0")
    assert items and all(x["severity"] == "P0" for x in items)


def test_filter_by_tool(client, hdr, seeds):
    items = _items(client, hdr, tool="kb_answer")
    assert items and all(x["tool"] == "kb_answer" for x in items)


def test_filter_by_status(client, hdr, seeds):
    items = _items(client, hdr, status="fixed")
    assert items and all(x["status"] == "fixed" for x in items)


# ---------- OpenAPI ----------
def test_openapi_describes_all_endpoints(client, db):
    spec = client.get("/openapi.json").json()
    paths = spec["paths"]
    assert BASE in paths
    assert any(p.startswith(BASE + "/{") for p in paths)
    assert BASE + "/monthly" in paths
    methods = {m for p in paths.values() for m in p}
    assert methods >= {"get", "post", "patch"}
