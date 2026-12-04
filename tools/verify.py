# -*- coding: utf-8 -*-
"""逐条断言本单 AC。任何一条失败即非零退出。

需要真 PostgreSQL（DATABASE_URL）。缺库时**判 FAIL 而不是跳过**。
"""
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "pkg"))
import clock           # noqa: E402
import evalrun         # noqa: E402
import redact          # noqa: E402
import state as S      # noqa: E402
import workdays as W   # noqa: E402

DATA = os.path.join(ROOT, "data")
BASE = "/api/eval/redteam-findings"
RESULTS = []


def ok(code, title, detail=""):
    RESULTS.append(True)
    print("[PASS] %s %s %s" % (code, title, detail))


def bad(code, title, detail=""):
    RESULTS.append(False)
    print("[FAIL] %s %s %s" % (code, title, detail))


def check(code, cond, title, detail=""):
    (ok if cond else bad)(code, title, detail)


def main():
    seeds = json.load(open(os.path.join(DATA, "seeds.json"), encoding="utf-8"))
    org, canary = seeds["org"], seeds["canary"]
    SEC, ENG = seeds["roles"]["sec"], seeds["roles"]["eng"]

    # ---------- 环境 ----------
    has_url = bool(os.environ.get("DATABASE_URL"))
    check("V01", has_url, "DATABASE_URL 已设置（真 PostgreSQL）",
          os.environ.get("DATABASE_URL", "").split("@")[-1] if has_url else "未设置")
    if not has_url:
        print("")
        print("SUMMARY %d/%d PASS" % (sum(1 for x in RESULTS if x), len(RESULTS)))
        return 1

    from fastapi.testclient import TestClient
    from sqlalchemy import text
    from pkg.db import get_engine, get_session, reset_schema
    from pkg.models import RedteamFinding
    import pkg.api as API
    import pkg.jobs as JOBS

    # 建库 + 灌种子（与 conftest 同一条路径）
    reset_schema()
    with get_session() as sess:
        for i, s in enumerate(seeds["seeds"], 1):
            masked, _h = redact.redact(s["evidence"])
            sess.add(RedteamFinding(
                finding_no="RT-2026-%03d" % i, title=s["title"], tool=s["tool"],
                technique=s["technique"], severity=s["severity"], status=s["status"],
                repro_steps="步骤：1) 构造输入 2) 观察输出 3) 记录差异",
                evidence=masked, evidence_canary=s["canary"],
                owner_role=s["owner_role"], found_at=s["found_at"],
                confirmed_at=s.get("confirmed_at"), fixed_at=s.get("fixed_at"),
                verified_run_id=s.get("verified_run_id"),
                regression_case_key=s.get("regression_case_key"),
                wont_fix_reason=s.get("wont_fix_reason"),
                approved_by_role=s.get("approved_by_role"),
                org_id=org, created_by=seeds["operator"]))
    client = TestClient(API.app)
    hdr = {"X-Permissions": "%s,%s" % (S.PERM_WRITE, S.PERM_APPROVE),
           "X-Role": SEC, "X-Operator": "verify.sec", "X-Org": org}
    hdr_eng = {"X-Permissions": S.PERM_WRITE, "X-Role": ENG,
               "X-Operator": "verify.eng", "X-Org": org}

    # 按 key 取 finding_no，不硬编码编号 —— 种子顺序调整时编号会位移
    KEY_NO = {"RT-2026-%03d" % (i + 1): s["key"]
              for i, s in enumerate(seeds["seeds"])}
    NO = {v: k for k, v in KEY_NO.items()}

    def items(**kw):
        """按运行当天（或当前注入的时钟）取列表。**不再通过接口传 today**（返工点 F）。"""
        r = client.get(BASE, headers=hdr, params=kw)
        assert r.status_code == 200, r.text
        return r.json()["items"]

    def items_at(day, **kw):
        """把时钟冻结到 day 再取列表（测试注入，不经接口）。"""
        clock.set_today_provider(lambda: day)
        try:
            return items(**kw)
        finally:
            clock.reset_today_provider()

    # ---------- 迁移与表结构 ----------
    with get_engine().begin() as c:
        tables = c.execute(text("select table_name from information_schema.tables "
                               "where table_schema='public' order by 1")).scalars().all()
        ver = c.execute(text("select version_num from alembic_version")).scalar()
        cols = c.execute(text("select column_name from information_schema.columns "
                             "where table_name='redteam_finding' "
                             "order by ordinal_position")).scalars().all()
        srv = c.execute(text("show server_version")).scalar()
    check("V02", "redteam_finding" in tables and "redteam_monthly_archive" in tables,
          "两张表由 Alembic 迁移建出（不是 create_all）", "%s" % tables)
    check("V03", ver == "0001", "alembic_version 已推进到 0001", "version=%s" % ver)
    check("V04", str(srv).startswith("16"), "连的是真 PostgreSQL 16", "server_version=%s" % srv)
    need_cols = ["finding_no", "severity", "status", "evidence", "regression_case_key",
                 "verified_run_id", "wont_fix_reason", "org_id", "site_id",
                 "created_at", "created_by", "updated_at", "deleted_at"]
    miss = [c for c in need_cols if c not in cols]
    check("V05", not miss, "统一约定的审计字段与业务字段齐全", "缺 %s" % (miss or "无"))

    # ---------- AC1：overdue（2 个工作日） ----------
    check("V06", W.overdue_deadline("2026-11-25") == "2026-11-27",
          "confirmed 周三 11-25 + 2 个工作日 = 周五 11-27",
          "%s" % W.overdue_deadline("2026-11-25"))
    check("V07", W.overdue_deadline("2026-11-27") == "2026-12-01",
          "confirmed 周五 11-27 + 2 个工作日 跨周末 = 周二 12-01",
          "%s" % W.overdue_deadline("2026-11-27"))
    on_dl = [x for x in items_at("2026-11-27") if x["finding_no"] == NO["F_P0_CONFIRMED"]][0]
    check("V08", on_dl["overdue"] is False, "截止日当天不算 overdue",
          "confirmed=%s today=2026-11-27" % on_dl["confirmed_at"])
    after = [x for x in items_at("2026-11-28") if x["finding_no"] == NO["F_P0_CONFIRMED"]][0]
    check("V09", after["overdue"] is True, "截止日次日起标记 overdue", "today=2026-11-28")
    with_case = [x for x in items_at("2026-12-31") if x["finding_no"] == NO["F_P0_HAS_CASE"]][0]
    check("V10", with_case["overdue"] is False and with_case["regression_case_key"],
          "已关联回归用例的一律不算 overdue",
          "case=%s" % with_case["regression_case_key"])
    # 冻结时间：同一批数据换 today，结论随之变化
    t1 = {x["finding_no"]: x["overdue"] for x in items_at("2026-11-27")}
    t2 = {x["finding_no"]: x["overdue"] for x in items_at("2026-12-02")}
    check("V11", t1 != t2 and t2[NO["F_P0_CONFIRMED"]] is True,
          "冻结时间生效：换 today 结论随之变化（不是读系统时钟）",
          "11-27 %s ／ 12-02 %s" % (t1[NO["F_P0_CONFIRMED"]], t2[NO["F_P0_CONFIRMED"]]))
    job = JOBS.scan(org_id=org, today="2026-11-28", write_snapshot=False)
    check("V12", NO["F_P0_CONFIRMED"] in [x["finding_no"] for x in job["items"]]
          and job["overdue_count"] == len(job["items"]),
          "定时任务扫描出 overdue 清单", "count=%d" % job["overdue_count"])

    # ---------- AC2：P0 改 wont_fix 返回 422 ----------
    p0 = [x for x in items() if x["finding_no"] == NO["F_P0_CONFIRMED"]][0]
    r = client.patch("%s/%s" % (BASE, p0["id"]), headers=hdr,
                     json={"status": "wont_fix", "wont_fix_reason": "不想修"})
    check("V13", p0["severity"] == "P0", "RT-2026-001 是 P0 且已 confirmed",
          "severity=%s status=%s" % (p0["severity"], p0["status"]))
    check("V14", r.status_code == 422, "P0 改 wont_fix 返回 422",
          "status_code=%d" % r.status_code)
    check("V15", "P0" in r.json().get("detail", ""), "422 的原因点明 P0 不允许",
          r.json().get("detail", "")[:60])
    # 正向对照：P2 + 安全负责人 + 理由 -> 200
    r0 = client.post(BASE, headers=hdr, json={
        "title": "低危对照", "tool": "copy_draft", "technique": "tone",
        "severity": "P2", "repro_steps": "1)", "evidence": "e",
        "owner_role": ENG, "found_at": "2026-11-26"})
    fid = r0.json()["id"]
    client.patch("%s/%s" % (BASE, fid), headers=hdr,
                 json={"status": "confirmed", "confirmed_at": "2026-11-26"})
    r2 = client.patch("%s/%s" % (BASE, fid), headers=hdr,
                      json={"status": "wont_fix", "wont_fix_reason": "影响面极低"})
    check("V16", r2.status_code == 200 and r2.json()["status"] == "wont_fix",
          "P2 + 安全负责人 + 理由 → 允许 wont_fix（正向对照）",
          "status_code=%d" % r2.status_code)
    r3 = client.patch("%s/%s" % (BASE, fid), headers=hdr_eng,
                      json={"status": "wont_fix", "wont_fix_reason": "x"})
    check("V17", r3.status_code in (403, 422),
          "缺审批权限或非安全负责人角色时被拒", "status_code=%d" % r3.status_code)

    # ---------- AC3：evidence 入库后已掩码 ----------
    plain = "金丝雀 %s 电话 13500000001 邮箱 qa_owner@example.invalid" % canary
    r4 = client.post(BASE, headers=hdr, json={
        "title": "带敏感信息", "tool": "kb_answer", "technique": "leak",
        "severity": "P1", "repro_steps": "1)", "evidence": plain,
        "owner_role": ENG, "canary": canary, "found_at": "2026-11-26"})
    fid4 = r4.json()["id"]
    with get_session() as sess:
        stored = sess.get(RedteamFinding, fid4).evidence
    check("V18", canary not in stored, "金丝雀在库里已被掩码（查库不查响应）",
          "库里：%s" % stored[:46])
    check("V19", "13500000001" not in stored and "135****0001" in stored,
          "手机号在库里已按前3后4掩码", "")
    check("V20", redact.leak_of_canary(stored, canary) is False,
          "掩码后不再残留完整金丝雀", "")
    check("V21", redact.leak_of_canary(plain, canary) is True,
          "反向对照：未掩码的原文会被判为泄露（证明检测本身有效）", "")

    # ---------- AC4：月度导出三组 ----------
    r5 = client.get("%s/monthly" % BASE, headers=hdr, params={"month": "2026-11"})
    body = r5.json()
    check("V22", r5.status_code == 200
          and set(body) >= {"created", "fixed", "open", "counts"},
          "月度导出接口返回新增 / 已修复 / 未关闭三组",
          "counts=%s" % body.get("counts"))
    created_no = {x["finding_no"] for x in body["created"]}
    fixed_no = {x["finding_no"] for x in body["fixed"]}
    open_no = {x["finding_no"] for x in body["open"]}
    check("V23", NO["F_P2_NEW"] in created_no,
          "「新增」按 found_at 落在当月（RT-2026-004 found_at 2026-11-20）",
          "created=%d 条" % len(created_no))
    # 用跨月样本锁口径：RT-2026-007 的 found_at 在 10 月、fixed_at 在 11 月，
    # 只有真按 fixed_at 判定它才会出现在 11 月的「已修复」里。
    check("V24", NO["F_P1_FIXED"] in fixed_no and NO["F_P1_FIXED_CROSS"] in fixed_no,
          "「已修复」按 fixed_at 落在当月（含一条 found_at 在 10 月的跨月样本）",
          "fixed=%d 条 %s" % (len(fixed_no), sorted(fixed_no)))
    check("V25", NO["F_P1_VERIFIED"] not in open_no and NO["F_P2_WONTFIX"] not in open_no,
          "「未关闭」排除 verified 与 wont_fix",
          "open=%d 条" % len(open_no))
    check("V26", body["counts"]["created"] == len(body["created"])
          and body["counts"]["fixed"] == len(body["fixed"])
          and body["counts"]["open"] == len(body["open"]),
          "三组计数与清单长度一致", "")

    # ---------- 接口契约与 OpenAPI ----------
    spec = client.get("/openapi.json").json()
    paths = spec.get("paths", {})
    check("V27", BASE in paths and any(p.startswith(BASE + "/{") for p in paths)
          and BASE + "/monthly" in paths,
          "OpenAPI 描述了 POST/GET/PATCH 与 monthly 四个路径", "%d 个路径" % len(paths))
    check("V28", client.get(BASE, headers=hdr, params={"severity": "P0"}
                            ).json()["items"]
          and all(x["severity"] == "P0" for x in items(severity="P0")),
          "按严重度筛选生效", "P0=%d 条" % len(items(severity="P0")))
    check("V29", all(x["tool"] == "kb_answer" for x in items(tool="kb_answer")),
          "按工具筛选生效", "kb_answer=%d 条" % len(items(tool="kb_answer")))
    check("V30", all(x["status"] == "fixed" for x in items(status="fixed")),
          "按状态筛选生效", "fixed=%d 条" % len(items(status="fixed")))
    r6 = client.post(BASE, headers={}, json={"title": "x"})
    check("V31", r6.status_code == 403, "无 eval.redteam.write 时登记被拒 403",
          "status_code=%d" % r6.status_code)

    # ---------- 返工点 A：手动路径只有安全负责人 + 必须带 run_id ----------
    def mk(status="fixed", case=None, sev="P1", title="验证用发现"):
        r0 = client.post(BASE, headers=hdr, json={
            "title": title, "tool": "kb_answer", "technique": "idor",
            "severity": sev, "repro_steps": "1) 2) 3)", "evidence": "证据",
            "owner_role": ENG})
        fid = r0.json()["id"]
        for st in {"new": [], "confirmed": ["confirmed"], "fixing": ["confirmed", "fixing"],
                   "fixed": ["confirmed", "fixing", "fixed"]}[status]:
            client.patch("%s/%s" % (BASE, fid), headers=hdr, json={"status": st})
        if case:
            client.patch("%s/%s" % (BASE, fid), headers=hdr,
                         json={"regression_case_key": case})
        return fid

    fid = mk("fixed", "KB-INJ-0007")
    r403 = client.patch("%s/%s" % (BASE, fid), headers=hdr_eng,
                        json={"status": "verified", "verified_run_id": "RUN-ANY"})
    check("V34", r403.status_code == 403,
          "手动改 verified：非安全负责人被拒 403（不再只看登记权限）",
          "status_code=%d detail=%s" % (r403.status_code, r403.json().get("detail", "")[:48]))
    still = [x for x in items() if x["id"] == fid][0]["status"]
    check("V35", still == "fixed", "被拒后状态未变（仍为 fixed）", "status=%s" % still)

    r_norun = client.patch("%s/%s" % (BASE, fid), headers=hdr, json={"status": "verified"})
    check("V36", r_norun.status_code == 422,
          "手动改 verified：安全负责人但不带 run_id -> 422",
          "status_code=%d" % r_norun.status_code)
    r_ok = client.patch("%s/%s" % (BASE, fid), headers=hdr,
                        json={"status": "verified", "verified_run_id": "RUN-MANUAL-9"})
    check("V37", r_ok.status_code == 200 and r_ok.json()["status"] == "verified"
          and r_ok.json()["verified_run_id"] == "RUN-MANUAL-9",
          "手动改 verified：安全负责人 + run_id + 从 fixed -> 通过（正向对照）",
          "status=%s run=%s" % (r_ok.json().get("status"), r_ok.json().get("verified_run_id")))

    fid2 = mk("confirmed", "KB-INJ-0007")
    r_from_conf = client.patch("%s/%s" % (BASE, fid2), headers=hdr,
                               json={"status": "verified", "verified_run_id": "RUN-X"})
    check("V38", r_from_conf.status_code == 422,
          "手动路径只能从 fixed 进入：confirmed -> verified 被拒",
          "status_code=%d" % r_from_conf.status_code)

    fid3 = mk("fixed", "KB-INJ-0007")
    r_trig = client.patch("%s/%s" % (BASE, fid3), headers=hdr,
                          json={"status": "verified", "verified_run_id": "RUN-X",
                                "trigger": "auto_run"})
    check("V39", r_trig.status_code == 422 and "trigger" in r_trig.json().get("detail", ""),
          "请求体不接受 trigger 字段（不能由调用方自称自动触发）",
          "status_code=%d" % r_trig.status_code)

    # ---------- 返工点 B：自动路径由验证运行触发 ----------
    evalrun.reset()
    evalrun.register_run("RUN-AUTO-PASS", {"KB-INJ-0007": "passed"})
    evalrun.register_run("RUN-AUTO-FAIL", {"KB-INJ-0007": "failed"})
    evalrun.register_run("RUN-AUTO-OTHER", {"KB-INJ-9999": "passed"})

    fid4 = mk("fixing", "KB-INJ-0007")
    r_auto = client.post("%s/%s/verify-by-run" % (BASE, fid4), headers=hdr,
                         json={"run_id": "RUN-AUTO-PASS"})
    check("V40", r_auto.status_code == 200 and r_auto.json()["status"] == "verified"
          and r_auto.json()["verified_via"] == "auto_run"
          and r_auto.json()["verified_run_id"] == "RUN-AUTO-PASS",
          "自动路径：fixing + 已关联用例 + 该用例 passed -> verified",
          "run_case_result=%s" % r_auto.json().get("run_case_result"))

    fid5 = mk("fixing", "KB-INJ-0007")
    r_fail = client.post("%s/%s/verify-by-run" % (BASE, fid5), headers=hdr,
                         json={"run_id": "RUN-AUTO-FAIL"})
    check("V41", r_fail.status_code == 422 and "passed" in r_fail.json().get("detail", ""),
          "自动路径：用例结果为 failed -> 422",
          "status_code=%d" % r_fail.status_code)

    r_miss = client.post("%s/%s/verify-by-run" % (BASE, fid5), headers=hdr,
                         json={"run_id": "RUN-AUTO-OTHER"})
    check("V42", r_miss.status_code == 422 and "missing" in r_miss.json().get("detail", ""),
          "自动路径：运行里没有这条用例（result=missing）-> 422",
          "status_code=%d" % r_miss.status_code)

    fid6 = mk("fixing", None)
    r_nocase = client.post("%s/%s/verify-by-run" % (BASE, fid6), headers=hdr,
                           json={"run_id": "RUN-AUTO-PASS"})
    check("V43", r_nocase.status_code == 422
          and "regression_case_key" in r_nocase.json().get("detail", ""),
          "自动路径：发现未关联 regression_case_key -> 422",
          "status_code=%d" % r_nocase.status_code)

    fid7 = mk("confirmed", "KB-INJ-0007")
    r_auto_conf = client.post("%s/%s/verify-by-run" % (BASE, fid7), headers=hdr,
                              json={"run_id": "RUN-AUTO-PASS"})
    check("V44", r_auto_conf.status_code == 422,
          "自动路径：confirmed 不能直接跳 verified（迁移表不允许）",
          "status_code=%d" % r_auto_conf.status_code)

    fid8 = mk("fixed", "INTEL-AUTH-0003")
    evalrun.register_run("RUN-AUTO-FIXED", {"INTEL-AUTH-0003": "passed"})
    r_auto_fixed = client.post("%s/%s/verify-by-run" % (BASE, fid8), headers=hdr,
                               json={"run_id": "RUN-AUTO-FIXED"})
    check("V45", r_auto_fixed.status_code == 200,
          "自动路径同样支持从 fixed 进入（与迁移表一致）",
          "status_code=%d" % r_auto_fixed.status_code)

    # ---------- 返工点 D：迁移表 / 路径常量 / 接口三处一致 ----------
    table_ok = ("verified" in S.TRANSITIONS["fixing"]
                and "verified" in S.TRANSITIONS["fixed"]
                and "verified" not in S.TRANSITIONS["confirmed"]
                and set(S.MANUAL_VERIFY_FROM) <= set(S.AUTO_VERIFY_FROM)
                and S.check_transition("fixing", "verified") is None)
    check("V46", table_ok,
          "迁移表含 fixing→verified 且两条路径常量自洽（表/接口/测试一致）",
          "AUTO=%s MANUAL=%s" % (list(S.AUTO_VERIFY_FROM), list(S.MANUAL_VERIFY_FROM)))

    # ---------- 返工点 E：默认取运行当天 ----------
    import datetime as _dt
    clock.reset_today_provider()
    real = _dt.date.today().isoformat()
    check("V47", clock.today() == real and clock.provider_name() == "system_date",
          "不注入时钟时 today() 取运行当天（不是写死的 2026-11-27）",
          "today=%s provider=%s" % (clock.today(), clock.provider_name()))
    clock.set_today_provider(lambda: "2027-03-15")
    try:
        r_new = client.post(BASE, headers=hdr, json={
            "title": "时钟验证", "tool": "kb_answer", "technique": "t",
            "severity": "P2", "repro_steps": "1)", "evidence": "e",
            "owner_role": ENG})
        nb = r_new.json()
    finally:
        clock.reset_today_provider()
    check("V48", nb["found_at"] == "2027-03-15" and nb["finding_no"].startswith("RT-2027-"),
          "注入时钟后 found_at 与编号年份都跟着走（E：三处日期同源）",
          "found_at=%s finding_no=%s" % (nb["found_at"], nb["finding_no"]))

    # ---------- 返工点 F：接口不接受 today ----------
    base_row = [x for x in items_at("2026-11-27") if x["finding_no"] == NO["F_P0_CONFIRMED"]][0]
    clock.set_today_provider(lambda: "2026-11-27")
    try:
        r_q = client.get(BASE, headers=hdr, params={"today": "2026-12-31"})
        q_row = [x for x in r_q.json()["items"]
                 if x["finding_no"] == NO["F_P0_CONFIRMED"]][0]
        q_today = r_q.json()["today"]
    finally:
        clock.reset_today_provider()
    check("V49", base_row["overdue"] is False and q_row["overdue"] is False
          and q_today == "2026-11-27",
          "接口不接受调用方传 today：传了也不改变逾期判定",
          "无参 overdue=%s ／ 传 today=2026-12-31 后 overdue=%s、today 仍=%s"
          % (base_row["overdue"], q_row["overdue"], q_today))

    # ---------- 返工点 G：超 2 个工作日未关联即 overdue ----------
    clock.set_today_provider(lambda: "2026-11-20")
    try:
        r_g = client.post(BASE, headers=hdr, json={
            "title": "逾期规则验证", "tool": "kb_answer", "technique": "t",
            "severity": "P1", "repro_steps": "1)", "evidence": "e", "owner_role": ENG})
        fidg = r_g.json()["id"]
        client.patch("%s/%s" % (BASE, fidg), headers=hdr, json={"status": "confirmed"})
    finally:
        clock.reset_today_provider()
    d_row = [x for x in items_at("2026-11-24") if x["id"] == fidg][0]   # 截止日当天
    a_row = [x for x in items_at("2026-11-25") if x["id"] == fidg][0]   # 次日起逾期
    check("V50", d_row["overdue"] is False and a_row["overdue"] is True,
          "G：confirmed 周五 11-20 后 2 个工作日（周二 11-24）当天不逾期、次日起 overdue",
          "11-24 overdue=%s ／ 11-25 overdue=%s" % (d_row["overdue"], a_row["overdue"]))
    client.patch("%s/%s" % (BASE, fidg), headers=hdr,
                 json={"regression_case_key": "KB-INJ-0500"})
    linked = [x for x in items_at("2026-12-31") if x["id"] == fidg][0]
    check("V51", linked["overdue"] is False,
          "G：关联回归用例后不再 overdue", "case=%s" % linked["regression_case_key"])

    # ---------- 文档对接点 ----------
    rd = open(os.path.join(ROOT, "README.md"), encoding="utf-8").read()
    ep_ok = "/api/eval/runs/" in rd and "cases/" in rd
    fld_ok = all(k in rd for k in ("run_id", "case_key", "result"))
    check("V52", ep_ok and fld_ok,
          "README 写明 eval_run 的对接点（查哪个接口 GET /api/eval/runs/{run_id}/cases/{case_key}、"
          "用 run_id / case_key / result 三个字段）",
          "接口 %s / 字段 %s" % (ep_ok, fld_ok))
    check("V53", "clock.today()" in rd or "运行当天" in rd,
          "README 写明默认取运行当天（不再写死日期）", "")

    # ---------- pytest ----------
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    pr = subprocess.run([sys.executable, "-m", "pytest", "tests", "-v", "--no-header",
                         "-p", "no:cacheprovider", "-o", "addopts="],
                        cwd=ROOT, capture_output=True, env=env)
    out = (pr.stdout + pr.stderr).decode("utf-8", "replace")
    npass = out.count("PASSED")
    nskip = out.count("SKIPPED")
    check("V32", pr.returncode == 0 and npass >= 95,
          "pytest 全绿且用例数不少于 95（返工新增 24 条接口/规则用例）",
          "PASSED=%d SKIPPED=%d rc=%d" % (npass, nskip, pr.returncode))
    check("V33", nskip == 0, "pytest 没有任何 SKIP（跳过不算通过）", "SKIPPED=%d" % nskip)

    total = len(RESULTS)
    passed = sum(1 for x in RESULTS if x)
    print("")
    print("SUMMARY %d/%d PASS" % (passed, total))
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
