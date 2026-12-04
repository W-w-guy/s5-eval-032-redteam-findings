# -*- coding: utf-8 -*-
"""验证运行（eval_run）查询的**接口桩**（返工点 B 的依赖）。

真实实现属另一工单（「验证运行与回归用例执行记录」，S5-EVAL 系列），本包运行时它
还没就绪，故按【统一技术约定】「依赖其他工单的接口时，用接口桩或 mock 先行」做一个
行为对齐的桩。README「与相邻工单的衔接」一节写明了对接点。

对接点（替换时只改 `query_case` 一处）
--------------------------------------
  真实接口：GET /api/eval/runs/{run_id}/cases/{case_key}
  用到的响应字段：
      run_id      string  验证运行 ID
      case_key    string  回归用例编号（等于 finding.regression_case_key）
      result      string  该用例本次执行结果：passed / failed / skipped
      finished_at string  运行结束时间（ISO8601）
  判定口径：只有 result == "passed" 才允许发现进入 verified。
  运行不存在 → 返回 None；运行存在但没有这条用例 → result 记为 "missing"。

桩的语义与真接口一致：本模块只负责「查」，不负责触发运行。
"""
RUNS = {}           # run_id -> {case_key: {"result": ..., "finished_at": ...}}

RESULT_PASSED = "passed"
RESULT_MISSING = "missing"


def reset():
    """清空桩内的运行记录（测试用）。"""
    RUNS.clear()


def register_run(run_id, cases, finished_at="2026-12-01T00:00:00Z"):
    """登记一次验证运行的结果。cases: {case_key: "passed"|"failed"|...}。"""
    RUNS[str(run_id)] = {
        str(k): {"result": str(v), "finished_at": finished_at}
        for k, v in (cases or {}).items()
    }
    return str(run_id)


def query_case(run_id, case_key):
    """查某次运行里某条回归用例的结果。

    返回 dict（含 run_id / case_key / result / finished_at）；
    运行不存在返回 None；运行存在但无该用例返回 result="missing"。
    """
    rid, key = str(run_id or ""), str(case_key or "")
    if not rid or rid not in RUNS:
        return None
    got = RUNS[rid].get(key)
    if got is None:
        return {"run_id": rid, "case_key": key,
                "result": RESULT_MISSING, "finished_at": None}
    return {"run_id": rid, "case_key": key, **got}


def passed(run_id, case_key):
    """便捷判定：该用例在该运行中是否通过（False 含「运行不存在」与「用例不在其中」）。"""
    got = query_case(run_id, case_key)
    return bool(got) and got["result"] == RESULT_PASSED
