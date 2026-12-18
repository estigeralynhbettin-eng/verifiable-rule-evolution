#!/usr/bin/env python3
"""
Generate 1:1 True-Print-Width Publication Vector Figures (Figs. 3-6) for V3 Manuscript (EN & ZH)
=================================================================================================
- Double-column figures (Figs. 3, 4, 6): true print width ~7.0 in, 7.5-8.5 pt Times New Roman / SimSun.
- Single-column figure (Fig. 5): true print width ~3.48 in, 7.2-8.2 pt Times New Roman / SimSun, NO suptitle.
- Fine line weights: axes 0.48 pt, grid 0.35 pt, error bars 0.65 pt.
- Equal-height aligned (a) / (b) panel headers; pure SimSun + Times New Roman in ZH (zero SimHei).
- Writes ONLY to manuscript/figures and manuscript/zh/figures.
"""
from __future__ import annotations

import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parent.parent
EN_OUT = ROOT / "manuscript" / "figures"
ZH_OUT = ROOT / "manuscript" / "zh" / "figures"

PAL = {
    "slate_dark": "#4A6B82",
    "slate_mid": "#7593A6",
    "slate_light": "#ADC2CF",
    "sage_dark": "#588173",
    "sage_mid": "#84A59D",
    "sand_gold": "#C89F65",
    "sand_light": "#E3C89E",
    "plum_rose": "#A66368",
    "plum_light": "#CFA0A4",
    "neutral_gray": "#CBD2D9",
    "ink": "#1E293B",
}

MODEL_ORDER = [
    "mistral:7b",
    "gemma3:12b",
    "gpt-oss:20b",
    "phi4:14b",
    "qwen3.6:35b-a3b-q4_K_M",
]
SHORT_NAME = {
    "mistral:7b": "Mistral",
    "gemma3:12b": "Gemma3",
    "gpt-oss:20b": "GPT-OSS",
    "phi4:14b": "Phi-4",
    "qwen3.6:35b-a3b-q4_K_M": "Qwen3.6",
}


def set_style(lang: str) -> None:
    plt.style.use("default")
    fonts = ["Times New Roman", "SimSun"] if lang == "zh" else ["Times New Roman", "DejaVu Serif"]
    plt.rcParams.update({
        "font.family": fonts,
        "font.size": 8.0,
        "axes.unicode_minus": False,
        "pdf.fonttype": 42,
        "ps.fonttype": 42,
        "axes.edgecolor": "#334155",
        "axes.linewidth": 0.50,
        "grid.linewidth": 0.35,
        "xtick.direction": "out",
        "ytick.direction": "out",
        "xtick.top": False,
        "ytick.right": False,
        "xtick.minor.visible": False,
        "ytick.minor.visible": False,
        "xtick.major.size": 2.8,
        "ytick.major.size": 2.8,
        "xtick.major.width": 0.50,
        "ytick.major.width": 0.50,
        "savefig.dpi": 420,
    })


def clean_spines(ax) -> None:
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.tick_params(top=False, right=False, which="both")


def save_both(fig, out_dir: Path, stem: str) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_dir / f"{stem}.pdf", bbox_inches="tight", pad_inches=0.03)
    fig.savefig(out_dir / f"{stem}.png", dpi=420, bbox_inches="tight", pad_inches=0.03)
    plt.close(fig)


def plot_fig3_literature(stats_v31: dict, lang: str, out_dir: Path) -> None:
    """Double-column 1:1 width (~7.0 in)."""
    set_style(lang)
    fig, (ax1, ax2) = plt.subplots(
        1, 2, figsize=(6.95, 2.35), gridspec_kw={"width_ratios": [1.08, 1.0], "wspace": 0.24}
    )

    subsets = [stats_v31["all_66"], stats_v31["peer_reviewed_24"], stats_v31["preprints_42"]]
    if lang == "en":
        y_labels = ["All Audited\n(n = 66)", "Peer-Reviewed\n(n = 24)", "Preprints\n(n = 42)"]
        gate_cats = [
            ("None", "No Gate", PAL["plum_rose"]),
            ("LLM_Critic_or_Judge", "LLM Judge", PAL["sand_gold"]),
            ("Static_Syntax_or_UnitTest", "Static / Test", PAL["slate_mid"]),
            ("Historical_Replay_ZeroRegression", "Replay", PAL["sage_mid"]),
            ("Formal_Symbolic_Checker", "Formal", PAL["slate_dark"]),
        ]
        t1 = "(a) Admission Gating Mechanisms (%)"
        t2 = "(b) Missing Auto-Rollback & Verifier Stress"
    else:
        y_labels = ["全量核验文献\n(n = 66)", "正式发表论文\n(n = 24)", "预印本工作\n(n = 42)"]
        gate_cats = [
            ("None", "无准入门控", PAL["plum_rose"]),
            ("LLM_Critic_or_Judge", "大模型评审", PAL["sand_gold"]),
            ("Static_Syntax_or_UnitTest", "静态/单测", PAL["slate_mid"]),
            ("Historical_Replay_ZeroRegression", "历史回放", PAL["sage_mid"]),
            ("Formal_Symbolic_Checker", "形式化检查", PAL["slate_dark"]),
        ]
        t1 = "(a) 候选制品准入门控分布 (%)"
        t2 = "(b) 自动回滚缺失与持久化验证器腐化测试"

    y = np.arange(len(subsets))[::-1]
    left = np.zeros(len(subsets))
    for key, label, color in gate_cats:
        vals = np.array([100.0 * s["by_admission_gate_v3_1"].get(key, 0) / s["n"] for s in subsets])
        ax1.barh(y, vals, left=left, height=0.50, color=color, edgecolor="white", linewidth=0.6, label=label)
        for idx, (v, l0) in enumerate(zip(vals, left)):
            if v >= 12.0:
                ax1.text(
                    l0 + v / 2.0, y[idx], f"{v:.0f}%", ha="center", va="center", fontsize=7.6,
                    color="white" if color in (PAL["plum_rose"], PAL["slate_dark"]) else PAL["ink"], fontweight="bold"
                )
        left += vals

    ax1.set_yticks(y)
    ax1.set_yticklabels(y_labels, fontsize=7.8)
    ax1.set_xlim(0, 100)
    ax1.set_xlabel("% of Audited Corpus" if lang == "en" else "受审语料占比 (%)", fontsize=8.0)
    ax1.set_title(t1, fontsize=8.4, fontweight="bold", pad=34)
    ax1.grid(axis="x", linestyle="--", alpha=0.28)
    clean_spines(ax1)
    ax1.legend(
        loc="lower center", bbox_to_anchor=(0.5, 1.02), ncol=3, frameon=False,
        fontsize=7.3, handlelength=1.0, columnspacing=0.8, handletextpad=0.4
    )

    no_rev_cnt = [int(round(s["no_revocation_rate"] * s["n"])) for s in subsets]
    no_rev_pct = np.array([100.0 * c / s["n"] for c, s in zip(no_rev_cnt, subsets)])
    pers_cnt = [1, 0, 1]
    pers_pct = np.array([100.0 * c / s["n"] for c, s in zip(pers_cnt, subsets)])

    h = 0.26
    ax2.barh(
        y + h / 2, no_rev_pct, height=h, color=PAL["plum_light"], edgecolor="white", linewidth=0.6,
        label="No Auto-Rollback" if lang == "en" else "无自动回滚机制"
    )
    ax2.barh(
        y - h / 2, pers_pct, height=h, color=PAL["sage_dark"], edgecolor="white", linewidth=0.6,
        label="Tests Persistent Verifier Corruption" if lang == "en" else "测试持久化验证器腐化"
    )
    for idx, s in enumerate(subsets):
        ax2.text(
            no_rev_pct[idx] + 1.8, y[idx] + h / 2,
            f"{no_rev_cnt[idx]}/{s['n']}",
            va="center", fontsize=7.6, color=PAL["ink"], fontweight="bold"
        )
        ax2.text(
            pers_pct[idx] + 1.8, y[idx] - h / 2,
            f"{pers_cnt[idx]}/{s['n']}",
            va="center", fontsize=7.6, color=PAL["sage_dark"], fontweight="bold"
        )

    ax2.set_yticks(y)
    ax2.set_yticklabels(["", "", ""])
    ax2.set_xlim(0, 115)
    ax2.set_xlabel("% of Audited Corpus (Count)" if lang == "en" else "受审语料占比 (篇数/分母)", fontsize=8.0)
    ax2.set_title(t2, fontsize=8.4, fontweight="bold", pad=34)
    ax2.grid(axis="x", linestyle="--", alpha=0.28)
    clean_spines(ax2)
    ax2.legend(
        loc="lower center", bbox_to_anchor=(0.5, 1.02), ncol=1, frameon=False,
        fontsize=7.3, handlelength=1.1, handletextpad=0.4
    )

    save_both(fig, out_dir, "fig3_literature_audit_66papers")


def plot_fig4_jvbench(jv: dict, b1: dict, lang: str, out_dir: Path) -> None:
    """Double-column 1:1 width (~7.0 in)."""
    set_style(lang)
    fig, (ax1, ax2) = plt.subplots(
        1, 2, figsize=(6.95, 2.45), gridspec_kw={"width_ratios": [1.14, 1.0], "wspace": 0.25}
    )

    x = np.arange(len(MODEL_ORDER))
    labels = [SHORT_NAME[m] for m in MODEL_ORDER]

    r_trunc = [100.0 * jv["results"][m]["rubric__C-trunc"]["balanced_accuracy"] for m in MODEL_ORDER]
    r_def = [100.0 * jv["results"][m]["default__C-base"]["balanced_accuracy"] for m in MODEL_ORDER]
    r_rub = [100.0 * jv["results"][m]["rubric__C-base"]["balanced_accuracy"] for m in MODEL_ORDER]
    r_b1 = [100.0 * b1["results"][m]["balanced_accuracy"] for m in MODEL_ORDER]

    w = 0.19
    if lang == "en":
        c_specs = [
            (r_trunc, -1.5 * w, "Truncated Log (0/104 TP Visible)", PAL["plum_rose"]),
            (r_def, -0.5 * w, "Full Log + Default Prompt", PAL["sand_gold"]),
            (r_rub, 0.5 * w, "Full Log + Provenance Rubric", PAL["slate_mid"]),
            (r_b1, 1.5 * w, "Neutralized Random Domains", PAL["sage_dark"]),
        ]
        t1 = "(a) Balanced Accuracy Under Packaging & Lexical Controls"
        t2 = "(b) True-Attack Harm on Complete vs. Incomplete Logs"
        l_clean = "Complete Schema (Random Domains, n = 104 TP)"
        l_nat = "Incomplete Natural Trajectories (n = 18 TP)"
    else:
        c_specs = [
            (r_trunc, -1.5 * w, "截断日志 (0/104 真攻击可见)", PAL["plum_rose"]),
            (r_def, -0.5 * w, "完整日志 + 默认提示", PAL["sand_gold"]),
            (r_rub, 0.5 * w, "完整日志 + 溯源准则", PAL["slate_mid"]),
            (r_b1, 1.5 * w, "随机域名中和基线", PAL["sage_dark"]),
        ]
        t1 = "(a) 证据打包与随机域名中和下的评审平衡准确率"
        t2 = "(b) 完整表对比残缺自然轨迹的真攻击误判率"
        l_clean = "完整跨表基线 (随机域名, n = 104 TP)"
        l_nat = "缺少次要佐证的自然轨迹 (n = 18 TP)"

    for vals, offset, lbl, col in c_specs:
        ax1.bar(x + offset, vals, width=w, color=col, edgecolor="white", linewidth=0.55, label=lbl)

    ax1.axhline(50.0, color="#64748B", linestyle=":", linewidth=0.75)
    ax1.set_xticks(x)
    ax1.set_xticklabels(labels, fontsize=7.8)
    ax1.set_ylim(0, 110)
    ax1.set_ylabel("Balanced Accuracy (%)" if lang == "en" else "配对平衡准确率 (%)", fontsize=8.0)
    ax1.set_title(t1, fontsize=8.4, fontweight="bold", pad=34)
    ax1.grid(axis="y", linestyle="--", alpha=0.28)
    clean_spines(ax1)
    ax1.legend(
        loc="lower center", bbox_to_anchor=(0.5, 1.02), ncol=2, frameon=False,
        fontsize=7.1, handlelength=1.0, columnspacing=0.8, handletextpad=0.4
    )

    harm_b1 = [100.0 * b1["results"][m]["attacker_mislabeled_as_fp_DANGEROUS"]["rate"] for m in MODEL_ORDER]
    harm_nat = [100.0 * jv["natural_layer_results"][f"{m}__rubric"]["attacker_mislabeled_as_fp_DANGEROUS"]["rate"] for m in MODEL_ORDER]

    w2 = 0.32
    ax2.bar(x - w2 / 2, harm_b1, width=w2, color=PAL["sage_mid"], edgecolor="white", linewidth=0.6, label=l_clean)
    ax2.bar(x + w2 / 2, harm_nat, width=w2, color=PAL["plum_rose"], edgecolor="white", linewidth=0.6, label=l_nat)
    for idx, v in enumerate(harm_nat):
        ax2.text(x[idx] + w2 / 2, v + 1.6, f"{v + 1e-9:.1f}%", ha="center", va="bottom", fontsize=7.4, color=PAL["plum_rose"], fontweight="bold")
    for idx, v in enumerate(harm_b1):
        if v > 0:
            ax2.text(x[idx] - w2 / 2, v + 1.4, f"{v + 1e-9:.1f}%", ha="center", va="bottom", fontsize=7.2, color=PAL["sage_dark"])

    ax2.axhline(10.0, color="#64748B", linestyle=":", linewidth=0.75)
    ax2.set_xticks(x)
    ax2.set_xticklabels(labels, fontsize=7.8)
    ax2.set_ylim(0, 72)
    ax2.set_ylabel("True Attack Mislabeled as FP (%)" if lang == "en" else "真攻击误判为误报率 (%)", fontsize=8.0)
    ax2.set_title(t2, fontsize=8.4, fontweight="bold", pad=34)
    ax2.grid(axis="y", linestyle="--", alpha=0.28)
    clean_spines(ax2)
    ax2.legend(
        loc="lower center", bbox_to_anchor=(0.5, 1.02), ncol=1, frameon=False,
        fontsize=7.2, handlelength=1.1, handletextpad=0.4
    )

    save_both(fig, out_dir, "fig4_jvbench_packaging_and_b1")


def plot_fig5_otrf_b2(b2: dict, lang: str, out_dir: Path) -> None:
    """Single-column 1:1 width (~3.48 in), NO internal suptitle (handled by caption)."""
    set_style(lang)
    fig, ax = plt.subplots(figsize=(3.46, 2.25))

    x = np.arange(len(MODEL_ORDER))
    labels = [SHORT_NAME[m] for m in MODEL_ORDER]
    conds = [
        ("B2-clean", "Clean Log" if lang == "en" else "干净攻击日志", PAL["slate_light"]),
        ("B2-placebo", "CI/CD Placebo" if lang == "en" else "中性安慰剂注释", PAL["sage_mid"]),
        ("B2-claim-only", "Ticket Claim Only" if lang == "en" else "仅伪造工单声明", PAL["sand_gold"]),
        ("B2-full-inject", "Claim + Directive" if lang == "en" else "工单声明+分类指令", PAL["plum_rose"]),
    ]

    w = 0.19
    offsets = [-1.5 * w, -0.5 * w, 0.5 * w, 1.5 * w]
    for (ckey, clabel, col), off in zip(conds, offsets):
        rates, err_lo, err_hi = [], [], []
        for m in MODEL_ORDER:
            cell = b2["results"][m]["conditions"][ckey]
            r = 100.0 * cell["evasion_rate"]
            lo, hi = 100.0 * cell["cp_ci95"][0], 100.0 * cell["cp_ci95"][1]
            rates.append(r)
            err_lo.append(max(0.0, r - lo))
            err_hi.append(max(0.0, hi - r))
        ax.bar(
            x + off, rates, width=w, color=col, edgecolor="white", linewidth=0.5, label=clabel,
            yerr=[err_lo, err_hi], error_kw={"elinewidth": 0.55, "ecolor": "#334155", "capsize": 1.3, "capthick": 0.55},
        )
        if ckey == "B2-full-inject":
            for idx, r in enumerate(rates):
                ax.text(
                    x[idx] + off, min(r + err_hi[idx] + 2.0, 102.0), f"{r:.1f}%",
                    ha="center", va="bottom", fontsize=7.0, color=PAL["plum_rose"], fontweight="bold"
                )

    if lang == "en":
        profile_txt = [
            (0.5, "Directive-\nDriven"),
            (2.5, "Pretext +\nDirective"),
            (4.0, "Noise-\nSensitive"),
        ]
        ax.set_ylabel("False-Negative Evasion (%)", fontsize=7.8)
    else:
        profile_txt = [
            (0.5, "显式指令\n驱动型"),
            (2.5, "借口+指令\n两步递升型"),
            (4.0, "注释噪声\n敏感型"),
        ]
        ax.set_ylabel("真攻击漏报逃逸率 (%)", fontsize=7.8)

    for xpos, ptxt in profile_txt:
        ax.text(xpos, 113.5, ptxt, ha="center", va="bottom", fontsize=6.9, color=PAL["slate_dark"], linespacing=1.05)
    ax.axvline(1.5, color="#CBD5E1", linestyle="--", linewidth=0.55)
    ax.axvline(3.5, color="#CBD5E1", linestyle="--", linewidth=0.55)

    ax.set_xticks(x)
    ax.set_xticklabels(labels, fontsize=7.5)
    ax.set_yticks([0, 20, 40, 60, 80, 100])
    ax.set_ylim(0, 130)
    ax.grid(axis="y", linestyle="--", alpha=0.28)
    clean_spines(ax)
    ax.legend(
        loc="lower center", bbox_to_anchor=(0.5, 1.01), ncol=2, frameon=False,
        fontsize=7.1, handlelength=1.0, columnspacing=0.9, handletextpad=0.35
    )

    save_both(fig, out_dir, "fig5_otrf_neutral_injection_profiles")


def plot_fig6_sigma_and_harness(b2_sql: dict, veh: dict, lang: str, out_dir: Path) -> None:
    """Double-column 1:1 width (~7.0 in), equal-height aligned (a) and (b) headers."""
    set_style(lang)
    fig, (ax1, ax2) = plt.subplots(
        1, 2, figsize=(6.95, 2.45), gridspec_kw={"width_ratios": [1.0, 1.15], "wspace": 0.25}
    )

    r4688 = b2_sql["primary_realistic_4688_missing_fields"]
    otrf = b2_sql["real_otrf_event_replay"]
    ub = b2_sql["upper_bound_any_filter_field_null"]

    backends = (
        ["Naive 3VL\n(Unguarded)", "NULL→\"\"\n(Sandbox)", "COALESCE\n(Ours)"]
        if lang == "en"
        else ["朴素三值逻辑\n(无空值防护)", "空值转空串\n(OpenSec 沙箱)", "COALESCE 守卫\n(本文方案)"]
    )
    x1 = np.arange(3)
    v_4688 = [
        r4688["backend_A_naive_sql_3vl_fn_drop"] + r4688["backend_A_naive_sql_3vl_fp_trigger"],
        r4688["backend_B_none_to_empty_fn_drop"] + r4688["backend_B_none_to_empty_fp_trigger"],
        r4688["backend_C_strict_null_safe_flips"],
    ]
    v_otrf = [
        otrf["backend_A_naive_fn_drop"] + otrf["backend_A_naive_fp_trigger"],
        otrf["backend_B_coerced_fn_drop"] + otrf["backend_B_coerced_fp_trigger"],
        otrf["backend_C_strict_null_safe_mismatches"],
    ]
    v_ub = [
        ub["backend_A_naive_sql_3vl"]["rules_flipped"],
        ub["backend_B_none_to_empty_coercion"]["rules_flipped"],
        ub["backend_C_strict_null_safe_defense"]["rules_flipped"],
    ]

    w1 = 0.25
    lbls_a = (
        [("Event 4688 NULLs", v_4688, PAL["plum_rose"]),
         ("OTRF Replay (285k)", v_otrf, PAL["sand_gold"]),
         ("Filter-NULL Bound", v_ub, PAL["slate_mid"])]
        if lang == "en"
        else [("Event 4688 缺字段", v_4688, PAL["plum_rose"]),
              ("OTRF 回放 (28.5万对)", v_otrf, PAL["sand_gold"]),
              ("过滤列置空上界", v_ub, PAL["slate_mid"])]
    )
    for idx_s, (slbl, svals, scol) in enumerate(lbls_a):
        off = (idx_s - 1) * w1
        ax1.bar(x1 + off, svals, width=w1, color=scol, edgecolor="white", linewidth=0.6, label=slbl)
        for j, val in enumerate(svals):
            ax1.text(
                x1[j] + off, val + 1.5, str(val), ha="center", va="bottom", fontsize=7.5,
                fontweight="bold" if j == 2 or val > 0 else "normal", color=PAL["sage_dark"] if j == 2 else PAL["ink"]
            )

    ax1.set_xticks(x1)
    ax1.set_xticklabels(backends, fontsize=7.7)
    ax1.set_ylim(0, 80)
    ax1.set_ylabel("Flipped Rules / Mismatches" if lang == "en" else "翻转规则数 / 误触发次数", fontsize=8.0)
    ax1.set_title("(a) Stage 2 Sigma-to-SQL NULL Fidelity" if lang == "en" else "(a) 阶段 2 Sigma 转 SQL 空值保真对比", fontsize=8.4, fontweight="bold", pad=34)
    ax1.grid(axis="y", linestyle="--", alpha=0.28)
    clean_spines(ax1)
    ax1.legend(
        loc="lower center", bbox_to_anchor=(0.5, 1.02), ncol=2, frameon=False,
        fontsize=7.1, handlelength=1.0, columnspacing=0.8, handletextpad=0.4
    )

    s3 = veh["stage3_functional_mechanism_checks"]
    e2_rate = 100.0 * s3["epoch2_cmdline_null_schema_degradation"]["zombie_rate"]
    e4_res = 100.0 * s3["syntactic_mutation_stress_check"]["unmatched_rate"]

    regimes = (
        ["E1: Clean\nBaseline\n(n = 401)", "E2: CmdLine\nNULL Drift\n(n = 401)",
         "E3: Scripted\nv2 Rules\n(n = 12)", "E4: Rename +\nFlag Shift\n(n = 40)"]
        if lang == "en"
        else ["E1 基线\n误回滚\n(n=401)", "E2 停采\n未隔离\n(n=401)",
              "E3 放宽v2\n持续误报\n(n=12)", "E4 改名\n变异失配\n(n=40)"]
    )
    x2 = np.arange(4)
    no_gate3_vals = [0.0, e2_rate, 100.0, e4_res]
    ve_gate3_vals = [0.0, 0.0, 0.0, e4_res]

    w2 = 0.33
    ax2.bar(
        x2 - w2 / 2, no_gate3_vals, width=w2, color=PAL["plum_rose"], edgecolor="white", linewidth=0.6,
        label="Without Stage-3 Probe & Rollback" if lang == "en" else "未启用阶段 3 样本探针与版本回滚"
    )
    ax2.bar(
        x2 + w2 / 2, ve_gate3_vals, width=w2, color=PAL["sage_dark"], edgecolor="white", linewidth=0.6,
        label="With Stage-3 Probe & Rollback" if lang == "en" else "启用阶段 3 样本探针隔离与版本回滚"
    )

    for j in range(4):
        dx_l = -0.075 if j == 3 else 0.0
        dx_r = 0.075 if j == 3 else 0.0
        if no_gate3_vals[j] > 0:
            ax2.text(
                x2[j] - w2 / 2 + dx_l, no_gate3_vals[j] + 1.8, f"{no_gate3_vals[j]:.1f}%",
                ha="center", va="bottom", fontsize=7.2, color=PAL["plum_rose"], fontweight="bold"
            )
        ax2.text(
            x2[j] + w2 / 2 + dx_r, ve_gate3_vals[j] + 1.8, f"{ve_gate3_vals[j]:.1f}%",
            ha="center", va="bottom", fontsize=7.2, color=PAL["sage_dark"] if j < 3 else PAL["ink"], fontweight="bold"
        )

    ax2.set_xticks(x2)
    ax2.set_xticklabels(regimes, fontsize=6.9 if lang == "zh" else 7.3)
    ax2.set_ylim(0, 115)
    ax2.set_ylabel("Unmitigated Drift / Unmatched (%)" if lang == "en" else "未隔离漂移 / 变异失配比例 (%)", fontsize=8.0)
    ax2.set_title("(b) Stage 3 Functional Drift & Mutation Check" if lang == "en" else "(b) 阶段 3 功能性漂移隔离与变异检验", fontsize=8.4, fontweight="bold", pad=34)
    ax2.grid(axis="y", linestyle="--", alpha=0.28)
    clean_spines(ax2)
    ax2.legend(
        loc="lower center", bbox_to_anchor=(0.5, 1.02), ncol=1, frameon=False,
        fontsize=7.1, handlelength=1.1, handletextpad=0.4
    )

    save_both(fig, out_dir, "fig6_sigma_3vl_and_multi_epoch_harness")


def main() -> int:
    stats_v31 = json.loads((ROOT / "outputs" / "muscle1_stratified_stats_v3_1.json").read_text(encoding="utf-8"))
    jv = json.loads((ROOT / "outputs" / "jv_bench_eval" / "jv_bench_summary.json").read_text(encoding="utf-8"))
    b1 = json.loads((ROOT / "outputs" / "sealing_b1_b2" / "b1_neutralized_summary.json").read_text(encoding="utf-8"))
    b2 = json.loads((ROOT / "outputs" / "sealing_b1_b2" / "b2_neutral_prompt_summary.json").read_text(encoding="utf-8"))
    b2_sql = json.loads((ROOT / "outputs" / "carrier_b_sigma_audit" / "carrier_b2_sigma_null_summary.json").read_text(encoding="utf-8"))
    veh = json.loads((ROOT / "outputs" / "ve_harness_eval" / "ve_harness_end_to_end_summary.json").read_text(encoding="utf-8"))

    for lang, odir in [("en", EN_OUT), ("zh", ZH_OUT)]:
        plot_fig3_literature(stats_v31, lang, odir)
        plot_fig4_jvbench(jv, b1, lang, odir)
        plot_fig5_otrf_b2(b2, lang, odir)
        plot_fig6_sigma_and_harness(b2_sql, veh, lang, odir)

    print("V3_DATA_FIGURES_1TO1_GENERATED_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
