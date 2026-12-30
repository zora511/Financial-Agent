"""Run the synthetic demos with the offline finance evidence module."""
import csv
import json
import sys
from pathlib import Path
from fractions import Fraction

root = Path(__file__).resolve().parent
sys.path.insert(0, str(root / "research/evidence_v1"))
from shadow_evidence import asset_evidence, portfolio_evidence

def rows(name):
    with (root / "data/stimulated" / name).open(encoding="utf-8", newline="") as source:
        return list(csv.DictReader(source))

assets = rows("demo_assets.csv")
for row in assets:
    row["year"] = int(row["year"])
asset_rule = dict(rule_version="asset_return_v1", denominator_basis="PERIOD_END",
                  table_unit="CNY_10K", ratio_unit="PERCENT", missing_policy="REJECT",
                  target=dict(company="DEMO_A", year=2024), as_of="2024-12-31")
asset_report = dict(company="DEMO_A", year=2024, value="15", ratio_unit="PERCENT",
                    declared_basis="PERIOD_END", denominator_value="120")
asset = asset_evidence(asset_rule, assets, asset_report)
group_rows = rows("demo_membership.csv")
membership = []
for group in ("LOW", "HIGH"):
    membership.append(dict(formation_month="2024-12", group=group,
                           members=[row["code"] for row in group_rows if row["group"] == group]))
portfolio_rule = dict(rule_version="portfolio_month_v1", groups=["LOW","HIGH"],
                      holding_months=["2025-01"], formation_map={"2024-12":"2025-01"},
                      weighting="EQUAL", delta="A_MINUS_B", ratio_unit="DECIMAL",
                      missing_policy="EXCLUDE_AND_COUNT", null_policy="FORBID")
claim = [dict(holding_month="2025-01", ratio_unit="DECIMAL", mean_a="0.01",
              mean_b="0.02", delta="-0.01", members_a=["DEMO_A","DEMO_B"],
              members_b=["DEMO_C","DEMO_D"], valid_a=["DEMO_A","DEMO_B"],
              valid_b=["DEMO_C","DEMO_D"], n_valid_a=2,n_valid_b=2,n_missing_a=0,n_missing_b=0,
              method=dict(weighting="EQUAL",delta="A_MINUS_B",missing_policy="EXCLUDE_AND_COUNT"))]
returns = rows("demo_returns.csv")
portfolio = portfolio_evidence(portfolio_rule, membership, returns, claim)
assert asset["total"] == "PASS" and Fraction(asset["recomputed"]["value"]) == 15
assert portfolio["total"] == "PASS" and Fraction(portfolio["months"][0]["delta"]) == Fraction(-1,100)
print(json.dumps({"asset": asset, "portfolio": portfolio}, ensure_ascii=False, indent=2))
