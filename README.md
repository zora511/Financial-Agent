# Financial-Agent

金融计量课程项目的阶段代码快照。系统使用 Python 实现 Agent 调度、模型接口、只读数据工具、隔离执行、结构化交卷、校验与实验记录。

## 当前阶段

- V1 已完成首轮 50 题实验，课程成绩已冻结。
- V2 在项目外完成只读观察器、交卷建议、ROA 和月度等权组合核验，以及可追溯金融证据原型（evidence_v1）。
- evidence_v1 的八个离线入口已独立复跑，现有回归通过。时间有效性、证据精度与差异定位还在改进中。
- 自动研究报告、可视化界面及 V2 正式接入属于后续规划。

## 本地演示

建议使用 Python 3.11 或以上版本。从仓库根目录运行

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe -B -X utf8 -m agent.main list
.venv\Scripts\python.exe -B -X utf8 demo.py
```

两题模拟题库的版本为 synthetic-demo-1.0。演示采用虚构代号和 14 行人工数据，输出 ROA 15%、组合收益差 -0.01（-1 个百分点），两个核验判定均为 PASS。上述演示无需 API、Docker 或课程数据。

## 目录

| 目录 | 内容 |
|---|---|
| agent/ | 首轮 Agent 核心源码 |
| runtime/python/ | 隔离执行运行环境构建配置 |
| research/evidence_v1/ | 2.0 独立离线核验原型、合成夹具和测试 |
| benchmark/ | 两题模拟任务合同，文件名兼容 V1 CLI 默认路径 |
| data/stimulated/ | 三份小规模人工模拟 CSV |
| demo.py | 读取模拟 CSV 并独立复算 |

金融原型局部回归（以 PowerShell 为例）

```powershell
python -I -B -X utf8 research/evidence_v1/check_decisions.py research/evidence_v1
python -I -B -X utf8 research/evidence_v1/check_final.py research/evidence_v1
python -I -B -X utf8 research/evidence_v1/run_lab.py
python -I -B -X utf8 research/evidence_v1/test_shadow.py
```

## 复现范围

课程授权的原始与处理数据、原正式题库、标准答案、评分细则、评分端及历史答卷和实验日志由小组本地保管。模拟题库与模拟数据独立构造。正式实验的真实模型运行需要独立配置与授权，API 凭据通过环境变量输入。
