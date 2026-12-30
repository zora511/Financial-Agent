"""Financial-Agent 自主金融实证研究智能体。

提供基础配置、公开题库加载与任务工作区管理能力。
"""

from .config import AgentConfig
from .task_loader import TaskLoader
from .workspace import WorkspaceManager

__all__ = ["AgentConfig", "TaskLoader", "WorkspaceManager"]
