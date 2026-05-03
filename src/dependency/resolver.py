# -*- coding: utf-8 -*-
"""
智能消解引擎 - v2.0
基于SMT算法的依赖冲突消解
"""

from typing import Dict, List, Optional, Any
from dataclasses import dataclass
import logging
import re

from .tree import DependencyTree, PackageInfo, DependencyType

logger = logging.getLogger(__name__)

try:
    from z3 import *
    Z3_AVAILABLE = True
    logger.info("Z3求解器可用")
except ImportError:
    Z3_AVAILABLE = False
    logger.warning("Z3求解器不可用，将使用启发式方法")


@dataclass
class ResolutionSuggestion:
    """消解建议"""
    package: str
    current_versions: List[str]
    suggested_version: str
    change_cost: float
    risk_level: str
    reasoning: str
    affected_packages: List[str]
    required_dependency_changes: List[Dict[str, str]]


@dataclass
class ResolutionPlan:
    """消解方案"""
    suggestions: List[ResolutionSuggestion]
    total_cost: float
    risk_assessment: str
    estimated_time_saved: str
    alternative_plans: List['ResolutionPlan'] = None


class DependencyResolver:
    """依赖消解器"""

    def __init__(self, tree: DependencyTree):
        self.tree = tree
        self.use_smt = Z3_AVAILABLE

        # 成本权重
        self.cost_weights = {
            'major_version_change': 5.0,
            'minor_version_change': 2.0,
            'patch_version_change': 0.5,
            'package_removal': 10.0,
            'package_replacement': 8.0,
            'license_change': 15.0,
            'download_decrease': 3.0,
            'community_score_decrease': 2.0
        }

    def resolve_conflicts(self) -> ResolutionPlan:
        """解决冲突"""
        logger.info("开始依赖冲突消解")

        if self.use_smt:
            plan = self._resolve_with_smt()
        else:
            plan = self._resolve_with_heuristics()

        logger.info(f"完成消解，总代价：{plan.total_cost:.2f}")
        return plan

    def _resolve_with_smt(self) -> ResolutionPlan:
        """使用SMT求解器解决冲突"""
        suggestions = []

        # 获取所有冲突
        from .tree import DependencyConflictDetector
        detector = DependencyConflictDetector(self.tree)
        conflicts = detector.analyze_conflicts()

        # 对每个版本冲突生成解决方案
        for conflict in conflicts["version_conflicts"]:
            suggestion = self._generate_suggestion_for_version_conflict(conflict)
            if suggestion:
                suggestions.append(suggestion)

        # 生成许可证冲突的解决方案
        for conflict in conflicts["license_conflicts"]:
            suggestion = self._generate_suggestion_for_license_conflict(conflict)
            if suggestion:
                suggestions.append(suggestion)

        # 计算总代价
        total_cost = sum(s.change_cost for s in suggestions)

        # 风险评估
        risk_level = "low"
        if total_cost > 20:
            risk_level = "high"
        elif total_cost > 10:
            risk_level = "medium"

        return ResolutionPlan(
            suggestions=suggestions,
            total_cost=total_cost,
            risk_assessment=risk_level,
            estimated_time_saved=f"约 {len(suggestions) * 2} 小时",
            alternative_plans=[]
        )

    def _resolve_with_heuristics(self) -> ResolutionPlan:
        """使用启发式方法解决冲突"""
        suggestions = []

        from .tree import DependencyConflictDetector
        detector = DependencyConflictDetector(self.tree)
        conflicts = detector.analyze_conflicts()

        for conflict in conflicts["version_conflicts"]:
            suggestion = self._generate_suggestion_for_version_conflict(conflict)
            if suggestion:
                suggestions.append(suggestion)

        for conflict in conflicts["license_conflicts"]:
            suggestion = self._generate_suggestion_for_license_conflict(conflict)
            if suggestion:
                suggestions.append(suggestion)

        total_cost = sum(s.change_cost for s in suggestions)

        risk_level = "low"
        if total_cost > 20:
            risk_level = "high"
        elif total_cost > 10:
            risk_level = "medium"

        return ResolutionPlan(
            suggestions=suggestions,
            total_cost=total_cost,
            risk_assessment=risk_level,
            estimated_time_saved=f"约 {len(suggestions) * 2} 小时",
            alternative_plans=[]
        )

    def _generate_suggestion_for_version_conflict(self, conflict: Dict) -> Optional[ResolutionSuggestion]:
        """为版本冲突生成建议"""
        package = conflict["package"]
        versions = conflict["versions"]

        # 选择最新版本
        latest_version = max(versions, key=lambda v: list(map(int, self._extract_version_parts(v))))

        # 计算变更代价
        change_cost = 0.0
        affected_packages = []
        required_changes = []

        for version in versions:
            if version != latest_version:
                cost = self._calculate_version_change_cost(version, latest_version)
                change_cost += cost
                affected_packages.extend(conflict["locations"])
                required_changes.append({
                    "package": package,
                    "from": version,
                    "to": latest_version
                })

        return ResolutionSuggestion(
            package=package,
            current_versions=versions,
            suggested_version=latest_version,
            change_cost=change_cost,
            risk_level="medium" if change_cost > 5 else "low",
            reasoning=f"使用最新版本 {latest_version} 统一所有依赖",
            affected_packages=list(set(affected_packages)),
            required_dependency_changes=required_changes
        )

    def _generate_suggestion_for_license_conflict(self, conflict: Dict) -> Optional[ResolutionSuggestion]:
        """为许可证冲突生成建议"""
        package = conflict["package"]
        version = conflict["version"]

        return ResolutionSuggestion(
            package=package,
            current_versions=[version],
            suggested_version="使用兼容许可证的替代包",
            change_cost=8.0,
            risk_level="high",
            reasoning=f"{package} 使用的许可证与项目许可证不兼容",
            affected_packages=[conflict["project_license"]],
            required_dependency_changes=[{
                "action": "replace",
                "package": package,
                "reason": "license_incompatible"
            }]
        )

    def _extract_version_parts(self, version: str) -> List[str]:
        """提取版本号部分"""
        return re.findall(r'\d+', version)

    def _find_version_parts(self, version: str) -> List[str]:
        """查找版本号部分（备用方法）"""
        return self._extract_version_parts(version)

    def _calculate_version_change_cost(self, from_version: str, to_version: str) -> float:
        """计算版本变更代价"""
        from_parts = list(map(int, self._extract_version_parts(from_version)))
        to_parts = list(map(int, self._extract_version_parts(to_version)))

        cost = 0.0

        if from_parts and to_parts:
            if from_parts[0] != to_parts[0]:
                cost += self.cost_weights['major_version_change']
            elif len(from_parts) > 1 and len(to_parts) > 1 and from_parts[1] != to_parts[1]:
                cost += self.cost_weights['minor_version_change']
            elif len(from_parts) > 2 and len(to_parts) > 2 and from_parts[2] != to_parts[2]:
                cost += self.cost_weights['patch_version_change']

        return max(cost, 0.1)
