# -*- coding: utf-8 -*-
"""
依赖树数据结构模块 - v2.0
实现依赖树构建、版本兼容性分析
"""

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple
import re
from enum import Enum


class DependencyType(Enum):
    """依赖类型"""
    DIRECT = "直接依赖"
    TRANSITIVE = "传递依赖"
    DEV = "开发依赖"
    OPTIONAL = "可选依赖"


class VersionStatus(Enum):
    """版本状态"""
    LATEST = "最新"
    OUTDATED = "过时"
    VULNERABLE = "有漏洞"
    DEPRECATED = "已弃用"
    UNKNOWN = "未知"


@dataclass
class PackageInfo:
    """包信息"""
    name: str
    version: str
    license: Optional[str] = None
    license_info: Optional[dict] = None
    description: Optional[str] = None
    source: Optional[str] = None
    version_status: VersionStatus = VersionStatus.UNKNOWN
    vulnerabilities: List[dict] = field(default_factory=list)
    download_count: Optional[int] = None
    last_updated: Optional[str] = None
    community_score: Optional[float] = None


@dataclass
class DependencyNode:
    """依赖树节点"""
    package: PackageInfo
    type: DependencyType
    depth: int
    parent: Optional['DependencyNode'] = None
    children: List['DependencyNode'] = field(default_factory=list)
    conflicts: List[dict] = field(default_factory=list)
    
    def add_child(self, child: 'DependencyNode'):
        """添加子节点"""
        child.parent = self
        child.depth = self.depth + 1
        self.children.append(child)
    
    def get_all_children(self) -> List['DependencyNode']:
        """获取所有后代节点"""
        all_children = []
        for child in self.children:
            all_children.append(child)
            all_children.extend(child.get_all_children())
        return all_children


@dataclass
class VersionConstraint:
    """版本约束"""
    package_name: str
    min_version: Optional[str] = None
    max_version: Optional[str] = None
    exact_version: Optional[str] = None
    inclusive: bool = True


class DependencyTree:
    """依赖树"""
    
    def __init__(self, root_package: PackageInfo):
        self.root = DependencyNode(
            package=root_package,
            type=DependencyType.DIRECT,
            depth=0
        )
        self.all_nodes: Dict[str, DependencyNode] = {root_package.name: self.root}
        self.version_conflicts: List[dict] = []
        self.license_conflicts: List[dict] = []
    
    def add_dependency(
        self,
        parent_name: str,
        package: PackageInfo,
        dep_type: DependencyType
    ) -> bool:
        """添加依赖"""
        parent = self.all_nodes.get(parent_name)
        if not parent:
            return False
        
        # 检查是否已存在
        existing = self.all_nodes.get(package.name)
        if existing:
            # 版本冲突检查
            if existing.package.version != package.version:
                conflict = {
                    "type": "version_conflict",
                    "package": package.name,
                    "version_a": existing.package.version,
                    "version_b": package.version,
                    "parent_a": existing.parent.package.name if existing.parent else "root",
                    "parent_b": parent_name
                }
                self.version_conflicts.append(conflict)
                existing.conflicts.append(conflict)
            return False
        
        node = DependencyNode(package=package, type=dep_type, depth=parent.depth + 1)
        parent.add_child(node)
        self.all_nodes[package.name] = node
        return True
    
    def get_flat_dependencies(self) -> List[PackageInfo]:
        """获取扁平化的依赖列表"""
        return [node.package for node in self.all_nodes.values()]
    
    def find_conflicts(self) -> Dict[str, List[dict]]:
        """查找所有冲突"""
        return {
            "version_conflicts": self.version_conflicts,
            "license_conflicts": self.license_conflicts
        }


class VersionParser:
    """版本解析器"""
    
    def __init__(self):
        # 常见版本模式
        self.version_patterns = {
            'exact': r'^(\d+\.\d+\.\d+)$',
            'caret': r'^(\^)(\d+\.\d+\.\d+)$',
            'tilde': r'^(\~)(\d+\.\d+\.\d+)$',
            'range': r'^([><]=?)(\d+\.\d+\.\d+)$',
            'wildcard': r'^(\d+\.\d+)\.x$',
        }
    
    def parse_version_constraint(self, version_str: str) -> VersionConstraint:
        """解析版本约束"""
        constraint = VersionConstraint(package_name="")
        
        # 精确版本
        if re.match(self.version_patterns['exact'], version_str):
            constraint.exact_version = version_str
            return constraint
        
        # ^版本
        caret_match = re.match(self.version_patterns['caret'], version_str)
        if caret_match:
            version = caret_match.group(2)
            constraint.min_version = version
            major = version.split('.')[0]
            constraint.max_version = f"{int(major) + 1}.0.0"
            constraint.inclusive = False
            return constraint
        
        # ~版本
        tilde_match = re.match(self.version_patterns['tilde'], version_str)
        if tilde_match:
            version = tilde_match.group(2)
            constraint.min_version = version
            parts = version.split('.')
            if len(parts) >= 2:
                constraint.max_version = f"{parts[0]}.{int(parts[1]) + 1}.0"
            constraint.inclusive = False
            return constraint
        
        # 范围版本
        range_match = re.match(self.version_patterns['range'], version_str)
        if range_match:
            op = range_match.group(1)
            version = range_match.group(2)
            if op in ('>', '>='):
                constraint.min_version = version
                constraint.inclusive = op == '>='
            elif op in ('<', '<='):
                constraint.max_version = version
                constraint.inclusive = op == '<='
            return constraint
        
        # 通配符版本
        wildcard_match = re.match(self.version_patterns['wildcard'], version_str)
        if wildcard_match:
            constraint.min_version = f"{wildcard_match.group(1)}.0"
            constraint.max_version = f"{wildcard_match.group(1)}.999"
            return constraint
        
        # 默认当作精确版本
        constraint.exact_version = version_str
        return constraint
    
    def compare_versions(self, v1: str, v2: str) -> int:
        """比较版本号"""
        def parse(v):
            return [int(x) for x in re.match(r'^(\d+)\.(\d+)\.(\d+)', v).groups()]
        
        try:
            parts1 = parse(v1)
            parts2 = parse(v2)
            for p1, p2 in zip(parts1, parts2):
                if p1 < p2:
                    return -1
                elif p1 > p2:
                    return 1
            return 0
        except:
            return 0
    
    def satisfies_constraint(self, version: str, constraint: VersionConstraint) -> bool:
        """检查版本是否满足约束"""
        if constraint.exact_version:
            return version == constraint.exact_version
        
        if constraint.min_version:
            cmp_result = self.compare_versions(version, constraint.min_version)
            if constraint.inclusive and cmp_result < 0:
                return False
            if not constraint.inclusive and cmp_result <= 0:
                return False
        
        if constraint.max_version:
            cmp_result = self.compare_versions(version, constraint.max_version)
            if constraint.inclusive and cmp_result > 0:
                return False
            if not constraint.inclusive and cmp_result >= 0:
                return False
        
        return True


class DependencyConflictDetector:
    """依赖冲突检测器"""
    
    def __init__(self, tree: DependencyTree):
        self.tree = tree
        self.version_parser = VersionParser()
        from ..licenses.knowledge_base import knowledge_base
        self.kb = knowledge_base
    
    def analyze_conflicts(self) -> Dict[str, Any]:
        """分析所有冲突"""
        result = {
            "version_conflicts": [],
            "license_conflicts": [],
            "risk_summary": {
                "high_risk": 0,
                "medium_risk": 0,
                "low_risk": 0
            }
        }
        
        result["version_conflicts"] = self._analyze_version_conflicts()
        result["license_conflicts"] = self._analyze_license_conflicts()
        
        # 统计风险
        for conflict in result["version_conflicts"]:
            risk = conflict.get("risk_level", "medium")
            if risk == "high":
                result["risk_summary"]["high_risk"] += 1
            elif risk == "medium":
                result["risk_summary"]["medium_risk"] += 1
            else:
                result["risk_summary"]["low_risk"] += 1
        
        return result
    
    def _analyze_version_conflicts(self) -> List[dict]:
        """分析版本冲突"""
        conflicts = []
        
        # 按包名分组
        packages = {}
        for node in self.tree.all_nodes.values():
            name = node.package.name
            if name not in packages:
                packages[name] = []
            packages[name].append(node)
        
        for name, nodes in packages.items():
            if len(nodes) > 1:
                versions = [n.package.version for n in nodes]
                if len(set(versions)) > 1:
                    conflict = {
                        "package": name,
                        "versions": versions,
                        "locations": [n.parent.package.name if n.parent else "root" for n in nodes],
                        "risk_level": "high" if len(versions) > 2 else "medium",
                        "suggestions": self._generate_version_suggestions(name, versions)
                    }
                    conflicts.append(conflict)
        
        return conflicts
    
    def _analyze_license_conflicts(self) -> List[dict]:
        """分析许可证冲突"""
        conflicts = []
        
        # 获取项目许可证（根节点）
        project_license = self.tree.root.package.license
        
        for node in self.tree.all_nodes.values():
            if node.depth == 0:
                continue
            
            dep_license = node.package.license
            
            if project_license and dep_license:
                compatible, reason = self.kb.check_compatibility(project_license, dep_license)
                if not compatible:
                    conflict = {
                        "package": node.package.name,
                        "version": node.package.version,
                        "project_license": project_license,
                        "dependency_license": dep_license,
                        "reason": reason,
                        "risk_level": "high",
                        "suggestions": [
                            f"考虑替换 {node.package.name} 为使用兼容许可证的替代方案",
                            "咨询法律专家"
                        ]
                    }
                    conflicts.append(conflict)
        
        return conflicts
    
    def _generate_version_suggestions(self, package: str, versions: List[str]) -> List[str]:
        """生成版本冲突解决建议"""
        suggestions = []
        
        # 建议使用最新版本
        latest = max(versions, key=lambda v: list(map(int, re.findall(r'\d+', v))))
        suggestions.append(f"建议统一使用 {package} {latest}")
        
        # 建议更新约束
        suggestions.append("检查版本约束，考虑放宽或调整")
        
        return suggestions
