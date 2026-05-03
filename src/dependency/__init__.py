# -*- coding: utf-8 -*-
"""
Charminles v2.0 - 依赖模块
包含依赖树和智能消解引擎
"""

from .tree import (
    DependencyTree,
    PackageInfo,
    DependencyType,
    VersionStatus,
    DependencyConflictDetector,
    VersionParser
)

from .resolver import (
    DependencyResolver,
    ResolutionPlan,
    ResolutionSuggestion
)

__all__ = [
    # 树结构
    'DependencyTree',
    'PackageInfo',
    'DependencyType',
    'VersionStatus',
    'DependencyConflictDetector',
    'VersionParser',
    
    # 消解器
    'DependencyResolver',
    'ResolutionPlan',
    'ResolutionSuggestion'
]
