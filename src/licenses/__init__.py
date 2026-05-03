# -*- coding: utf-8 -*-
"""
Charminles v2.0 - 许可证模块
包含国产许可证知识库和智能识别功能
"""

from .knowledge_base import (
    knowledge_base,
    ChineseLicenseKnowledgeBase,
    LicenseType,
    RiskLevel
)

from .identifier import (
    license_identifier,
    conflict_detector,
    HybridLicenseIdentifier,
    LicenseConflictDetector
)

__all__ = [
    # 知识库
    'knowledge_base',
    'ChineseLicenseKnowledgeBase',
    'LicenseType',
    'RiskLevel',
    
    # 识别器
    'license_identifier',
    'conflict_detector',
    'HybridLicenseIdentifier',
    'LicenseConflictDetector'
]
