# -*- coding: utf-8 -*-
"""
国产许可证知识库模块 - v2.0
包含木兰许可证、OpenAtom等国产许可证的结构化特征库
"""

import re
from dataclasses import dataclass, field
from typing import List, Dict, Optional, Set
from enum import Enum


class LicenseType(Enum):
    """许可证类型枚举"""
    MIT_LIKE = "宽松许可"
    APACHE_LIKE = "Apache类"
    GPL_LIKE = "强Copyleft"
    LGPL_LIKE = "弱Copyleft"
    MPL_LIKE = "MPL类"
    AGPL_LIKE = "AGPL类"
    MULAN = "木兰系列"
    OPENATOM = "OpenAtom系列"
    UNKNOWN = "未知"


class RiskLevel(Enum):
    """风险等级"""
    LOW = "低风险"
    MEDIUM = "中风险"
    HIGH = "高风险"
    CRITICAL = "严重风险"


@dataclass
class LicenseFeature:
    """许可证特征"""
    keywords: List[str] = field(default_factory=list)
    patterns: List[str] = field(default_factory=list)
    obligations: List[str] = field(default_factory=list)
    permissions: List[str] = field(default_factory=list)
    prohibitions: List[str] = field(default_factory=list)


@dataclass
class LicenseInfo:
    """许可证完整信息"""
    id: str
    name: str
    type: LicenseType
    risk_level: RiskLevel
    version: str
    description: str
    features: LicenseFeature
    compatible_with: List[str] = field(default_factory=list)
    incompatible_with: List[str] = field(default_factory=list)
    commercial_use: bool = True
    source_code_required: bool = False


class ChineseLicenseKnowledgeBase:
    """国产许可证知识库"""
    
    def __init__(self):
        self.licenses: Dict[str, LicenseInfo] = {}
        self._initialize_knowledge_base()
        
    def _initialize_knowledge_base(self):
        """初始化国产许可证知识库"""
        
        # 木兰许可证 v1
        self._add_license(
            LicenseInfo(
                id="MulanPSL-1.0",
                name="木兰宽松许可证 v1.0",
                type=LicenseType.MULAN,
                risk_level=RiskLevel.LOW,
                version="1.0",
                description="基于MIT修改的国产宽松许可证，适合商业使用",
                features=LicenseFeature(
                    keywords=["木兰", "Mulan", "MulanPSL", "宽松许可"],
                    patterns=[
                        r"MulanPSL-1\.0",
                        r"木兰宽松许可证",
                        r"Copyright.*Institute of Software Chinese Academy of Sciences"
                    ],
                    obligations=["保留版权声明", "保留许可证文本"],
                    permissions=["商业使用", "修改", "分发", "私有使用"],
                    prohibitions=["商标使用", "保证使用"]
                ),
                compatible_with=["MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause"],
                commercial_use=True,
                source_code_required=False
            )
        )
        
        # 木兰许可证 v2
        self._add_license(
            LicenseInfo(
                id="MulanPSL-2.0",
                name="木兰宽松许可证 v2.0",
                type=LicenseType.MULAN,
                risk_level=RiskLevel.LOW,
                version="2.0",
                description="改进的木兰宽松许可证，与Apache 2.0更兼容",
                features=LicenseFeature(
                    keywords=["木兰", "Mulan", "MulanPSL", "2.0"],
                    patterns=[
                        r"MulanPSL-2\.0",
                        r"Mulan Public License",
                        r"木兰公共许可证"
                    ],
                    obligations=["保留版权声明", "保留许可证文本", "声明变更"],
                    permissions=["商业使用", "修改", "分发", "专利授权"],
                    prohibitions=["商标使用"]
                ),
                compatible_with=["Apache-2.0", "MIT", "BSD-2-Clause", "BSD-3-Clause"],
                commercial_use=True,
                source_code_required=False
            )
        )
        
        # OpenAtom许可证
        self._add_license(
            LicenseInfo(
                id="OpenAtom-1.0",
                name="OpenAtom许可证 v1.0",
                type=LicenseType.OPENATOM,
                risk_level=RiskLevel.LOW,
                version="1.0",
                description="OpenAtom开源社区许可证",
                features=LicenseFeature(
                    keywords=["OpenAtom", "开放原子"],
                    patterns=[r"OpenAtom.*License", r"开放原子开源许可证"],
                    obligations=["保留版权声明"],
                    permissions=["商业使用", "修改", "分发"],
                    prohibitions=[]
                ),
                compatible_with=["MIT", "Apache-2.0"],
                commercial_use=True,
                source_code_required=False
            )
        )
        
        # 木兰公共许可证（更强约束）
        self._add_license(
            LicenseInfo(
                id="MulanPubL-2.0",
                name="木兰公共许可证 v2.0",
                type=LicenseType.MULAN,
                risk_level=RiskLevel.MEDIUM,
                version="2.0",
                description="木兰公共许可证，具有弱Copyleft特性",
                features=LicenseFeature(
                    keywords=["MulanPubL", "木兰公共", "Copyleft"],
                    patterns=[r"MulanPubL-2\.0", r"木兰公共许可证"],
                    obligations=["保留版权声明", "共享修改", "使用相同许可证"],
                    permissions=["商业使用", "修改", "分发"],
                    prohibitions=["改变许可证"]
                ),
                compatible_with=["MPL-2.0"],
                commercial_use=True,
                source_code_required=True
            )
        )
        
        # 标准开源许可证（用于兼容性分析）
        self._add_standard_licenses()
    
    def _add_standard_licenses(self):
        """添加标准开源许可证"""
        
        licenses = [
            ("MIT", "MIT许可证", LicenseType.MIT_LIKE, RiskLevel.LOW, True, False),
            ("Apache-2.0", "Apache许可证 2.0", LicenseType.APACHE_LIKE, RiskLevel.LOW, True, False),
            ("BSD-2-Clause", "BSD 2-Clause", LicenseType.MIT_LIKE, RiskLevel.LOW, True, False),
            ("BSD-3-Clause", "BSD 3-Clause", LicenseType.MIT_LIKE, RiskLevel.LOW, True, False),
            ("GPL-2.0", "GPL 2.0", LicenseType.GPL_LIKE, RiskLevel.HIGH, True, True),
            ("GPL-3.0", "GPL 3.0", LicenseType.GPL_LIKE, RiskLevel.HIGH, True, True),
            ("LGPL-2.1", "LGPL 2.1", LicenseType.LGPL_LIKE, RiskLevel.MEDIUM, True, True),
            ("AGPL-3.0", "AGPL 3.0", LicenseType.AGPL_LIKE, RiskLevel.CRITICAL, True, True),
            ("MPL-2.0", "MPL 2.0", LicenseType.MPL_LIKE, RiskLevel.MEDIUM, True, True),
        ]
        
        for lic_id, name, typ, risk, commercial, source_req in licenses:
            self._add_license(LicenseInfo(
                id=lic_id,
                name=name,
                type=typ,
                risk_level=risk,
                version="1.0",
                description=name,
                features=LicenseFeature(),
                commercial_use=commercial,
                source_code_required=source_req
            ))
    
    def _add_license(self, license_info: LicenseInfo):
        """添加许可证到知识库"""
        self.licenses[license_info.id] = license_info
        self.licenses[license_info.name] = license_info
        
    def get_license(self, identifier: str) -> Optional[LicenseInfo]:
        """获取许可证信息"""
        for key in self.licenses:
            if identifier in key or key in identifier:
                return self.licenses[key]
        return None
        
    def identify_by_text(self, text: str) -> List[tuple[LicenseInfo, float]]:
        """通过文本识别许可证，返回匹配结果和置信度"""
        results = []
        
        for lic_id, license_info in self.licenses.items():
            confidence = 0.0
            
            # 检查关键词匹配
            for keyword in license_info.features.keywords:
                if keyword in text:
                    confidence += 0.15
            
            # 检查正则表达式匹配
            for pattern in license_info.features.patterns:
                if re.search(pattern, text, re.IGNORECASE):
                    confidence += 0.25
            
            if confidence > 0:
                results.append((license_info, min(confidence, 1.0)))
        
        return sorted(results, key=lambda x: x[1], reverse=True)
    
    def check_compatibility(self, license_a: str, license_b: str) -> tuple[bool, str]:
        """检查两个许可证的兼容性"""
        lic_a = self.get_license(license_a)
        lic_b = self.get_license(license_b)
        
        if not lic_a or not lic_b:
            return False, "无法识别的许可证"
        
        # 兼容性规则
        if lic_a.id in lic_b.compatible_with:
            return True, f"{lic_a.name} 与 {lic_b.name} 兼容"
        
        # 检查类型兼容性
        incompatible_pairs = [
            (LicenseType.GPL_LIKE, LicenseType.APACHE_LIKE),
            (LicenseType.AGPL_LIKE, LicenseType.MIT_LIKE),
        ]
        
        for (type_a, type_b) in incompatible_pairs:
            if (lic_a.type == type_a and lic_b.type == type_b) or (lic_a.type == type_b and lic_b.type == type_a):
                return False, f"{lic_a.name} 与 {lic_b.name} 存在许可证兼容性冲突"
        
        return True, "许可证兼容"


# 全局知识库实例
knowledge_base = ChineseLicenseKnowledgeBase()
