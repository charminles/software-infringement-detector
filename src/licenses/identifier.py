# -*- coding: utf-8 -*-
"""
许可证智能识别模块 - v2.0
集成规则引擎与大模型推理能力
"""

import re
from typing import Optional, Tuple, List, Dict, Any
from dataclasses import dataclass
import logging

from .knowledge_base import knowledge_base, LicenseInfo, RiskLevel

logger = logging.getLogger(__name__)


@dataclass
class LicenseMatchResult:
    """许可证匹配结果"""
    license: Optional[LicenseInfo]
    confidence: float
    method: str
    evidence: str


class HybridLicenseIdentifier:
    """混合许可证识别器（规则引擎 + 大模型辅助）"""
    
    def __init__(self, confidence_threshold: float = 0.85):
        self.confidence_threshold = confidence_threshold
        self.use_llm_fallback = False
        self._setup_rule_engine()
    
    def _setup_rule_engine(self):
        """设置规则引擎"""
        self.license_patterns = {
            'SPDX_ID': r'(?:SPDX-License-Identifier:|License\s*:)\s*([\w\-\+\.]+)',
            'LICENSE_FILE': r'LICENSE|LICENSE\.txt|COPYING',
            'JAVASCRIPT': r'@license|@preserve|/\*\s*License',
            'PYTHON': r'__license__',
        }
    
    def identify_license(
        self,
        text: str,
        file_path: Optional[str] = None
    ) -> LicenseMatchResult:
        """
        识别许可证
        
        Args:
            text: 文件文本内容
            file_path: 文件路径（可选）
            
        Returns:
            LicenseMatchResult: 许可证匹配结果
        """
        logger.info(f"开始识别许可证: {file_path or 'text'}")
        
        # 1. 规则引擎初步匹配
        rule_result = self._rule_based_match(text, file_path)
        
        if rule_result.confidence >= self.confidence_threshold:
            logger.info(f"规则引擎匹配成功: {rule_result.license.id if rule_result.license else 'None'}")
            return rule_result
        
        # 2. 尝试基于知识库的文本匹配
        kb_matches = knowledge_base.identify_by_text(text)
        if kb_matches and kb_matches[0][1] >= 0.7:
            logger.info(f"知识库匹配成功: {kb_matches[0][0].id}")
            return LicenseMatchResult(
                license=kb_matches[0][0],
                confidence=kb_matches[0][1],
                method="知识库文本匹配",
                evidence=kb_matches[0][0].name
            )
        
        # 3. 大模型辅助识别（可选）
        if self.use_llm_fallback:
            llm_result = self._llm_assisted_match(text)
            if llm_result:
                return llm_result
        
        logger.warning("未找到匹配的许可证")
        return LicenseMatchResult(
            license=None,
            confidence=0.0,
            method="未识别",
            evidence="无法识别许可证"
        )
    
    def _rule_based_match(self, text: str, file_path: Optional[str]) -> LicenseMatchResult:
        """基于规则的许可证匹配"""
        confidence = 0.0
        matched_license = None
        evidence = ""
        
        # 检查SPDX标识符
        spdx_match = re.search(self.license_patterns['SPDX_ID'], text)
        if spdx_match:
            spdx_id = spdx_match.group(1)
            license_info = knowledge_base.get_license(spdx_id)
            if license_info:
                confidence = 0.95
                matched_license = license_info
                evidence = f"SPDX-License-Identifier: {spdx_id}"
                logger.debug(f"SPDX标识符匹配: {spdx_id}")
        
        # 检查已知许可证文本模式
        if not matched_license:
            kb_matches = knowledge_base.identify_by_text(text)
            if kb_matches:
                top_match, conf = kb_matches[0]
                if conf >= 0.6:
                    matched_license = top_match
                    confidence = conf
                    evidence = f"关键词/模式匹配: {top_match.name}"
        
        return LicenseMatchResult(
            license=matched_license,
            confidence=confidence,
            method="规则引擎" if matched_license else "规则引擎未匹配",
            evidence=evidence
        )
    
    def _llm_assisted_match(self, text: str) -> Optional[LicenseMatchResult]:
        """大模型辅助识别（可选）"""
        # 这里是占位实现，实际需要接入ChatGLM等大模型
        # 可以通过transformers库调用本地模型，或通过API调用远程模型
        logger.debug("LLM辅助识别功能需要额外配置")
        return None
    
    def identify_multiple_licenses(self, text: str) -> List[LicenseMatchResult]:
        """识别文件中的多个许可证声明"""
        results = []
        
        # 提取所有可能的许可证声明
        license_declarations = self._extract_license_declarations(text)
        
        for decl in license_declarations:
            result = self.identify_license(decl)
            if result.license:
                results.append(result)
        
        return results
    
    def _extract_license_declarations(self, text: str) -> List[str]:
        """提取文件中的许可证声明"""
        declarations = []
        
        # 常见许可证注释模式
        patterns = [
            r'/\*[\s\S]*?\*/',  # C风格注释
            r'<!--[\s\S]*?-->',  # HTML注释
            r'#[\s\S]*?(?=\n#|\n\n|$)',  # Python风格注释
            r'//[^\n]*',  # 单行注释
        ]
        
        for pattern in patterns:
            matches = re.findall(pattern, text, re.MULTILINE)
            declarations.extend(matches)
        
        return declarations


class LicenseConflictDetector:
    """文件级许可证冲突检测器"""
    
    def __init__(self):
        self.kb = knowledge_base
    
    def detect_file_conflicts(self, file_path: str, text: str) -> List[Dict[str, Any]]:
        """检测文件中的许可证冲突"""
        conflicts = []
        
        # 识别所有许可证声明
        identifier = HybridLicenseIdentifier()
        license_results = identifier.identify_multiple_licenses(text)
        identified_licenses = [r.license for r in license_results if r.license]
        
        if len(identified_licenses) <= 1:
            return conflicts
        
        # 检查所有许可证对的兼容性
        for i in range(len(identified_licenses)):
            for j in range(i + 1, len(identified_licenses)):
                lic_a = identified_licenses[i]
                lic_b = identified_licenses[j]
                
                compatible, reason = self.kb.check_compatibility(lic_a.id, lic_b.id)
                
                if not compatible:
                    conflicts.append({
                        "file_path": file_path,
                        "license_a": {
                            "id": lic_a.id,
                            "name": lic_a.name,
                            "risk_level": lic_a.risk_level.value
                        },
                        "license_b": {
                            "id": lic_b.id,
                            "name": lic_b.name,
                            "risk_level": lic_b.risk_level.value
                        },
                        "conflict_type": self._get_conflict_type(lic_a, lic_b),
                        "reason": reason,
                        "suggestions": self._generate_resolution_suggestions(lic_a, lic_b)
                    })
        
        return conflicts
    
    def _get_conflict_type(self, lic_a: LicenseInfo, lic_b: LicenseInfo) -> str:
        """确定冲突类型"""
        if lic_a.source_code_required and not lic_b.source_code_required:
            return "Copyleft传播冲突"
        elif lic_a.commercial_use != lic_b.commercial_use:
            return "商业使用冲突"
        else:
            return "许可证不兼容"
    
    def _generate_resolution_suggestions(self, lic_a: LicenseInfo, lic_b: LicenseInfo) -> List[str]:
        """生成冲突解决建议"""
        suggestions = []
        
        if lic_a.risk_level in [RiskLevel.HIGH, RiskLevel.CRITICAL]:
            suggestions.append(f"考虑替换 {lic_a.name} 为更宽松的许可证")
        elif lic_b.risk_level in [RiskLevel.HIGH, RiskLevel.CRITICAL]:
            suggestions.append(f"考虑替换 {lic_b.name} 为更宽松的许可证")
        
        suggestions.append("咨询法律专家确认合规性")
        suggestions.append("重新实现相关代码避免许可证冲突")
        
        return suggestions


# 全局实例
license_identifier = HybridLicenseIdentifier()
conflict_detector = LicenseConflictDetector()
