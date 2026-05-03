# -*- coding: utf-8 -*-
"""
Charminles - 企业级开源知识产权检测工具 v2.0

核心功能：
- 国产许可证智能识别（木兰、OpenAtom等）
- 依赖冲突智能消解（基于SMT算法）
- IDE实时集成（FastAPI服务）
- 标准SBOM支持（SPDX、CycloneDX）
- 国内生态集成（Gitee、openEuler）
- 信通院标准合规报告
"""

__version__ = "2.0.0"
__author__ = "Charminles Team"
__copyright__ = "Copyright 2024, Open Source Compliance Group"

# 主程序入口
from .cli import main
