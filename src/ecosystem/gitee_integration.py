# -*- coding: utf-8 -*-
"""
Gitee和国内生态集成 - v2.0
对接Gitee API，获取开源项目合规数据
"""

import logging
from typing import Dict, List, Any, Optional
import httpx
import json
from datetime import datetime

logger = logging.getLogger(__name__)


class GiteeAPIClient:
    """Gitee API客户端"""

    def __init__(self, access_token: Optional[str] = None):
        self.access_token = access_token
        self.base_url = "https://gitee.com/api/v5"
        self.timeout = 30.0

    def _get_headers(self) -> Dict:
        """获取请求头"""
        headers = {
            "Accept": "application/json",
            "Content-Type": "application/json"
        }
        if self.access_token:
            headers["Authorization"] = f"token {self.access_token}"
        return headers

    async def get_repo_info(self, owner: str, repo: str) -> Optional[Dict]:
        """获取仓库信息"""
        try:
            url = f"{self.base_url}/repos/{owner}/{repo}"
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                response = await client.get(url, headers=self._get_headers())
                if response.status_code == 200:
                    return response.json()
                else:
                    logger.warning(f"获取仓库信息失败: {response.status_code}")
                    return None
        except Exception as e:
            logger.error(f"Gitee API请求错误: {e}")
            return None

    async def get_license_info(self, owner: str, repo: str) -> Optional[Dict]:
        """获取仓库许可证信息"""
        try:
            url = f"{self.base_url}/repos/{owner}/{repo}/license"
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                response = await client.get(url, headers=self._get_headers())
                if response.status_code == 200:
                    return response.json()
                else:
                    logger.debug(f"获取许可证信息失败: {response.status_code}")
                    return None
        except Exception as e:
            logger.warning(f"Gitee许可证API请求错误: {e}")
            return None

    async def get_contributors(self, owner: str, repo: str) -> List[Dict]:
        """获取仓库贡献者"""
        try:
            url = f"{self.base_url}/repos/{owner}/{repo}/contributors"
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                response = await client.get(url, headers=self._get_headers())
                if response.status_code == 200:
                    return response.json()
                else:
                    return []
        except Exception as e:
            logger.warning(f"获取贡献者失败: {e}")
            return []


class OpenEulerComplianceSynchronizer:
    """openEuler合规数据同步器"""

    def __init__(self):
        self.openeuler_licenses = [
            "MulanPSL-1.0",
            "MulanPSL-2.0",
            "Apache-2.0",
            "MIT",
            "BSD-3-Clause"
        ]

    def update_license_knowledge_base(self) -> List[Dict]:
        """更新许可证知识库"""
        try:
            # 模拟从openEuler获取最新许可证数据
            licenses_data = [
                {
                    "id": "MulanPSL-2.0",
                    "name": "木兰宽松许可证 第2版",
                    "type": "permissive",
                    "risk_level": "low",
                    "commercial_use": True,
                    "source_code_required": False
                },
                {
                    "id": "MulanPubL-2.0",
                    "name": "木兰公共许可证 第2版",
                    "type": "weak-copyleft",
                    "risk_level": "medium",
                    "commercial_use": True,
                    "source_code_required": True
                },
                {
                    "id": "OpenAtom-1.0",
                    "name": "OpenAtom许可证 第1版",
                    "type": "permissive",
                    "risk_level": "low",
                    "commercial_use": True,
                    "source_code_required": False
                }
            ]

            return licenses_data
        except Exception as e:
            logger.error(f"更新许可证知识库失败: {e}")
            return []

    def get_compatibility_matrix(self) -> Dict[str, List[str]]:
        """获取openEuler许可证兼容性矩阵"""
        return {
            "MulanPSL-2.0": ["MIT", "Apache-2.0", "BSD-3-Clause", "MulanPSL-1.0"],
            "Apache-2.0": ["MulanPSL-2.0", "MIT", "BSD-3-Clause"],
            "MIT": ["MulanPSL-2.0", "Apache-2.0", "BSD-3-Clause"]
        }


class EcosystemAdapter:
    """国内生态适配器"""

    def __init__(self, config: Dict):
        self.config = config
        self.gitee_client = GiteeAPIClient(config.get('gitee_access_token'))
        self.openeuler_sync = OpenEulerComplianceSynchronizer()

    async def analyze_gitee_repo(self, owner: str, repo: str) -> Dict:
        """分析Gitee仓库"""
        try:
            repo_info = await self.gitee_client.get_repo_info(owner, repo)
            license_info = await self.gitee_client.get_license_info(owner, repo)
            contributors = await self.gitee_client.get_contributors(owner, repo)

            analysis = {
                "platform": "gitee",
                "owner": owner,
                "repo": repo,
                "timestamp": datetime.now().isoformat(),
                "repository_info": repo_info,
                "license_info": license_info,
                "contributor_count": len(contributors),
                "china_compliant": self._check_china_compliance(license_info)
            }

            return analysis
        except Exception as e:
            logger.error(f"分析Gitee仓库失败: {e}")
            return {
                "platform": "gitee",
                "owner": owner,
                "repo": repo,
                "error": str(e)
            }

    def _check_china_compliance(self, license_info: Optional[Dict]) -> bool:
        """检查是否符合中国开源规范"""
        if not license_info:
            return False

        license_key = license_info.get("license", {}).get("key", "")
        license_name = license_info.get("license", {}).get("name", "")

        china_licenses = [
            "mulan", "mulanpsl", "mulanpubl", "openatom",
            "木兰", "宽松许可证", "公共许可证"
        ]

        for china_license in china_licenses:
            if china_license.lower() in license_key.lower() or china_license in license_name:
                return True

        return False

    def get_china_compliance_recommendations(self) -> List[Dict]:
        """获取中国合规建议"""
        return [
            {
                "priority": 1,
                "recommendation": "优先使用木兰系列许可证",
                "details": "MulanPSL-2.0或MulanPubL-2.0，符合中国开源生态标准"
            },
            {
                "priority": 2,
                "recommendation": "加入OpenAtom基金会",
                "details": "参与国内开源生态建设，获取社区支持"
            },
            {
                "priority": 3,
                "recommendation": "配置Gitee仓库为主要托管平台",
                "details": "国内访问更快，社区支持更好"
            }
        ]
