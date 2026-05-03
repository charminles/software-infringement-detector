# -*- coding: utf-8 -*-
"""
SPDX和CycloneDX标准报告生成 - v2.0
支持SBOM标准格式，符合信通院规范
"""

import json
import uuid
from datetime import datetime
from typing import Dict, List, Any, Optional
import logging

logger = logging.getLogger(__name__)


class SPDXGenerator:
    """SPDX SBOM生成器"""

    def __init__(self, config: Dict):
        self.config = config
        self.creation_info = None

    def generate_spdx_document(
        self,
        project_name: str,
        scan_results: Dict,
        version: str = "1.0.0"
    ) -> str:
        """生成SPDX文档"""
        try:
            spdx_doc = {
                "spdxVersion": "SPDX-2.3",
                "dataLicense": "CC0-1.0",
                "SPDXID": "SPDXRef-DOCUMENT",
                "name": f"{project_name} - Software Bill of Materials",
                "documentNamespace": f"http://spdx.org/spdxdocs/{project_name.lower()}-{uuid.uuid4()}",
                "creationInfo": {
                    "created": datetime.utcnow().isoformat() + "Z",
                    "creators": ["Tool: Charminles-v2.0", "Organization: Open Source Compliance Group"],
                    "licenseListVersion": "3.21"
                },
                "packages": self._generate_packages(scan_results),
                "relationships": []
            }

            return json.dumps(spdx_doc, ensure_ascii=False, indent=2)
        except Exception as e:
            logger.error(f"生成SPDX文档失败: {e}")
            raise

    def _generate_packages(self, scan_results: Dict) -> List[Dict]:
        """生成SPDX包列表"""
        packages = []

        # 主程序包
        main_pkg = {
            "SPDXID": "SPDXRef-Package",
            "name": "Main Project",
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "checksums": [],
            "licenseConcluded": "NOASSERTION",
            "copyrightText": "NOASSERTION"
        }
        packages.append(main_pkg)

        # 依赖包
        dependencies = scan_results.get("dependencies", [])
        for idx, dep in enumerate(dependencies):
            pkg_info = {
                "SPDXID": f"SPDXRef-Dep-{idx}",
                "name": dep.get("name", f"Dependency-{idx}"),
                "versionInfo": dep.get("version", "UNKNOWN"),
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": False,
                "checksums": [],
                "licenseConcluded": dep.get("license", "NOASSERTION"),
                "copyrightText": "NOASSERTION"
            }
            packages.append(pkg_info)

        return packages


class CycloneDXGenerator:
    """CycloneDX SBOM生成器"""

    def __init__(self, config: Dict):
        self.config = config

    def generate_cyclonedx_document(
        self,
        project_name: str,
        scan_results: Dict,
        version: str = "1.0.0"
    ) -> str:
        """生成CycloneDX文档"""
        try:
            bom = {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "version": 1,
                "metadata": {
                    "timestamp": datetime.utcnow().isoformat() + "Z",
                    "tools": [{
                        "vendor": "Open Source Compliance Group",
                        "name": "Charminles",
                        "version": "2.0.0"
                    }],
                    "component": {
                        "type": "application",
                        "name": project_name,
                        "version": version,
                        "bom-ref": "pkg:mainproject"
                    }
                },
                "components": self._generate_components(scan_results),
                "dependencies": []
            }

            return json.dumps(bom, ensure_ascii=False, indent=2)
        except Exception as e:
            logger.error(f"生成CycloneDX文档失败: {e}")
            raise

    def _generate_components(self, scan_results: Dict) -> List[Dict]:
        """生成CycloneDX组件列表"""
        components = []

        # 依赖组件
        dependencies = scan_results.get("dependencies", [])
        for dep in dependencies:
            component = {
                "type": "library",
                "name": dep.get("name", "UNKNOWN"),
                "version": dep.get("version", "UNKNOWN"),
                "bom-ref": f"pkg:{dep.get('name', 'unknown')}",
                "licenses": []
            }

            license_info = dep.get("license")
            if license_info:
                component["licenses"] = [{
                    "license": {
                        "id": license_info
                    }
                }]

            components.append(component)

        return components


class ChinaStandardReportGenerator:
    """信通院标准合规报告生成器"""

    def __init__(self, config: Dict):
        self.config = config

    def generate_china_compliance_report(
        self,
        project_name: str,
        scan_results: Dict,
        compliance_issues: List[Dict]
    ) -> Dict:
        """生成信通院标准合规报告"""
        try:
            report = {
                "reportVersion": "1.0",
                "generatedAt": datetime.now().isoformat(),
                "projectName": project_name,
                "projectSummary": {
                    "totalFiles": len(scan_results.get("files", [])),
                    "totalDependencies": len(scan_results.get("dependencies", [])),
                    "complianceIssues": len(compliance_issues)
                },
                "licenseCompliance": {
                    "compliant": all(issue.get("risk_level", "high") in ["low", "medium"] for issue in compliance_issues),
                    "issues": compliance_issues
                },
                "dependencySecurity": {
                    "vulnerablePackages": self._count_vulnerable_packages(scan_results)
                },
                "chinaLicenseCoverage": {
                    "mulanCount": self._count_mulan_licenses(scan_results),
                    "openAtomCount": self._count_openatom_licenses(scan_results)
                }
            }

            return report
        except Exception as e:
            logger.error(f"生成信通院标准报告失败: {e}")
            raise

    def _count_vulnerable_packages(self, scan_results: Dict) -> int:
        """统计易受攻击的包数量"""
        count = 0
        hidden_risks = scan_results.get("hidden_risks", [])

        for issue in hidden_risks:
            if "vulnerability" in issue.get("description", "").lower():
                count += 1

        return count

    def _count_mulan_licenses(self, scan_results: Dict) -> int:
        """统计木兰许可证使用数量"""
        count = 0
        license_compliance = scan_results.get("license_compliance", [])

        for result in license_compliance:
            if "mulan" in str(result.get("license", "")).lower():
                count += 1

        dependencies = scan_results.get("dependencies", [])
        for dep in dependencies:
            if "mulan" in str(dep.get("license", "")).lower():
                count += 1

        return count

    def _count_openatom_licenses(self, scan_results: Dict) -> int:
        """统计OpenAtom许可证使用数量"""
        count = 0
        license_compliance = scan_results.get("license_compliance", [])

        for result in license_compliance:
            if "openatom" in str(result.get("license", "")).lower():
                count += 1

        dependencies = scan_results.get("dependencies", [])
        for dep in dependencies:
            if "openatom" in str(dep.get("license", "")).lower():
                count += 1

        return count
