# -*- coding: utf-8 -*-

import re
from pathlib import Path

class LicenseComplianceDetector:
    """许可证合规侵权检测模块"""
    
    def __init__(self, config):
        """初始化检测器"""
        self.config = config
        self.enabled = config.get('enabled', True)
        self.check_copyright = config.get('check_copyright', True)
        self.check_attribution = config.get('check_attribution', True)
        
        # 许可证规则库
        self.license_rules = {
            'MIT': {
                'name': 'MIT License',
                'spdx_id': 'MIT',
                'is_permissive': True,
                'allows_commercial': True,
                'requires_attribution': True,
                'requires_source_code': False,
                'compatible_with': ['MIT', 'Apache-2.0', 'BSD-2-Clause', 'BSD-3-Clause'],
                'risk_level': 'low'
            },
            'Apache-2.0': {
                'name': 'Apache License 2.0',
                'spdx_id': 'Apache-2.0',
                'is_permissive': True,
                'allows_commercial': True,
                'requires_attribution': True,
                'requires_source_code': False,
                'compatible_with': ['MIT', 'Apache-2.0', 'BSD-2-Clause', 'BSD-3-Clause'],
                'risk_level': 'low'
            },
            'BSD-2-Clause': {
                'name': 'BSD 2-Clause "Simplified" License',
                'spdx_id': 'BSD-2-Clause',
                'is_permissive': True,
                'allows_commercial': True,
                'requires_attribution': True,
                'requires_source_code': False,
                'compatible_with': ['MIT', 'Apache-2.0', 'BSD-2-Clause', 'BSD-3-Clause'],
                'risk_level': 'low'
            },
            'BSD-3-Clause': {
                'name': 'BSD 3-Clause "New" or "Revised" License',
                'spdx_id': 'BSD-3-Clause',
                'is_permissive': True,
                'allows_commercial': True,
                'requires_attribution': True,
                'requires_source_code': False,
                'compatible_with': ['MIT', 'Apache-2.0', 'BSD-2-Clause', 'BSD-3-Clause'],
                'risk_level': 'low'
            },
            'GPL-2.0': {
                'name': 'GNU General Public License v2.0',
                'spdx_id': 'GPL-2.0',
                'is_permissive': False,
                'allows_commercial': True,
                'requires_attribution': True,
                'requires_source_code': True,
                'compatible_with': ['GPL-2.0', 'GPL-3.0'],
                'risk_level': 'high'
            },
            'GPL-3.0': {
                'name': 'GNU General Public License v3.0',
                'spdx_id': 'GPL-3.0',
                'is_permissive': False,
                'allows_commercial': True,
                'requires_attribution': True,
                'requires_source_code': True,
                'compatible_with': ['GPL-3.0'],
                'risk_level': 'high'
            },
            'AGPL-3.0': {
                'name': 'GNU Affero General Public License v3.0',
                'spdx_id': 'AGPL-3.0',
                'is_permissive': False,
                'allows_commercial': True,
                'requires_attribution': True,
                'requires_source_code': True,
                'compatible_with': ['AGPL-3.0'],
                'risk_level': 'high'
            },
            'MPL-2.0': {
                'name': 'Mozilla Public License 2.0',
                'spdx_id': 'MPL-2.0',
                'is_permissive': False,
                'allows_commercial': True,
                'requires_attribution': True,
                'requires_source_code': True,
                'compatible_with': ['MPL-2.0'],
                'risk_level': 'medium'
            }
        }
    
    def detect(self, scan_results):
        """执行检测"""
        if not self.enabled:
            return []
        
        results = []
        
        # 检查项目许可证
        project_license = self._detect_project_license(scan_results)
        
        # 检查依赖项许可证兼容性
        dependencies = self._extract_dependencies(scan_results)
        for dep in dependencies:
            compatibility_issues = self._check_license_compatibility(
                project_license, dep.get('license', 'Unknown')
            )
            if compatibility_issues:
                results.extend(compatibility_issues)
        
        # 检查版权声明
        if self.check_copyright:
            copyright_issues = self._check_copyright_notices(scan_results)
            results.extend(copyright_issues)
        
        # 检查来源标注
        if self.check_attribution:
            attribution_issues = self._check_attribution(scan_results)
            results.extend(attribution_issues)
        
        return results
    
    def _detect_project_license(self, scan_results):
        """检测项目许可证"""
        files = scan_results.get('files', [])
        
        # 常见的许可证文件
        license_files = ['LICENSE', 'LICENSE.txt', 'LICENSE.md', 'COPYING', 'COPYRIGHT']
        
        for file in files:
            if file['name'] in license_files:
                try:
                    with open(file['path'], 'r', encoding='utf-8', errors='ignore') as f:
                        content = f.read()
                        return self._identify_license(content)
                except Exception:
                    pass
        
        # 从包管理器配置文件中检测
        packages = scan_results.get('packages', {})
        for pm, configs in packages.items():
            for config in configs:
                content = config.get('content', {})
                if isinstance(content, dict):
                    # 从pyproject.toml检测
                    if pm == 'pypi' and 'tool' in content:
                        poetry = content.get('tool', {}).get('poetry', {})
                        if 'license' in poetry:
                            return poetry['license']
                    # 从package.json检测
                    elif pm == 'npm' and 'license' in content:
                        return content['license']
        
        return 'Unknown'
    
    def _identify_license(self, content):
        """识别许可证类型"""
        content_lower = content.lower()
        
        if 'mit license' in content_lower or 'mit\n' in content_lower:
            return 'MIT'
        elif 'apache license 2.0' in content_lower or 'apache-2.0' in content_lower:
            return 'Apache-2.0'
        elif 'bsd 2-clause' in content_lower or 'bsd-2-clause' in content_lower:
            return 'BSD-2-Clause'
        elif 'bsd 3-clause' in content_lower or 'bsd-3-clause' in content_lower:
            return 'BSD-3-Clause'
        elif 'gpl v2' in content_lower or 'gpl-2.0' in content_lower:
            return 'GPL-2.0'
        elif 'gpl v3' in content_lower or 'gpl-3.0' in content_lower:
            return 'GPL-3.0'
        elif 'agpl v3' in content_lower or 'agpl-3.0' in content_lower:
            return 'AGPL-3.0'
        elif 'mpl 2.0' in content_lower or 'mpl-2.0' in content_lower:
            return 'MPL-2.0'
        
        return 'Unknown'
    
    def _extract_dependencies(self, scan_results):
        """提取依赖项"""
        dependencies = []
        packages = scan_results.get('packages', {})
        
        # 模拟依赖项提取（实际项目中应该与开源组件检测模块共享代码）
        mock_dependencies = [
            {'name': 'requests', 'version': '2.31.0', 'license': 'Apache-2.0'},
            {'name': 'flask', 'version': '2.0.1', 'license': 'BSD-3-Clause'},
            {'name': 'django', 'version': '4.0.0', 'license': 'BSD-3-Clause'},
            {'name': 'mysql-connector-java', 'version': '8.0.28', 'license': 'GPL-2.0'},
            {'name': 'h2', 'version': '1.4.200', 'license': 'MPL-2.0'}
        ]
        
        dependencies.extend(mock_dependencies)
        return dependencies
    
    def _check_license_compatibility(self, project_license, dependency_license):
        """检查许可证兼容性"""
        issues = []
        
        if project_license == 'Unknown' or dependency_license == 'Unknown':
            return issues
        
        # 检查项目许可证是否存在
        if project_license not in self.license_rules:
            return issues
        
        # 检查依赖项许可证是否存在
        if dependency_license not in self.license_rules:
            return issues
        
        project_rule = self.license_rules[project_license]
        dependency_rule = self.license_rules[dependency_license]
        
        # 检查许可证兼容性
        if dependency_license not in project_rule.get('compatible_with', []):
            issues.append({
                'type': 'license_compliance',
                'risk_level': dependency_rule['risk_level'],
                'description': f'许可证兼容性冲突',
                'evidence': f'项目许可证: {project_license}\n依赖项许可证: {dependency_license}',
                'details': f'{dependency_rule["name"]} 与 {project_rule["name"]} 不兼容'
            })
        
        # 检查闭源软件中使用强传染性许可证
        if project_license == 'Proprietary' and dependency_rule['requires_source_code']:
            issues.append({
                'type': 'license_compliance',
                'risk_level': 'high',
                'description': f'闭源软件中使用强传染性许可证',
                'evidence': f'依赖项: {dependency_license}',
                'details': f'{dependency_rule["name"]} 要求衍生作品也必须开源，不适合闭源商业项目'
            })
        
        return issues
    
    def _check_copyright_notices(self, scan_results):
        """检查版权声明"""
        issues = []
        files = scan_results.get('files', [])
        
        # 检查源代码文件中的版权声明
        source_extensions = ['.py', '.java', '.go', '.js', '.ts', '.cpp', '.c', '.php']
        for file in files:
            if file['extension'] in source_extensions:
                try:
                    with open(file['path'], 'r', encoding='utf-8', errors='ignore') as f:
                        content = f.read()
                        if not self._has_copyright_notice(content):
                            issues.append({
                                'type': 'license_compliance',
                                'risk_level': 'medium',
                                'description': f'缺少版权声明',
                                'evidence': f'文件: {file["path"]}',
                                'details': '该文件缺少必要的版权声明'
                            })
                except Exception:
                    pass
        
        return issues
    
    def _check_attribution(self, scan_results):
        """检查来源标注"""
        issues = []
        files = scan_results.get('files', [])
        
        # 检查是否有归因文件
        attribution_files = ['NOTICE', 'NOTICE.txt', 'ACKNOWLEDGEMENTS']
        has_attribution_file = any(file['name'] in attribution_files for file in files)
        
        if not has_attribution_file:
            issues.append({
                'type': 'license_compliance',
                'risk_level': 'medium',
                'description': f'缺少来源标注文件',
                'evidence': f'项目根目录',
                'details': '项目缺少 NOTICE 文件来标注开源组件的来源'
            })
        
        return issues
    
    def _has_copyright_notice(self, content):
        """检查是否有版权声明"""
        patterns = [
            r'copyright\s+\d{4}',
            r'\(c\)\s+\d{4}',
            r'copyright\s+holder',
            r'All rights reserved'
        ]
        
        content_lower = content.lower()
        for pattern in patterns:
            if re.search(pattern, content_lower):
                return True
        
        return False
