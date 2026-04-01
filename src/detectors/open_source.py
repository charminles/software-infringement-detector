# -*- coding: utf-8 -*-

import re
from pathlib import Path

class OpenSourceDetector:
    """开源组件侵权检测模块"""
    
    def __init__(self, config):
        """初始化检测器"""
        self.config = config
        self.enabled = config.get('enabled', True)
        self.check_undeclared = config.get('check_undeclared', True)
        self.check_version = config.get('check_version', True)
        self.check_license_compatibility = config.get('check_license_compatibility', True)
        
        # 强传染性许可证列表
        self.copyleft_licenses = ['GPL', 'AGPL', 'LGPL', 'MPL']
        # 禁止商用的许可证列表
        self.non_commercial_licenses = ['CC BY-NC', 'CC BY-NC-SA']
    
    def detect(self, scan_results):
        """执行检测"""
        if not self.enabled:
            return []
        
        results = []
        
        # 分析包管理器配置
        packages = scan_results.get('packages', {})
        
        for package_manager, configs in packages.items():
            for config in configs:
                dependencies = self._extract_dependencies(package_manager, config)
                for dep in dependencies:
                    # 检查许可证
                    license_issues = self._check_license_issues(dep)
                    if license_issues:
                        results.extend(license_issues)
                    
                    # 检查版本
                    if self.check_version:
                        version_issues = self._check_version_issues(dep)
                        if version_issues:
                            results.extend(version_issues)
        
        # 检查未声明的组件
        if self.check_undeclared:
            undeclared_issues = self._check_undeclared_components(scan_results)
            results.extend(undeclared_issues)
        
        return results
    
    def _extract_dependencies(self, package_manager, config):
        """提取依赖项"""
        dependencies = []
        content = config.get('content', {})
        
        if package_manager == 'pypi':
            # 从pyproject.toml提取
            if isinstance(content, dict) and 'tool' in content:
                poetry = content.get('tool', {}).get('poetry', {})
                deps = poetry.get('dependencies', {})
                for name, version in deps.items():
                    if name != 'python':
                        dependencies.append({
                            'name': name,
                            'version': str(version),
                            'package_manager': package_manager,
                            'type': 'direct'
                        })
            # 从requirements.txt提取
            elif isinstance(content, str):
                lines = content.split('\n')
                for line in lines:
                    line = line.strip()
                    if line and not line.startswith('#'):
                        match = re.match(r'([a-zA-Z0-9_-]+)(?:==|>=|<=|~=|>|<)([^#]+)', line)
                        if match:
                            name, version = match.groups()
                            dependencies.append({
                                'name': name.strip(),
                                'version': version.strip(),
                                'package_manager': package_manager,
                                'type': 'direct'
                            })
        
        elif package_manager == 'npm':
            if isinstance(content, dict):
                # 从package.json提取
                deps = content.get('dependencies', {})
                dev_deps = content.get('devDependencies', {})
                for name, version in {**deps, **dev_deps}.items():
                    dependencies.append({
                        'name': name,
                        'version': str(version),
                        'package_manager': package_manager,
                        'type': 'direct' if name in deps else 'dev'
                    })
        
        elif package_manager == 'maven':
            if isinstance(content, dict) and 'project' in content:
                project = content['project']
                dependencies_node = project.get('dependencies', {})
                if isinstance(dependencies_node, dict) and 'dependency' in dependencies_node:
                    deps = dependencies_node['dependency']
                    if not isinstance(deps, list):
                        deps = [deps]
                    for dep in deps:
                        if isinstance(dep, dict):
                            group_id = dep.get('groupId', '')
                            artifact_id = dep.get('artifactId', '')
                            version = dep.get('version', '')
                            dependencies.append({
                                'name': f'{group_id}:{artifact_id}',
                                'version': version,
                                'package_manager': package_manager,
                                'type': 'direct'
                            })
        
        # 其他包管理器的提取逻辑...
        
        return dependencies
    
    def _check_license_issues(self, dependency):
        """检查许可证问题"""
        issues = []
        
        # 模拟许可证检查（实际项目中需要从包管理器API获取）
        # 这里使用模拟数据进行演示
        mock_licenses = {
            'requests': 'Apache-2.0',
            'flask': 'BSD-3-Clause',
            'django': 'BSD-3-Clause',
            'tensorflow': 'Apache-2.0',
            'jquery': 'MIT',
            'bootstrap': 'MIT',
            'react': 'MIT',
            'vue': 'MIT',
            'angular': 'MIT',
            'spring-boot': 'Apache-2.0',
            'h2': 'MPL-2.0',
            'mysql-connector-java': 'GPL-2.0'
        }
        
        dep_name = dependency['name']
        license_name = mock_licenses.get(dep_name.split(':')[-1].lower(), 'Unknown')
        
        # 检查强传染性许可证
        if any(copyleft in license_name.upper() for copyleft in self.copyleft_licenses):
            issues.append({
                'type': 'open_source',
                'risk_level': 'high',
                'description': f'检测到强传染性许可证 {license_name}',
                'evidence': f'组件: {dep_name}, 版本: {dependency["version"]}, 许可证: {license_name}',
                'details': '该许可证要求衍生作品也必须开源，不适合闭源商业项目'
            })
        
        # 检查禁止商用的许可证
        if any(non_commercial in license_name for non_commercial in self.non_commercial_licenses):
            issues.append({
                'type': 'open_source',
                'risk_level': 'high',
                'description': f'检测到禁止商用的许可证 {license_name}',
                'evidence': f'组件: {dep_name}, 版本: {dependency["version"]}, 许可证: {license_name}',
                'details': '该许可证禁止商业使用'
            })
        
        return issues
    
    def _check_version_issues(self, dependency):
        """检查版本问题"""
        issues = []
        
        # 检查版本格式
        version = dependency['version']
        if not re.match(r'^[0-9]+(\.[0-9]+)*(-[a-zA-Z0-9]+)?$', version):
            issues.append({
                'type': 'open_source',
                'risk_level': 'medium',
                'description': f'版本格式不规范',
                'evidence': f'组件: {dependency["name"]}, 版本: {version}',
                'details': '版本号格式不符合标准，可能导致依赖解析问题'
            })
        
        # 检查是否使用了过时版本（模拟）
        if dependency['name'] in ['jquery', 'bootstrap'] and version.startswith('1.'):
            issues.append({
                'type': 'open_source',
                'risk_level': 'medium',
                'description': f'使用了过时版本',
                'evidence': f'组件: {dependency["name"]}, 版本: {version}',
                'details': '该版本可能存在安全漏洞或已不再维护'
            })
        
        return issues
    
    def _check_undeclared_components(self, scan_results):
        """检查未声明的组件"""
        issues = []
        files = scan_results.get('files', [])
        
        # 常见的开源库文件特征
        open_source_patterns = [
            (r'jquery[.-][0-9]+', 'jQuery'),
            (r'bootstrap[.-][0-9]+', 'Bootstrap'),
            (r'vue[.-][0-9]+', 'Vue.js'),
            (r'react[.-][0-9]+', 'React'),
            (r'angular[.-][0-9]+', 'Angular')
        ]
        
        for file in files:
            file_name = file['name'].lower()
            for pattern, library in open_source_patterns:
                if re.search(pattern, file_name):
                    issues.append({
                        'type': 'open_source',
                        'risk_level': 'medium',
                        'description': f'检测到未声明的开源组件',
                        'evidence': f'文件: {file["path"]}, 疑似组件: {library}',
                        'details': '该组件未在包管理器配置中声明，可能存在版权风险'
                    })
                    break
        
        return issues
