# -*- coding: utf-8 -*-

import re
from pathlib import Path

class HiddenRisksDetector:
    """隐性侵权风险检测模块"""
    
    def __init__(self, config):
        """初始化检测器"""
        self.config = config
        self.enabled = config.get('enabled', True)
        self.check_outdated = config.get('check_outdated', True)
        self.check_vulnerabilities = config.get('check_vulnerabilities', True)
    
    def detect(self, scan_results):
        """执行检测"""
        if not self.enabled:
            return []
        
        results = []
        
        # 检查过时组件
        if self.check_outdated:
            outdated_issues = self._check_outdated_components(scan_results)
            results.extend(outdated_issues)
        
        # 检查安全漏洞
        if self.check_vulnerabilities:
            vulnerability_issues = self._check_vulnerabilities(scan_results)
            results.extend(vulnerability_issues)
        
        # 检查无明确许可证的组件
        license_issues = self._check_unknown_licenses(scan_results)
        results.extend(license_issues)
        
        # 检查私自修改开源代码
        modification_issues = self._check_unauthorized_modifications(scan_results)
        results.extend(modification_issues)
        
        return results
    
    def _check_outdated_components(self, scan_results):
        """检查过时组件"""
        issues = []
        
        # 模拟过时组件检查（实际项目中应该从包管理器API获取最新版本）
        outdated_components = {
            'jquery': {'current': '1.12.4', 'latest': '3.6.0'},
            'bootstrap': {'current': '3.3.7', 'latest': '5.1.3'},
            'react': {'current': '16.8.0', 'latest': '18.2.0'},
            'requests': {'current': '2.20.0', 'latest': '2.31.0'},
            'flask': {'current': '1.0.2', 'latest': '2.0.1'}
        }
        
        # 从包管理器配置中提取组件
        packages = scan_results.get('packages', {})
        for pm, configs in packages.items():
            for config in configs:
                content = config.get('content', {})
                if isinstance(content, dict):
                    # 检查npm包
                    if pm == 'npm' and 'dependencies' in content:
                        for name, version in content['dependencies'].items():
                            if name in outdated_components:
                                current_version = str(version).replace('^', '').replace('~', '')
                                latest_version = outdated_components[name]['latest']
                                if self._is_outdated(current_version, latest_version):
                                    issues.append({
                                        'type': 'hidden_risks',
                                        'risk_level': 'medium',
                                        'description': f'使用了过时的组件',
                                        'evidence': f'组件: {name}, 当前版本: {current_version}, 最新版本: {latest_version}',
                                        'details': f'{name} 组件已过时，建议升级到最新版本以获取安全补丁和新功能'
                                    })
                    # 检查Python包
                    elif pm == 'pypi' and 'tool' in content:
                        poetry = content.get('tool', {}).get('poetry', {})
                        deps = poetry.get('dependencies', {})
                        for name, version in deps.items():
                            if name != 'python' and name in outdated_components:
                                current_version = str(version).replace('^', '').replace('~', '')
                                latest_version = outdated_components[name]['latest']
                                if self._is_outdated(current_version, latest_version):
                                    issues.append({
                                        'type': 'hidden_risks',
                                        'risk_level': 'medium',
                                        'description': f'使用了过时的组件',
                                        'evidence': f'组件: {name}, 当前版本: {current_version}, 最新版本: {latest_version}',
                                        'details': f'{name} 组件已过时，建议升级到最新版本以获取安全补丁和新功能'
                                    })
        
        return issues
    
    def _check_vulnerabilities(self, scan_results):
        """检查安全漏洞"""
        issues = []
        
        # 模拟安全漏洞数据库（实际项目中应该连接真实的漏洞数据库）
        vulnerabilities = {
            'jquery': {
                'versions': ['< 3.5.0'],
                'cve': 'CVE-2020-11022',
                'description': 'jQuery 3.5.0 之前的版本存在XSS漏洞'
            },
            'bootstrap': {
                'versions': ['< 4.4.1'],
                'cve': 'CVE-2019-11358',
                'description': 'Bootstrap 4.4.1 之前的版本存在XSS漏洞'
            },
            'react': {
                'versions': ['< 16.13.1'],
                'cve': 'CVE-2020-11023',
                'description': 'React 16.13.1 之前的版本存在XSS漏洞'
            },
            'requests': {
                'versions': ['< 2.24.0'],
                'cve': 'CVE-2020-28168',
                'description': 'Requests 2.24.0 之前的版本存在重定向漏洞'
            }
        }
        
        # 从包管理器配置中提取组件
        packages = scan_results.get('packages', {})
        for pm, configs in packages.items():
            for config in configs:
                content = config.get('content', {})
                if isinstance(content, dict):
                    # 检查npm包
                    if pm == 'npm' and 'dependencies' in content:
                        for name, version in content['dependencies'].items():
                            if name in vulnerabilities:
                                if self._is_vulnerable(str(version), vulnerabilities[name]['versions']):
                                    issues.append({
                                        'type': 'hidden_risks',
                                        'risk_level': 'high',
                                        'description': f'使用了存在安全漏洞的组件',
                                        'evidence': f'组件: {name}, 版本: {version}, CVE: {vulnerabilities[name]["cve"]}',
                                        'details': vulnerabilities[name]['description']
                                    })
                    # 检查Python包
                    elif pm == 'pypi' and 'tool' in content:
                        poetry = content.get('tool', {}).get('poetry', {})
                        deps = poetry.get('dependencies', {})
                        for name, version in deps.items():
                            if name != 'python' and name in vulnerabilities:
                                if self._is_vulnerable(str(version), vulnerabilities[name]['versions']):
                                    issues.append({
                                        'type': 'hidden_risks',
                                        'risk_level': 'high',
                                        'description': f'使用了存在安全漏洞的组件',
                                        'evidence': f'组件: {name}, 版本: {version}, CVE: {vulnerabilities[name]["cve"]}',
                                        'details': vulnerabilities[name]['description']
                                    })
        
        return issues
    
    def _check_unknown_licenses(self, scan_results):
        """检查无明确许可证的组件"""
        issues = []
        
        # 模拟组件许可证信息（实际项目中应该从包管理器API获取）
        component_licenses = {
            'jquery': 'MIT',
            'bootstrap': 'MIT',
            'react': 'MIT',
            'requests': 'Apache-2.0',
            'flask': 'BSD-3-Clause',
            'django': 'BSD-3-Clause'
        }
        
        # 从包管理器配置中提取组件
        packages = scan_results.get('packages', {})
        for pm, configs in packages.items():
            for config in configs:
                content = config.get('content', {})
                if isinstance(content, dict):
                    # 检查npm包
                    if pm == 'npm' and 'dependencies' in content:
                        for name, version in content['dependencies'].items():
                            if name not in component_licenses:
                                issues.append({
                                    'type': 'hidden_risks',
                                    'risk_level': 'medium',
                                    'description': f'组件缺少明确的许可证信息',
                                    'evidence': f'组件: {name}, 版本: {version}',
                                    'details': '该组件缺少明确的许可证信息，可能存在版权风险'
                                })
                    # 检查Python包
                    elif pm == 'pypi' and 'tool' in content:
                        poetry = content.get('tool', {}).get('poetry', {})
                        deps = poetry.get('dependencies', {})
                        for name, version in deps.items():
                            if name != 'python' and name not in component_licenses:
                                issues.append({
                                    'type': 'hidden_risks',
                                    'risk_level': 'medium',
                                    'description': f'组件缺少明确的许可证信息',
                                    'evidence': f'组件: {name}, 版本: {version}',
                                    'details': '该组件缺少明确的许可证信息，可能存在版权风险'
                                })
        
        return issues
    
    def _check_unauthorized_modifications(self, scan_results):
        """检查私自修改开源代码"""
        issues = []
        files = scan_results.get('files', [])
        
        # 检查可能被修改的开源代码文件
        for file in files:
            if self._is_potentially_modified_open_source(file):
                try:
                    with open(file['path'], 'r', encoding='utf-8', errors='ignore') as f:
                        content = f.read()
                        if self._has_unauthorized_modifications(content):
                            issues.append({
                                'type': 'hidden_risks',
                                'risk_level': 'medium',
                                'description': f'检测到可能私自修改的开源代码',
                                'evidence': f'文件: {file["path"]}',
                                'details': '该文件可能包含对开源代码的未声明修改，违反开源许可证条款'
                            })
                except Exception:
                    pass
        
        return issues
    
    def _is_outdated(self, current_version, latest_version):
        """判断版本是否过时"""
        current_parts = list(map(int, re.findall(r'\d+', current_version)))
        latest_parts = list(map(int, re.findall(r'\d+', latest_version)))
        
        for current, latest in zip(current_parts, latest_parts):
            if current < latest:
                return True
            elif current > latest:
                return False
        
        return len(current_parts) < len(latest_parts)
    
    def _is_vulnerable(self, version, vulnerable_versions):
        """判断版本是否存在漏洞"""
        # 简单的版本范围检查
        # 实际项目中应该使用更复杂的版本范围解析
        for vuln_version in vulnerable_versions:
            if '<' in vuln_version:
                max_version = vuln_version.split('<')[-1].strip()
                if self._is_outdated(version, max_version):
                    return True
        
        return False
    
    def _is_potentially_modified_open_source(self, file):
        """判断文件是否可能是修改过的开源代码"""
        # 检查文件路径和名称
        file_path = file['path'].lower()
        file_name = file['name'].lower()
        
        # 常见的开源库文件特征
        open_source_patterns = [
            r'jquery',
            r'bootstrap',
            r'react',
            r'vue',
            r'angular',
            r'lodash',
            r'moment',
            r'axios'
        ]
        
        for pattern in open_source_patterns:
            if pattern in file_path or pattern in file_name:
                return True
        
        return False
    
    def _has_unauthorized_modifications(self, content):
        """检查是否有未授权的修改"""
        # 检查是否移除了版权声明
        if not re.search(r'copyright|\(c\)|All rights reserved', content.lower()):
            return True
        
        # 检查是否修改了许可证信息
        if re.search(r'\b(modified|custom|edited|adapted)\b', content.lower()):
            return True
        
        return False
