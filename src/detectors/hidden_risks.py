# -*- coding: utf-8 -*-

import os
import re

class HiddenRisksDetector:
    """隐性侵权风险检测模块"""
    
    def __init__(self, config):
        self.config = config
        self.check_vulnerabilities = config.get('check_vulnerabilities', True)
        self.check_deprecated = config.get('check_deprecated', True)
        
        self.deprecated_components = {
            'jquery': {'deprecated_versions': ['1.x', '2.x'], 'recommended': '3.x'},
            'lodash': {'deprecated_versions': ['3.x'], 'recommended': '4.x'},
            'react': {'deprecated_versions': ['15.x', '16.x'], 'recommended': '18.x'},
            'python': {'deprecated_versions': ['2.x'], 'recommended': '3.x'},
        }
        
        self.vulnerable_components = {
            'log4j': {
                'vulnerable_versions': ['2.0-beta9', '2.14.1'],
                'cve': 'CVE-2021-44228',
                'severity': 'critical'
            },
            'jquery': {
                'vulnerable_versions': ['1.9.1', '1.12.4'],
                'cve': 'CVE-2020-11022',
                'severity': 'high'
            },
            'node': {
                'vulnerable_versions': ['14.x', '16.x'],
                'cve': '多个漏洞',
                'severity': 'high'
            },
        }
    
    def detect(self, scan_results):
        """检测隐性侵权风险"""
        issues = []
        
        issues.extend(self._detect_deprecated_components(scan_results))
        issues.extend(self._detect_vulnerable_components(scan_results))
        issues.extend(self._detect_missing_license_info(scan_results))
        issues.extend(self._detect_modified_open_source(scan_results))
        
        return issues
    
    def _detect_deprecated_components(self, scan_results):
        """检测过时组件"""
        issues = []
        
        if not self.check_deprecated:
            return issues
        
        for dep in scan_results.get('dependencies', []):
            name = dep.get('name', '').lower()
            version = dep.get('version', '')
            
            if name in self.deprecated_components:
                info = self.deprecated_components[name]
                for deprecated_pattern in info['deprecated_versions']:
                    if version.startswith(deprecated_pattern.split('.')[0]):
                        issues.append({
                            'description': '使用了过时的组件',
                            'risk_level': 'medium',
                            'evidence': f'组件: {name}, 当前版本: {version}, 建议版本: {info["recommended"]}',
                            'details': f'{name} {deprecated_pattern} 已过时，建议升级到 {info["recommended"]}'
                        })
                        break
        
        return issues
    
    def _detect_vulnerable_components(self, scan_results):
        """检测存在安全漏洞的组件"""
        issues = []
        
        if not self.check_vulnerabilities:
            return issues
        
        for dep in scan_results.get('dependencies', []):
            name = dep.get('name', '').lower()
            version = dep.get('version', '')
            
            if name in self.vulnerable_components:
                info = self.vulnerable_components[name]
                if version in info['vulnerable_versions']:
                    issues.append({
                        'description': '使用了存在安全漏洞的组件',
                        'risk_level': 'high',
                        'evidence': f'组件: {name}, 版本: {version}, CVE: {info["cve"]}',
                        'details': f'{name} {version} 存在已知安全漏洞，建议立即升级'
                    })
        
        return issues
    
    def _detect_missing_license_info(self, scan_results):
        """检测缺少许可证信息的组件"""
        issues = []
        
        known_licenses = {
            'jquery': 'MIT',
            'lodash': 'MIT',
            'react': 'MIT',
            'axios': 'MIT',
            'mysql-connector-java': 'GPL-2.0',
            'log4j': 'Apache-2.0',
        }
        
        for dep in scan_results.get('dependencies', []):
            name = dep.get('name', '').lower()
            
            if name not in known_licenses:
                issues.append({
                    'description': '组件缺少明确的许可证信息',
                    'risk_level': 'medium',
                    'evidence': f'组件: {name}, 版本: {dep.get("version", "")}',
                    'details': '该组件缺少明确的许可证信息，可能存在版权风险'
                })
        
        return issues
    
    def _detect_modified_open_source(self, scan_results):
        """检测可能私自修改的开源代码"""
        issues = []
        
        for file_info in scan_results.get('files', []):
            content = file_info.get('content', '')
            filename = file_info.get('name', '')
            
            if filename.endswith('.min.js') or filename.endswith('.min.css'):
                if len(content) > 0 and '//' not in content[:100] and '/*' not in content[:100]:
                    issues.append({
                        'description': '检测到可能私自修改的开源代码',
                        'risk_level': 'medium',
                        'evidence': f'文件: {file_info["path"]}',
                        'details': '该文件可能包含对开源代码的未声明修改，违反开源许可证条款'
                    })
        
        return issues
