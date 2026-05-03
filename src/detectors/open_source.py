# -*- coding: utf-8 -*-

import re

class OpenSourceDetector:
    """开源组件侵权检测模块"""
    
    def __init__(self, config):
        self.config = config
        self.strict_mode = config.get('strict_mode', True)
        self.allow_licenses = config.get('allow_licenses', [])
        self.block_licenses = config.get('block_licenses', [])
        
        self.known_components = {
            'jquery': {'license': 'MIT', 'versions': ['1.9.1', '1.12.4', '2.2.4', '3.6.0']},
            'lodash': {'license': 'MIT', 'versions': ['4.17.21']},
            'react': {'license': 'MIT', 'versions': ['17.0.2', '18.2.0']},
            'axios': {'license': 'MIT', 'versions': ['0.21.1', '1.6.0']},
            'mysql-connector-java': {'license': 'GPL-2.0', 'versions': ['8.0.28']},
            'log4j': {'license': 'Apache-2.0', 'versions': ['2.14.1', '2.17.1']},
            'spring-core': {'license': 'Apache-2.0', 'versions': ['5.3.20']},
            'tensorflow': {'license': 'Apache-2.0', 'versions': ['2.8.0']},
        }
        
        self.forbidden_licenses = ['GPL-2.0', 'GPL-3.0', 'AGPL-3.0']
    
    def detect(self, scan_results):
        """检测开源组件侵权"""
        issues = []
        
        issues.extend(self._detect_undeclared_components(scan_results))
        issues.extend(self._detect_license_conflicts(scan_results))
        issues.extend(self._detect_version_violations(scan_results))
        
        return issues
    
    def _detect_undeclared_components(self, scan_results):
        """检测未声明的开源组件"""
        issues = []
        known_signatures = {
            'jquery': [r'jQuery\s*\(', r'\$\s*\(', r'jquery\.min\.js'],
            'lodash': [r'_\.', r'lodash\.min\.js'],
            'react': [r'React\.createElement', r'react\.min\.js'],
            'axios': [r'axios\.get', r'axios\.post', r'axios\.min\.js'],
        }
        
        for file_info in scan_results.get('files', []):
            content = file_info.get('content', '')
            filename = file_info.get('name', '')
            
            for component, signatures in known_signatures.items():
                for signature in signatures:
                    if re.search(signature, content, re.IGNORECASE):
                        declared = False
                        for dep in scan_results.get('dependencies', []):
                            if dep.get('name', '').lower() == component.lower():
                                declared = True
                                break
                        
                        if not declared:
                            issues.append({
                                'description': '检测到未声明的开源组件',
                                'risk_level': 'medium',
                                'evidence': f'文件: {file_info["path"]}, 疑似组件: {component}',
                                'details': '该组件未在包管理器配置中声明，可能存在版权风险'
                            })
                        break
        
        return issues
    
    def _detect_license_conflicts(self, scan_results):
        """检测许可证兼容性冲突"""
        issues = []
        
        for dep in scan_results.get('dependencies', []):
            name = dep.get('name', '').lower()
            
            if name in self.known_components:
                license_info = self.known_components[name]
                license_name = license_info.get('license', '')
                
                if license_name in self.forbidden_licenses:
                    issues.append({
                        'description': f'检测到强传染性许可证 {license_name}',
                        'risk_level': 'high',
                        'evidence': f'组件: {name}, 版本: {dep.get("version", "")}, 许可证: {license_name}',
                        'details': '该许可证要求衍生作品也必须开源，不适合闭源商业项目'
                    })
                
                if self.strict_mode and license_name in self.block_licenses:
                    issues.append({
                        'description': f'检测到被禁止的许可证 {license_name}',
                        'risk_level': 'high',
                        'evidence': f'组件: {name}, 许可证: {license_name}',
                        'details': '该许可证不符合项目的许可证政策'
                    })
        
        return issues
    
    def _detect_version_violations(self, scan_results):
        """检测版本使用违规"""
        issues = []
        
        vulnerable_components = {
            'jquery': {'vulnerable_versions': ['1.9.1', '1.12.4'], 'cve': 'CVE-2020-11022'},
            'log4j': {'vulnerable_versions': ['2.14.1'], 'cve': 'CVE-2021-44228'},
        }
        
        for dep in scan_results.get('dependencies', []):
            name = dep.get('name', '').lower()
            version = dep.get('version', '')
            
            if name in vulnerable_components:
                vinfo = vulnerable_components[name]
                if version in vinfo['vulnerable_versions']:
                    issues.append({
                        'description': '使用了存在安全漏洞的组件',
                        'risk_level': 'high',
                        'evidence': f'组件: {name}, 版本: {version}, CVE: {vinfo["cve"]}',
                        'details': '该版本存在已知安全漏洞，建议升级到安全版本'
                    })
        
        return issues
