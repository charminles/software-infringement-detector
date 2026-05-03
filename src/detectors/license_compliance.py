# -*- coding: utf-8 -*-

import os
import re

class LicenseComplianceDetector:
    """许可证合规侵权检测模块"""
    
    def __init__(self, config):
        self.config = config
        self.check_notice = config.get('check_notice', True)
        self.check_copyright = config.get('check_copyright', True)
        
        self.license_patterns = {
            'MIT': [
                r'MIT License',
                r'Permission is hereby granted',
                r'Copyright \(c\)'
            ],
            'Apache-2.0': [
                r'Apache License',
                r'Licensed under the Apache License',
                r'http://www.apache.org/licenses/LICENSE-2\.0'
            ],
            'GPL-2.0': [
                r'GNU General Public License',
                r'GPL version 2',
                r'GPLv2'
            ],
            'GPL-3.0': [
                r'GNU General Public License',
                r'GPL version 3',
                r'GPLv3'
            ],
            'AGPL-3.0': [
                r'GNU Affero General Public License',
                r'AGPL version 3',
                r'AGPLv3'
            ],
            'BSD-2-Clause': [
                r'BSD 2-Clause License',
                r'Redistribution and use in source and binary forms'
            ],
            'BSD-3-Clause': [
                r'BSD 3-Clause License',
                r'Redistribution and use in source and binary forms'
            ],
            'MPL-2.0': [
                r'Mozilla Public License',
                r'MPL 2.0'
            ]
        }
        
        self.license_compatibility = {
            'MIT': ['MIT', 'Apache-2.0', 'BSD-2-Clause', 'BSD-3-Clause'],
            'Apache-2.0': ['MIT', 'Apache-2.0', 'BSD-2-Clause', 'BSD-3-Clause'],
            'BSD-2-Clause': ['MIT', 'Apache-2.0', 'BSD-2-Clause', 'BSD-3-Clause'],
            'BSD-3-Clause': ['MIT', 'Apache-2.0', 'BSD-2-Clause', 'BSD-3-Clause'],
            'GPL-2.0': ['GPL-2.0', 'LGPL-2.1'],
            'GPL-3.0': ['GPL-3.0', 'LGPL-3.0'],
            'AGPL-3.0': ['AGPL-3.0'],
            'MPL-2.0': ['MIT', 'Apache-2.0', 'BSD-2-Clause', 'BSD-3-Clause', 'MPL-2.0']
        }
    
    def detect(self, scan_results):
        """检测许可证合规问题"""
        issues = []
        
        target_dir = os.path.dirname(scan_results.get('files', [{}])[0].get('path', ''))
        
        issues.extend(self._check_license_file(target_dir))
        issues.extend(self._check_notice_file(target_dir))
        issues.extend(self._check_copyright_statements(scan_results))
        issues.extend(self._check_license_compatibility(scan_results))
        
        return issues
    
    def _check_license_file(self, target_dir):
        """检查许可证文件"""
        issues = []
        
        license_files = ['LICENSE', 'LICENSE.txt', 'LICENCE', 'LICENCE.txt', 'COPYING']
        found_license = False
        
        for filename in license_files:
            if os.path.exists(os.path.join(target_dir, filename)):
                found_license = True
                break
        
        if not found_license:
            issues.append({
                'description': '缺少许可证文件',
                'risk_level': 'medium',
                'evidence': '项目根目录',
                'details': '项目缺少LICENSE文件，无法明确项目的开源许可证'
            })
        
        return issues
    
    def _check_notice_file(self, target_dir):
        """检查NOTICE文件"""
        issues = []
        
        if not self.check_notice:
            return issues
        
        if not os.path.exists(os.path.join(target_dir, 'NOTICE')):
            issues.append({
                'description': '缺少来源标注文件',
                'risk_level': 'medium',
                'evidence': '项目根目录',
                'details': '项目缺少 NOTICE 文件来标注开源组件的来源'
            })
        
        return issues
    
    def _check_copyright_statements(self, scan_results):
        """检查版权声明"""
        issues = []
        
        if not self.check_copyright:
            return issues
        
        for file_info in scan_results.get('files', []):
            content = file_info.get('content', '')
            
            if not re.search(r'Copyright', content, re.IGNORECASE):
                issues.append({
                    'description': '缺少版权声明',
                    'risk_level': 'low',
                    'evidence': f'文件: {file_info["path"]}',
                    'details': '该文件缺少必要的版权声明'
                })
        
        return issues
    
    def _check_license_compatibility(self, scan_results):
        """检查许可证兼容性"""
        issues = []
        
        project_license = self._detect_project_license(scan_results)
        dependencies = scan_results.get('dependencies', [])
        
        for dep in dependencies:
            dep_license = self._get_component_license(dep.get('name', ''))
            
            if dep_license and project_license:
                if dep_license not in self.license_compatibility.get(project_license, []):
                    issues.append({
                        'description': '许可证兼容性冲突',
                        'risk_level': 'high',
                        'evidence': f'项目许可证: {project_license}\n依赖项许可证: {dep_license}',
                        'details': f'{project_license} 与 {dep_license} 不兼容'
                    })
        
        return issues
    
    def _detect_project_license(self, scan_results):
        """检测项目许可证"""
        for file_info in scan_results.get('files', []):
            content = file_info.get('content', '')
            filename = file_info.get('name', '').upper()
            
            if 'LICENSE' in filename or 'COPYING' in filename:
                for license_name, patterns in self.license_patterns.items():
                    for pattern in patterns:
                        if re.search(pattern, content, re.IGNORECASE):
                            return license_name
        
        return None
    
    def _get_component_license(self, component_name):
        """获取组件许可证"""
        known_licenses = {
            'jquery': 'MIT',
            'lodash': 'MIT',
            'react': 'MIT',
            'axios': 'MIT',
            'mysql-connector-java': 'GPL-2.0',
            'log4j': 'Apache-2.0',
            'spring-core': 'Apache-2.0',
            'tensorflow': 'Apache-2.0',
            'numpy': 'BSD-3-Clause',
            'pandas': 'BSD-3-Clause',
        }
        
        return known_licenses.get(component_name.lower())
