# -*- coding: utf-8 -*-

import os
import fnmatch
from pathlib import Path
import git
import json
import toml
import yaml
import xml.etree.ElementTree as ET

class ScannerEngine:
    """核心扫描引擎"""
    
    def __init__(self, config):
        """初始化扫描引擎"""
        self.config = config
        self.exclude_patterns = config.get('exclude_patterns', [])
        self.scan_depth = config.get('scan_depth', 10)
        self.package_managers = config.get('package_managers', [])
    
    def scan(self, target_dir):
        """执行扫描"""
        results = {
            'files': [],
            'packages': {},
            'git_history': []
        }
        
        # 扫描文件
        results['files'] = self._scan_files(target_dir)
        
        # 扫描包管理器配置
        results['packages'] = self._scan_packages(target_dir)
        
        # 扫描Git历史
        results['git_history'] = self._scan_git_history(target_dir)
        
        return results
    
    def _scan_files(self, target_dir):
        """扫描文件"""
        files = []
        target_path = Path(target_dir)
        
        for root, dirs, filenames in os.walk(target_path):
            # 计算当前深度
            current_depth = len(Path(root).relative_to(target_path).parts)
            if current_depth > self.scan_depth:
                continue
            
            # 过滤目录
            dirs[:] = [d for d in dirs if not self._should_exclude(d)]
            
            # 扫描文件
            for filename in filenames:
                if self._should_exclude(filename):
                    continue
                
                file_path = Path(root) / filename
                files.append({
                    'path': str(file_path),
                    'name': filename,
                    'size': os.path.getsize(file_path),
                    'extension': file_path.suffix
                })
        
        return files
    
    def _scan_packages(self, target_dir):
        """扫描包管理器配置"""
        packages = {}
        target_path = Path(target_dir)
        
        # 支持的包管理器配置文件
        package_files = {
            'pypi': ['pyproject.toml', 'setup.py', 'requirements.txt'],
            'npm': ['package.json', 'package-lock.json', 'yarn.lock'],
            'maven': ['pom.xml'],
            'gradle': ['build.gradle', 'settings.gradle'],
            'go': ['go.mod', 'go.sum'],
            'composer': ['composer.json', 'composer.lock'],
            'nuget': ['packages.config', '*.csproj']
        }
        
        for pm in self.package_managers:
            if pm not in package_files:
                continue
            
            for config_file in package_files[pm]:
                for root, dirs, filenames in os.walk(target_path):
                    if config_file in filenames:
                        file_path = Path(root) / config_file
                        packages[pm] = packages.get(pm, []) + [{
                            'path': str(file_path),
                            'content': self._read_package_file(file_path, pm)
                        }]
        
        return packages
    
    def _scan_git_history(self, target_dir):
        """扫描Git历史"""
        git_history = []
        
        try:
            import git
            repo = git.Repo(target_dir)
            for commit in repo.iter_commits('HEAD', max_count=100):
                git_history.append({
                    'hash': commit.hexsha,
                    'message': commit.message.strip(),
                    'author': str(commit.author),
                    'date': commit.committed_datetime.isoformat()
                })
        except (git.exc.InvalidGitRepositoryError, git.exc.NoSuchPathError):
            pass
        except ImportError:
            pass
        
        return git_history
    
    def _should_exclude(self, name):
        """判断是否应该排除"""
        for pattern in self.exclude_patterns:
            if fnmatch.fnmatch(name, pattern):
                return True
        return False
    
    def _read_package_file(self, file_path, package_manager):
        """读取包管理器配置文件"""
        try:
            if file_path.suffix == '.json':
                with open(file_path, 'r', encoding='utf-8') as f:
                    return json.load(f)
            elif file_path.suffix == '.toml':
                with open(file_path, 'r', encoding='utf-8') as f:
                    return toml.load(f)
            elif file_path.suffix == '.yaml' or file_path.suffix == '.yml':
                with open(file_path, 'r', encoding='utf-8') as f:
                    return yaml.safe_load(f)
            elif file_path.suffix == '.xml':
                tree = ET.parse(file_path)
                root = tree.getroot()
                return self._xml_to_dict(root)
            else:
                with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                    return f.read()
        except Exception:
            return None
    
    def _xml_to_dict(self, element):
        """将XML转换为字典"""
        result = {}
        for child in element:
            if len(child) > 0:
                result[child.tag] = self._xml_to_dict(child)
            else:
                result[child.tag] = child.text
        return result
