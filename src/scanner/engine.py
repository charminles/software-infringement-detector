# -*- coding: utf-8 -*-

import os
import re
import json
import toml
import xml.etree.ElementTree as ET

class ScannerEngine:
    """项目与代码深度扫描引擎"""
    
    def __init__(self, config):
        self.config = config
        self.depth = config.get('depth', 10)
        self.max_files = config.get('max_files', 10000)
        self.whitelist = config.get('whitelist', [])
        self.blacklist = config.get('blacklist', [])
        
    def scan(self, target):
        """扫描目标目录或文件"""
        results = {
            'files': [],
            'dependencies': [],
            'git_history': [],
            'metadata': {}
        }
        
        if os.path.isfile(target):
            results['files'].append(self._scan_file(target))
        elif os.path.isdir(target):
            results['files'] = self._scan_directory(target)
            results['dependencies'] = self._extract_dependencies(target)
            results['git_history'] = self._scan_git_history(target)
        
        return results
    
    def _scan_directory(self, target_dir, current_depth=0):
        """递归扫描目录"""
        files = []
        
        if current_depth > self.depth:
            return files
        
        try:
            for entry in os.listdir(target_dir):
                path = os.path.join(target_dir, entry)
                
                if self._is_whitelisted(entry):
                    continue
                
                if self._is_blacklisted(entry):
                    continue
                
                if os.path.isfile(path):
                    files.append(self._scan_file(path))
                elif os.path.isdir(path):
                    files.extend(self._scan_directory(path, current_depth + 1))
                
                if len(files) >= self.max_files:
                    break
        except PermissionError:
            pass
        
        return files
    
    def _scan_file(self, file_path):
        """扫描单个文件"""
        file_info = {
            'path': file_path,
            'name': os.path.basename(file_path),
            'size': os.path.getsize(file_path),
            'extension': os.path.splitext(file_path)[1],
            'content': self._read_file_content(file_path)
        }
        
        return file_info
    
    def _read_file_content(self, file_path):
        """读取文件内容"""
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                return f.read()
        except:
            return ""
    
    def _is_whitelisted(self, name):
        """检查是否在白名单中"""
        for pattern in self.whitelist:
            if re.match(pattern.replace('*', '.*'), name):
                return True
        return False
    
    def _is_blacklisted(self, name):
        """检查是否在黑名单中"""
        for pattern in self.blacklist:
            if re.match(pattern.replace('*', '.*'), name):
                return True
        return False
    
    def _extract_dependencies(self, target_dir):
        """提取项目依赖"""
        dependencies = []
        
        dependency_files = {
            'package.json': self._parse_npm,
            'requirements.txt': self._parse_pip,
            'setup.py': self._parse_setup,
            'pom.xml': self._parse_maven,
            'go.mod': self._parse_gomod,
            'composer.json': self._parse_composer,
            'Cargo.toml': self._parse_cargo
        }
        
        for filename, parser in dependency_files.items():
            filepath = os.path.join(target_dir, filename)
            if os.path.exists(filepath):
                try:
                    deps = parser(filepath)
                    dependencies.extend(deps)
                except:
                    pass
        
        return dependencies
    
    def _parse_npm(self, filepath):
        """解析npm配置文件"""
        with open(filepath, 'r', encoding='utf-8') as f:
            data = json.load(f)
        
        deps = []
        for name, version in data.get('dependencies', {}).items():
            deps.append({'name': name, 'version': version, 'manager': 'npm'})
        for name, version in data.get('devDependencies', {}).items():
            deps.append({'name': name, 'version': version, 'manager': 'npm'})
        
        return deps
    
    def _parse_pip(self, filepath):
        """解析pip配置文件"""
        deps = []
        with open(filepath, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith('#'):
                    match = re.match(r'^([a-zA-Z0-9_-]+)([=<>~].+)?$', line)
                    if match:
                        name = match.group(1)
                        version = match.group(2) or ''
                        deps.append({'name': name, 'version': version, 'manager': 'pip'})
        
        return deps
    
    def _parse_setup(self, filepath):
        """解析setup.py"""
        deps = []
        with open(filepath, 'r', encoding='utf-8') as f:
            content = f.read()
        
        match = re.search(r'install_requires\s*=\s*\[([^\]]+)\]', content)
        if match:
            for dep in match.group(1).split(','):
                dep = dep.strip().strip('\'"')
                if dep:
                    deps.append({'name': dep, 'version': '', 'manager': 'pip'})
        
        return deps
    
    def _parse_maven(self, filepath):
        """解析Maven配置文件"""
        deps = []
        try:
            tree = ET.parse(filepath)
            root = tree.getroot()
            
            for dependency in root.findall('.//{http://maven.apache.org/POM/4.0.0}dependency'):
                group_id = dependency.find('{http://maven.apache.org/POM/4.0.0}groupId')
                artifact_id = dependency.find('{http://maven.apache.org/POM/4.0.0}artifactId')
                version = dependency.find('{http://maven.apache.org/POM/4.0.0}version')
                
                if group_id is not None and artifact_id is not None:
                    name = f"{group_id.text}:{artifact_id.text}"
                    ver = version.text if version is not None else ''
                    deps.append({'name': name, 'version': ver, 'manager': 'maven'})
        except:
            pass
        
        return deps
    
    def _parse_gomod(self, filepath):
        """解析Go模块配置"""
        deps = []
        with open(filepath, 'r', encoding='utf-8') as f:
            content = f.read()
        
        for line in content.split('\n'):
            match = re.match(r'^\s+(\S+)\s+(\S+)', line)
            if match:
                deps.append({'name': match.group(1), 'version': match.group(2), 'manager': 'gomod'})
        
        return deps
    
    def _parse_composer(self, filepath):
        """解析Composer配置文件"""
        with open(filepath, 'r', encoding='utf-8') as f:
            data = json.load(f)
        
        deps = []
        for name, version in data.get('require', {}).items():
            deps.append({'name': name, 'version': version, 'manager': 'composer'})
        for name, version in data.get('require-dev', {}).items():
            deps.append({'name': name, 'version': version, 'manager': 'composer'})
        
        return deps
    
    def _parse_cargo(self, filepath):
        """解析Cargo配置文件"""
        with open(filepath, 'r', encoding='utf-8') as f:
            data = toml.load(f)
        
        deps = []
        for name, info in data.get('dependencies', {}).items():
            if isinstance(info, str):
                deps.append({'name': name, 'version': info, 'manager': 'cargo'})
            elif isinstance(info, dict):
                version = info.get('version', '')
                deps.append({'name': name, 'version': version, 'manager': 'cargo'})
        
        return deps
    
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
        except (git.exc.InvalidGitRepositoryError, git.exc.NoSuchPathError, ImportError):
            pass
        
        return git_history
