# -*- coding: utf-8 -*-

import hashlib
import re
from pathlib import Path

class CodePlagiarismDetector:
    """源代码抄袭检测模块"""
    
    def __init__(self, config):
        """初始化检测器"""
        self.config = config
        self.enabled = config.get('enabled', True)
        self.min_similarity = config.get('min_similarity', 0.7)
        self.min_block_size = config.get('min_block_size', 10)
        
        # 支持的编程语言
        self.supported_languages = {
            '.py': 'python',
            '.java': 'java',
            '.go': 'go',
            '.js': 'javascript',
            '.ts': 'typescript',
            '.cpp': 'cpp',
            '.c': 'c',
            '.php': 'php'
        }
    
    def detect(self, scan_results):
        """执行检测"""
        if not self.enabled:
            return []
        
        results = []
        files = scan_results.get('files', [])
        
        # 过滤出支持的代码文件
        code_files = [f for f in files if f['extension'] in self.supported_languages]
        
        # 提取代码指纹
        fingerprints = []
        for file in code_files:
            try:
                with open(file['path'], 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read()
                    fingerprint = self._extract_fingerprint(content, file['extension'])
                    fingerprints.append({
                        'file': file,
                        'fingerprint': fingerprint,
                        'content': content
                    })
            except Exception:
                pass
        
        # 检测抄袭
        for i in range(len(fingerprints)):
            for j in range(i + 1, len(fingerprints)):
                similarity = self._calculate_similarity(
                    fingerprints[i]['fingerprint'],
                    fingerprints[j]['fingerprint']
                )
                
                if similarity >= self.min_similarity:
                    # 分析抄袭模式
                    plagiarism_type = self._analyze_plagiarism_type(
                        fingerprints[i]['content'],
                        fingerprints[j]['content']
                    )
                    
                    results.append({
                        'type': 'code_plagiarism',
                        'risk_level': 'high' if similarity > 0.9 else 'medium',
                        'description': f'检测到代码抄袭',
                        'evidence': f'文件1: {fingerprints[i]["file"]["path"]}\n文件2: {fingerprints[j]["file"]["path"]}\n相似度: {similarity:.2f}',
                        'details': f'抄袭类型: {plagiarism_type}\n相似度: {similarity:.2f}',
                        'similarity': similarity
                    })
        
        # 与已知开源代码库对比（模拟）
        open_source_matches = self._compare_with_open_source(code_files)
        results.extend(open_source_matches)
        
        return results
    
    def _extract_fingerprint(self, code, extension):
        """提取代码指纹"""
        # 去除注释和空白字符
        code = self._remove_comments(code, extension)
        code = self._normalize_whitespace(code)
        
        # 提取函数和类定义
        functions = self._extract_functions(code, extension)
        
        # 生成指纹
        fingerprint = hashlib.md5(''.join(functions).encode()).hexdigest()
        return fingerprint
    
    def _remove_comments(self, code, extension):
        """去除注释"""
        if extension == '.py':
            # 去除Python注释
            code = re.sub(r'#.*$', '', code, flags=re.MULTILINE)
        elif extension in ['.java', '.cpp', '.c']:
            # 去除C风格注释
            code = re.sub(r'/\*[\s\S]*?\*/', '', code)
            code = re.sub(r'//.*$', '', code, flags=re.MULTILINE)
        elif extension in ['.js', '.ts', '.php']:
            # 去除JavaScript/PHP注释
            code = re.sub(r'/\*[\s\S]*?\*/', '', code)
            code = re.sub(r'//.*$', '', code, flags=re.MULTILINE)
        elif extension == '.go':
            # 去除Go注释
            code = re.sub(r'//.*$', '', code, flags=re.MULTILINE)
        
        return code
    
    def _normalize_whitespace(self, code):
        """标准化空白字符"""
        # 去除多余的空白字符
        code = re.sub(r'\s+', ' ', code)
        code = code.strip()
        return code
    
    def _extract_functions(self, code, extension):
        """提取函数定义"""
        functions = []
        
        if extension == '.py':
            # 提取Python函数
            matches = re.findall(r'def\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\([^)]*\):', code)
            functions.extend(matches)
        elif extension == '.java':
            # 提取Java方法
            matches = re.findall(r'(?:public|private|protected)\s+\w+\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\([^)]*\)', code)
            functions.extend(matches)
        elif extension == '.go':
            # 提取Go函数
            matches = re.findall(r'func\s+(?:\([^)]*\)\s+)?([a-zA-Z_][a-zA-Z0-9_]*)\s*\([^)]*\)', code)
            functions.extend(matches)
        elif extension in ['.js', '.ts']:
            # 提取JavaScript/TypeScript函数
            matches = re.findall(r'function\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\([^)]*\)', code)
            matches.extend(re.findall(r'const\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*\([^)]*\)\s*=>', code))
            functions.extend(matches)
        elif extension in ['.cpp', '.c']:
            # 提取C/C++函数
            matches = re.findall(r'\w+\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\([^)]*\)', code)
            functions.extend(matches)
        elif extension == '.php':
            # 提取PHP函数
            matches = re.findall(r'function\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\([^)]*\)', code)
            functions.extend(matches)
        
        return functions
    
    def _calculate_similarity(self, fingerprint1, fingerprint2):
        """计算相似度"""
        # 简单的指纹比较
        # 实际项目中应该使用更复杂的算法，如编辑距离、余弦相似度等
        if fingerprint1 == fingerprint2:
            return 1.0
        else:
            # 基于哈希值的简单相似度计算
            similarity = sum(1 for a, b in zip(fingerprint1, fingerprint2) if a == b) / len(fingerprint1)
            return similarity
    
    def _analyze_plagiarism_type(self, code1, code2):
        """分析抄袭类型"""
        # 直接复制
        if code1 == code2:
            return '直接代码复制'
        
        # 变量名修改
        if self._has_variable_renaming(code1, code2):
            return '变量名/函数名修改的伪装抄袭'
        
        # 代码结构调整
        if self._has_structural_changes(code1, code2):
            return '代码结构调整的变相抄袭'
        
        # 注释删除
        if self._has_comment_removal(code1, code2):
            return '注释删除/修改的隐蔽抄袭'
        
        return '疑似抄袭'
    
    def _has_variable_renaming(self, code1, code2):
        """检测变量名修改"""
        # 简单的变量名修改检测
        # 实际项目中应该使用更复杂的静态分析
        return len(set(code1.split()) & set(code2.split())) / len(set(code1.split())) > 0.7
    
    def _has_structural_changes(self, code1, code2):
        """检测代码结构调整"""
        # 简单的结构调整检测
        lines1 = [line.strip() for line in code1.split('\n') if line.strip()]
        lines2 = [line.strip() for line in code2.split('\n') if line.strip()]
        
        common_lines = set(lines1) & set(lines2)
        return len(common_lines) / max(len(lines1), len(lines2)) > 0.6
    
    def _has_comment_removal(self, code1, code2):
        """检测注释删除"""
        # 简单的注释删除检测
        # 实际项目中应该使用更复杂的分析
        lines1 = [line.strip() for line in code1.split('\n') if line.strip()]
        lines2 = [line.strip() for line in code2.split('\n') if line.strip()]
        
        return len(lines1) > len(lines2) and len(set(lines2) - set(lines1)) < 5
    
    def _compare_with_open_source(self, code_files):
        """与已知开源代码库对比"""
        matches = []
        
        # 模拟开源代码库（实际项目中应该连接真实的代码库）
        open_source_code = {
            'jquery': 'function $(selector) { return document.querySelector(selector); }',
            'bootstrap': 'function initTooltip() { /* tooltip initialization */ }',
            'react': 'class Component { render() { return null; } }'
        }
        
        for file in code_files:
            try:
                with open(file['path'], 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read()
                    
                    for library, source_code in open_source_code.items():
                        similarity = self._calculate_similarity(
                            self._extract_fingerprint(content, file['extension']),
                            self._extract_fingerprint(source_code, file['extension'])
                        )
                        
                        if similarity >= self.min_similarity:
                            matches.append({
                                'type': 'code_plagiarism',
                                'risk_level': 'high',
                                'description': f'检测到与开源代码库的抄袭',
                                'evidence': f'文件: {file["path"]}\n开源库: {library}\n相似度: {similarity:.2f}',
                                'details': f'疑似抄袭自 {library} 开源库',
                                'similarity': similarity
                            })
            except Exception:
                pass
        
        return matches
