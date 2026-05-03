# -*- coding: utf-8 -*-

import re
import hashlib
from difflib import SequenceMatcher

class CodePlagiarismDetector:
    """源代码抄袭/复制侵权检测模块"""
    
    def __init__(self, config):
        self.config = config
        self.min_similarity = config.get('min_similarity', 0.7)
        self.max_files = config.get('max_files', 500)
        
        self.code_signatures = {
            'quick_sort': self._generate_signature('def quick_sort(arr):\n    if len(arr) <= 1:\n        return arr\n    pivot = arr[len(arr) // 2]\n    left = [x for x in arr if x < pivot]\n    middle = [x for x in arr if x == pivot]\n    right = [x for x in arr if x > pivot]\n    return quick_sort(left) + middle + quick_sort(right)'),
            'binary_search': self._generate_signature('def binary_search(arr, target):\n    low, high = 0, len(arr) - 1\n    while low <= high:\n        mid = (low + high) // 2\n        if arr[mid] == target:\n            return mid\n        elif arr[mid] < target:\n            low = mid + 1\n        else:\n            high = mid - 1\n    return -1'),
            'jquery_init': self._generate_signature('$(document).ready(function() {\n    // code here\n});'),
            'python_class': self._generate_signature('class MyClass:\n    def __init__(self):\n        pass\n    def method(self):\n        pass'),
        }
    
    def _generate_signature(self, code):
        """生成代码签名"""
        clean_code = self._clean_code(code)
        return hashlib.md5(clean_code.encode()).hexdigest()
    
    def _clean_code(self, code):
        """清理代码，去除注释和空白"""
        # 去除单行注释
        code = re.sub(r'//.*$', '', code, flags=re.MULTILINE)
        code = re.sub(r'#.*$', '', code, flags=re.MULTILINE)
        
        # 去除多行注释
        code = re.sub(r'/\*.*?\*/', '', code, flags=re.DOTALL)
        
        # 去除空白字符
        code = re.sub(r'\s+', '', code)
        
        return code
    
    def detect(self, scan_results):
        """检测源代码抄袭"""
        issues = []
        
        files = scan_results.get('files', [])[:self.max_files]
        
        issues.extend(self._detect_known_plagiarism(files))
        issues.extend(self._detect_internal_plagiarism(files))
        
        return issues
    
    def _detect_known_plagiarism(self, files):
        """检测与已知开源代码的抄袭"""
        issues = []
        
        for file_info in files:
            content = file_info.get('content', '')
            clean_content = self._clean_code(content)
            
            if len(clean_content) < 100:
                continue
            
            file_hash = hashlib.md5(clean_content.encode()).hexdigest()
            
            for signature_name, signature_hash in self.code_signatures.items():
                if file_hash == signature_hash:
                    issues.append({
                        'description': f'检测到与{signature_name}的代码抄袭',
                        'risk_level': 'high',
                        'evidence': f'文件: {file_info["path"]}',
                        'details': f'代码与{signature_name}高度相似，疑似抄袭'
                    })
        
        return issues
    
    def _detect_internal_plagiarism(self, files):
        """检测项目内部的代码重复"""
        issues = []
        
        source_files = [f for f in files if f.get('extension') in ['.py', '.js', '.java', '.go', '.cpp', '.php']]
        
        for i, file1 in enumerate(source_files):
            for j, file2 in enumerate(source_files):
                if i >= j:
                    continue
                
                content1 = file1.get('content', '')
                content2 = file2.get('content', '')
                
                similarity = self._calculate_similarity(content1, content2)
                
                if similarity >= self.min_similarity and len(content1) > 100:
                    issues.append({
                        'description': '检测到代码重复/抄袭',
                        'risk_level': 'medium',
                        'evidence': f'文件1: {file1["path"]}\n文件2: {file2["path"]}\n相似度: {similarity:.2f}',
                        'details': '两个文件存在高度相似的代码片段，可能存在代码抄袭或重复'
                    })
        
        return issues
    
    def _calculate_similarity(self, code1, code2):
        """计算代码相似度"""
        clean1 = self._clean_code(code1)
        clean2 = self._clean_code(code2)
        
        if not clean1 or not clean2:
            return 0.0
        
        matcher = SequenceMatcher(None, clean1, clean2)
        return matcher.ratio()
