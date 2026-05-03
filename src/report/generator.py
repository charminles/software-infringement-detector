# -*- coding: utf-8 -*-

import os
import json
import markdown
from pathlib import Path
from datetime import datetime
from jinja2 import Template
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas
from reportlab.lib.units import cm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont

class ReportGenerator:
    """侵权证据固化与报告生成系统"""
    
    def __init__(self, config):
        """初始化报告生成器"""
        self.config = config
        self.formats = config.get('formats', ['html', 'pdf', 'json', 'markdown'])
        self.output_dir = config.get('output_dir', 'reports')
        self.verbosity = config.get('verbosity', 'detailed')
        
        os.makedirs(self.output_dir, exist_ok=True)
    
    def generate(self, results, output_dir=None):
        """生成报告"""
        if output_dir:
            self.output_dir = output_dir
            os.makedirs(self.output_dir, exist_ok=True)
        
        report_data = self._prepare_report_data(results)
        
        for fmt in self.formats:
            if fmt == 'html':
                self._generate_html(report_data)
            elif fmt == 'pdf':
                self._generate_pdf(report_data)
            elif fmt == 'json':
                self._generate_json(report_data)
            elif fmt == 'markdown':
                self._generate_markdown(report_data)
    
    def _prepare_report_data(self, results):
        """准备报告数据"""
        all_issues = []
        for detector_type, detector_results in results.items():
            all_issues.extend(detector_results)
        
        risk_counts = {
            'high': 0,
            'medium': 0,
            'low': 0
        }
        for issue in all_issues:
            risk_level = issue.get('risk_level', 'medium')
            if risk_level in risk_counts:
                risk_counts[risk_level] += 1
        
        high_risk_issues = [issue for issue in all_issues if issue.get('risk_level') == 'high']
        
        report_data = {
            'project_info': {
                'name': '检测项目',
                'scan_time': datetime.now().isoformat(),
                'scan_range': '项目目录'
            },
            'summary': {
                'total_issues': len(all_issues),
                'risk_counts': risk_counts,
                'high_risk_count': len(high_risk_issues)
            },
            'high_risk_issues': high_risk_issues,
            'all_issues': all_issues,
            'detailed_results': results
        }
        
        return report_data
    
    def _generate_html(self, report_data):
        """生成HTML报告"""
        template = Template('''
<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>软件侵权检测报告</title>
    <style>
        body {
            font-family: Arial, sans-serif;
            line-height: 1.6;
            color: #333;
            max-width: 1200px;
            margin: 0 auto;
            padding: 20px;
        }
        h1, h2, h3 {
            color: #2c3e50;
        }
        .summary {
            background-color: #f8f9fa;
            padding: 20px;
            border-radius: 5px;
            margin-bottom: 30px;
        }
        .risk-level {
            display: inline-block;
            padding: 3px 10px;
            border-radius: 12px;
            font-size: 12px;
            font-weight: bold;
        }
        .risk-high {
            background-color: #f8d7da;
            color: #721c24;
        }
        .risk-medium {
            background-color: #fff3cd;
            color: #856404;
        }
        .risk-low {
            background-color: #d4edda;
            color: #155724;
        }
        .issue {
            border: 1px solid #ddd;
            border-radius: 5px;
            padding: 15px;
            margin-bottom: 15px;
        }
        .issue-header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 10px;
        }
        .issue-description {
            font-weight: bold;
            margin-bottom: 10px;
        }
        .issue-evidence {
            background-color: #f8f9fa;
            padding: 10px;
            border-radius: 3px;
            margin: 10px 0;
            font-family: monospace;
            white-space: pre-wrap;
        }
        .issue-details {
            color: #666;
            font-size: 14px;
        }
    </style>
</head>
<body>
    <h1>软件侵权检测报告</h1>
    
    <div class="summary">
        <h2>项目信息</h2>
        <p><strong>项目名称:</strong> {{ project_info.name }}</p>
        <p><strong>扫描时间:</strong> {{ project_info.scan_time }}</p>
        <p><strong>扫描范围:</strong> {{ project_info.scan_range }}</p>
        
        <h2>侵权概况</h2>
        <p><strong>侵权总数:</strong> {{ summary.total_issues }}</p>
        <p><strong>风险等级分布:</strong></p>
        <ul>
            <li>高危: {{ summary.risk_counts.high }}</li>
            <li>中危: {{ summary.risk_counts.medium }}</li>
            <li>低危: {{ summary.risk_counts.low }}</li>
        </ul>
    </div>
    
    {% if summary.high_risk_count > 0 %}
    <h2>高危侵权清单</h2>
    {% for issue in high_risk_issues %}
    <div class="issue">
        <div class="issue-header">
            <span class="issue-description">{{ issue.description }}</span>
            <span class="risk-level risk-high">高危</span>
        </div>
        <div class="issue-evidence">{{ issue.evidence }}</div>
        <div class="issue-details">{{ issue.details }}</div>
    </div>
    {% endfor %}
    {% endif %}
    
    <h2>详细侵权证据</h2>
    {% for issue in all_issues %}
    <div class="issue">
        <div class="issue-header">
            <span class="issue-description">{{ issue.description }}</span>
            <span class="risk-level risk-{{ issue.risk_level }}">{{ issue.risk_level }}</span>
        </div>
        <div class="issue-evidence">{{ issue.evidence }}</div>
        <div class="issue-details">{{ issue.details }}</div>
    </div>
    {% endfor %}
</body>
</html>
        ''')
        
        html_content = template.render(**report_data)
        output_path = Path(self.output_dir) / 'report.html'
        
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(html_content)
    
    def _generate_pdf(self, report_data):
        """生成PDF报告"""
        output_path = Path(self.output_dir) / 'report.pdf'
        c = canvas.Canvas(str(output_path), pagesize=A4)
        width, height = A4
        
        try:
            pdfmetrics.registerFont(TTFont('SimHei', 'simhei.ttf'))
            font_name = 'SimHei'
        except:
            font_name = 'Helvetica'
        
        y = height - 2*cm
        
        c.setFont(font_name, 16)
        c.drawString(2*cm, y, '软件侵权检测报告')
        y -= 1.5*cm
        
        c.setFont(font_name, 12)
        c.drawString(2*cm, y, '项目信息')
        y -= 0.5*cm
        
        c.setFont(font_name, 10)
        c.drawString(2.5*cm, y, f'项目名称: {report_data["project_info"]["name"]}')
        y -= 0.5*cm
        c.drawString(2.5*cm, y, f'扫描时间: {report_data["project_info"]["scan_time"]}')
        y -= 0.5*cm
        c.drawString(2.5*cm, y, f'扫描范围: {report_data["project_info"]["scan_range"]}')
        y -= 1*cm
        
        c.setFont(font_name, 12)
        c.drawString(2*cm, y, '侵权概况')
        y -= 0.5*cm
        
        c.setFont(font_name, 10)
        c.drawString(2.5*cm, y, f'侵权总数: {report_data["summary"]["total_issues"]}')
        y -= 0.5*cm
        c.drawString(2.5*cm, y, f'高危: {report_data["summary"]["risk_counts"]["high"]}')
        y -= 0.5*cm
        c.drawString(2.5*cm, y, f'中危: {report_data["summary"]["risk_counts"]["medium"]}')
        y -= 0.5*cm
        c.drawString(2.5*cm, y, f'低危: {report_data["summary"]["risk_counts"]["low"]}')
        y -= 1*cm
        
        if report_data["summary"]["high_risk_count"] > 0:
            c.setFont(font_name, 12)
            c.drawString(2*cm, y, '高危侵权清单')
            y -= 0.5*cm
            
            for issue in report_data["high_risk_issues"]:
                c.setFont(font_name, 10)
                c.drawString(2.5*cm, y, f'• {issue["description"]}')
                y -= 0.4*cm
                c.drawString(3*cm, y, f'证据: {issue["evidence"][:50]}...')
                y -= 0.4*cm
                if y < 2*cm:
                    c.showPage()
                    y = height - 2*cm
        
        c.setFont(font_name, 12)
        c.drawString(2*cm, y, '详细侵权证据')
        y -= 0.5*cm
        
        for issue in report_data["all_issues"]:
            c.setFont(font_name, 10)
            c.drawString(2.5*cm, y, f'• {issue["description"]}')
            y -= 0.4*cm
            c.drawString(3*cm, y, f'风险等级: {issue["risk_level"]}')
            y -= 0.4*cm
            c.drawString(3*cm, y, f'证据: {issue["evidence"][:50]}...')
            y -= 0.4*cm
            if y < 2*cm:
                c.showPage()
                y = height - 2*cm
        
        c.save()
    
    def _generate_json(self, report_data):
        """生成JSON报告"""
        output_path = Path(self.output_dir) / 'report.json'
        
        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(report_data, f, ensure_ascii=False, indent=2)
    
    def _generate_markdown(self, report_data):
        """生成Markdown报告"""
        markdown_content = f'''# 软件侵权检测报告

## 项目信息
- **项目名称**: {report_data["project_info"]["name"]}
- **扫描时间**: {report_data["project_info"]["scan_time"]}
- **扫描范围**: {report_data["project_info"]["scan_range"]}

## 侵权概况
- **侵权总数**: {report_data["summary"]["total_issues"]}
- **风险等级分布**:
  - 高危: {report_data["summary"]["risk_counts"]["high"]}
  - 中危: {report_data["summary"]["risk_counts"]["medium"]}
  - 低危: {report_data["summary"]["risk_counts"]["low"]}

'''
        
        if report_data["summary"]["high_risk_count"] > 0:
            markdown_content += "## 高危侵权清单\n"
            for issue in report_data["high_risk_issues"]:
                markdown_content += f'''### {issue["description"]}
**风险等级**: 高危
**证据**:
```
{issue["evidence"]}
```
**详情**: {issue["details"]}
'''
        
        markdown_content += "## 详细侵权证据\n"
        for issue in report_data["all_issues"]:
            markdown_content += f'''### {issue["description"]}
**风险等级**: {issue["risk_level"]}
**证据**:
```
{issue["evidence"]}
```
**详情**: {issue["details"]}
'''
        
        output_path = Path(self.output_dir) / 'report.md'
        
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(markdown_content)
