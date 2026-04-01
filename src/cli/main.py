#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import click
import yaml
import os
from pathlib import Path
from ..scanner.engine import ScannerEngine
from ..detectors.open_source import OpenSourceDetector
from ..detectors.code_plagiarism import CodePlagiarismDetector
from ..detectors.license_compliance import LicenseComplianceDetector
from ..detectors.hidden_risks import HiddenRisksDetector
from ..report.generator import ReportGenerator
from ..database.connection import DatabaseConnection

@click.group()
def cli():
    """企业级软件侵权检测工具"""
    pass

@cli.command()
@click.option('--config', '-c', default='config/config.yaml', help='配置文件路径')
@click.option('--target', '-t', default='.', help='扫描目标目录')
@click.option('--output', '-o', default='reports', help='报告输出目录')
def scan(config, target, output):
    """执行侵权检测扫描"""
    # 加载配置
    config_path = Path(config)
    if not config_path.exists():
        click.echo(f'错误: 配置文件 {config} 不存在')
        return
    
    with open(config_path, 'r', encoding='utf-8') as f:
        config_data = yaml.safe_load(f)
    
    # 初始化扫描引擎
    scanner = ScannerEngine(config_data['scanner'])
    
    # 执行扫描
    click.echo('开始扫描项目...')
    scan_results = scanner.scan(target)
    
    # 初始化检测器
    open_source_detector = OpenSourceDetector(config_data['detectors']['open_source'])
    code_plagiarism_detector = CodePlagiarismDetector(config_data['detectors']['code_plagiarism'])
    license_compliance_detector = LicenseComplianceDetector(config_data['detectors']['license_compliance'])
    hidden_risks_detector = HiddenRisksDetector(config_data['detectors']['hidden_risks'])
    
    # 执行检测
    click.echo('执行开源组件侵权检测...')
    open_source_results = open_source_detector.detect(scan_results)
    
    click.echo('执行源代码抄袭检测...')
    code_plagiarism_results = code_plagiarism_detector.detect(scan_results)
    
    click.echo('执行许可证合规检测...')
    license_compliance_results = license_compliance_detector.detect(scan_results)
    
    click.echo('执行隐性侵权风险检测...')
    hidden_risks_results = hidden_risks_detector.detect(scan_results)
    
    # 汇总检测结果
    all_results = {
        'open_source': open_source_results,
        'code_plagiarism': code_plagiarism_results,
        'license_compliance': license_compliance_results,
        'hidden_risks': hidden_risks_results
    }
    
    # 生成报告
    click.echo('生成检测报告...')
    report_generator = ReportGenerator(config_data['report'])
    report_generator.generate(all_results, output)
    
    click.echo(f'扫描完成! 报告已生成到 {output} 目录')

@cli.command()
def init_db():
    """初始化数据库"""
    from ..database.schema import create_tables
    
    config_path = Path('config/config.yaml')
    if not config_path.exists():
        click.echo('错误: 配置文件不存在')
        return
    
    with open(config_path, 'r', encoding='utf-8') as f:
        config_data = yaml.safe_load(f)
    
    db_config = config_data['database']['postgres']
    create_tables(db_config)
    click.echo('数据库初始化完成!')

@cli.command()
@click.option('--version', '-v', is_flag=True, help='显示版本信息')
def info(version):
    """显示工具信息"""
    if version:
        click.echo('软件侵权检测工具 v1.0.0')
    else:
        click.echo('企业级软件侵权检测工具')
        click.echo('用于检测项目中的软件侵权行为')

if __name__ == '__main__':
    cli()
