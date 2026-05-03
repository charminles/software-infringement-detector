# -*- coding: utf-8 -*-
"""
Charminles v2.0 - 主程序入口
企业级开源知识产权检测工具
"""

import click
import yaml
import os
import sys
import logging
from pathlib import Path

# 添加项目路径
project_root = Path(__file__).parent.parent.parent
sys.path.insert(0, str(project_root))

from src.scanner.engine import ScannerEngine
from src.detectors.open_source import OpenSourceDetector
from src.detectors.code_plagiarism import CodePlagiarismDetector
from src.detectors.license_compliance import LicenseComplianceDetector
from src.detectors.hidden_risks import HiddenRisksDetector
from src.report.generator import ReportGenerator

# 新功能导入
try:
    from src.licenses import knowledge_base
    from src.dependency import DependencyTree, PackageInfo
    from src.report import (
        SPDXGenerator,
        CycloneDXGenerator,
        ChinaStandardReportGenerator
    )
    from src.ide import start_server
except ImportError as e:
    print(f"警告: 部分新功能模块导入失败: {e}")

# 配置日志
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


def load_config(config_path: str = "config/config.yaml") -> dict:
    """加载配置文件"""
    with open(config_path, 'r', encoding='utf-8') as f:
        return yaml.safe_load(f)


@click.group()
@click.version_option(version="2.0.0")
def cli():
    """Charminles - 企业级开源知识产权检测工具 v2.0"""
    pass


@cli.command('scan')
@click.option('--config', '-c', default='config/config.yaml', help='配置文件路径')
@click.option('--target', '-t', required=True, help='目标目录或文件路径')
@click.option('--output', '-o', default='reports', help='报告输出目录')
@click.option('--formats', '-f', multiple=True, 
              help='输出格式(html/pdf/json/markdown/spdx/cyclonedx')
@click.option('--v2/--v1', default=True, help='使用v2.0新功能')
def scan(config, target, output, formats, v2):
    """执行侵权检测扫描"""
    logger.info(f"Charminles v2.0 - 开始扫描")
    
    config_data = load_config(config)
    
    # 创建输出目录
    os.makedirs(output, exist_ok=True)
    
    logger.info(f"目标路径: {target}")
    
    scanner = ScannerEngine(config_data['scanner'])
    
    logger.info("开始扫描...")
    scan_results = scanner.scan(target)
    
    logger.info("执行检测...")
    open_source_detector = OpenSourceDetector(config_data['detectors']['open_source'])
    open_source_results = open_source_detector.detect(scan_results)
    
    code_plagiarism_detector = CodePlagiarismDetector(config_data['detectors']['code_plagiarism'])
    code_plagiarism_results = code_plagiarism_detector.detect(scan_results)
    
    license_compliance_detector = LicenseComplianceDetector(config_data['detectors']['license_compliance'])
    license_compliance_results = license_compliance_detector.detect(scan_results)
    
    hidden_risks_detector = HiddenRisksDetector(config_data['detectors']['hidden_risks'])
    hidden_risks_results = hidden_risks_detector.detect(scan_results)
    
    all_results = {
        "open_source": open_source_results,
        "code_plagiarism": code_plagiarism_results,
        "license_compliance": license_compliance_results,
        "hidden_risks": hidden_risks_results,
        "dependencies": scan_results.get('dependencies', []),
        "files": scan_results.get('files', [])
    }
    
    # 生成报告
    report_config = config_data['report'].copy()
    if formats:
        report_config['formats'] = list(formats)
    
    logger.info("生成报告...")
    report_generator = ReportGenerator(report_config)
    
    # 如果启用v2.0新功能
    if v2:
        try:
            # 生成SPDX
            if 'spdx' in report_config['formats']:
                spdx_generator = SPDXGenerator(config_data)
                spdx_content = spdx_generator.generate_spdx_document(
                    project_name=Path(target).name,
                    scan_results=all_results
                )
                with open(Path(output) / 'sbom.spdx.json', 'w', encoding='utf-8') as f:
                    f.write(spdx_content)
                logger.info("✓ SPDX报告已生成")
            
            # 生成CycloneDX
            if 'cyclonedx' in report_config['formats']:
                cyclonedx_generator = CycloneDXGenerator(config_data)
                cyclonedx_content = cyclonedx_generator.generate_cyclonedx_document(
                    project_name=Path(target).name,
                    scan_results=all_results
                )
                with open(Path(output) / 'sbom.cyclonedx.json', 'w', encoding='utf-8') as f:
                    f.write(cyclonedx_content)
                logger.info("✓ CycloneDX报告已生成")
            
            # 生成信通院标准报告
            if 'markdown' in report_config['formats']:
                china_report_gen = ChinaStandardReportGenerator(config_data)
                compliance_issues = []
                for detector_results in all_results.values():
                    if isinstance(detector_results, list):
                        compliance_issues.extend(detector_results)
                china_report = china_report_gen.generate_china_compliance_report(
                    project_name=Path(target).name,
                    scan_results=all_results,
                    compliance_issues=compliance_issues
                )
                import json
                with open(Path(output) / 'china_compliance.json', 'w', encoding='utf-8') as f:
                    json.dump(china_report, f, ensure_ascii=False, indent=2)
                logger.info("✓ 信通院标准报告已生成")
        except Exception as e:
            logger.warning(f"v2.0部分功能报告生成失败: {e}")
    
    # 生成标准报告
    report_generator.generate(all_results, output)
    
    # 统计结果
    total_issues = 0
    risk_counts = {'high': 0, 'medium': 0, 'low': 0}
    
    for results in all_results.values():
        if isinstance(results, list):
            total_issues += len(results)
            for issue in results:
                risk_level = issue.get('risk_level', 'medium')
                if risk_level in risk_counts:
                    risk_counts[risk_level] += 1
    
    click.echo("\n" + "="*60)
    click.echo(f"扫描完成!")
    click.echo(f"检测到 {total_issues} 个问题")
    click.echo(f"高危: {risk_counts['high']}")
    click.echo(f"中危: {risk_counts['medium']}")
    click.echo(f"低危: {risk_counts['low']}")
    click.echo(f"报告已保存到: {os.path.abspath(output)}")
    click.echo("="*60 + "\n")


@cli.command('ide')
@click.option('--config', '-c', default='config/config.yaml', help='配置文件路径')
@click.option('--host', default='127.0.0.1', help='监听地址')
@click.option('--port', '-p', default=8765, type=int, help='监听端口')
def ide(config, host, port):
    """启动IDE集成服务(FastAPI)"""
    logger.info("Charminles v2.0 - IDE集成服务")
    logger.info(f"服务地址: http://{host}:{port}")
    logger.info("按 Ctrl+C 停止服务")
    start_server(host, port)


@cli.command('license')
@click.option('--list', '-l', is_flag=True, help='列出支持的许可证')
@click.option('--check', '-c', help='检查指定文件的许可证')
@click.option('--text', '-t', help='通过文本识别许可证')
def license_check(list, check, text):
    """许可证相关操作"""
    try:
        from src.licenses import knowledge_base
        
        if list:
            click.echo("支持的许可证列表")
            click.echo("="*40)
            for lic_id in knowledge_base.licenses:
                lic_info = knowledge_base.get_license(lic_id)
                if lic_info:
                    risk = lic_info.risk_level.value if hasattr(lic_info.risk_level, 'value') else str(lic_info.risk_level)
                    click.echo(f"{lic_info.id}: {lic_info.name}")
                    click.echo(f"  风险等级: {risk}")
                    click.echo(f"  商业用途: {'允许' if lic_info.commercial_use else '限制'}")
                    click.echo(f"  源码要求: {'需要' if lic_info.source_code_required else '不需要'}")
                    click.echo("")
        
        elif check:
            if os.path.exists(check):
                with open(check, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read()
                from src.licenses import license_identifier
                result = license_identifier.identify_license(content, check)
                if result.license:
                    click.echo(f"识别到许可证: {result.license.id} - {result.license.name}")
                    click.echo(f"置信度: {result.confidence:.2%}")
                    click.echo(f"识别方法: {result.method}")
                else:
                    click.echo("未能识别许可证")
        
        elif text:
            from src.licenses import license_identifier
            result = license_identifier.identify_license(text)
            if result.license:
                click.echo(f"识别到许可证: {result.license.id} - {result.license.name}")
                click.echo(f"置信度: {result.confidence:.2%}")
                click.echo(f"识别方法: {result.method}")
            else:
                click.echo("未能识别许可证")
    except Exception as e:
        click.echo(f"错误: {e}")


@cli.command('init')
@click.option('--config', '-c', default='config/config.yaml', help='配置文件路径')
def init(config):
    """初始化配置文件"""
    default_config = {
        'scanner': {
            'enabled': True,
            'depth': 10,
            'max_files': 10000,
            'whitelist': ['*.py', '*.js', '*.java', '*.go', '*.ts', '*.php'],
            'blacklist': ['*.pyc', '__pycache__', 'node_modules', '.git', 'dist', 'build']
        },
        'detectors': {
            'open_source': {'enabled': True, 'strict_mode': True,
                       'allow_licenses': ['MIT', 'Apache-2.0', 'BSD-2-Clause', 'BSD-3-Clause', 'MulanPSL-2.0'],
                       'block_licenses': ['GPL-2.0', 'GPL-3.0', 'AGPL-3.0']},
            'code_plagiarism': {'enabled': True, 'min_similarity': 0.7, 'max_files': 500},
            'license_compliance': {'enabled': True, 'check_notice': True, 'check_copyright': True},
            'hidden_risks': {'enabled': True, 'check_vulnerabilities': True, 'check_deprecated': True}
        },
        'report': {
            'formats': ['html', 'pdf', 'markdown', 'json', 'spdx', 'cyclonedx'],
            'output_dir': 'reports', 'verbosity': 'detailed'
        },
        'ide': {'enabled': True, 'host': '127.0.0.1', 'port': 8765, 'cache_enabled': True, 'cache_ttl': 3600},
        'ecosystem': {'gitee_enabled': True, 'gitee_access_token': '', 'openeuler_enabled': True, 'sync_interval': 86400},
        'database': {'host': 'localhost', 'port': 5432, 'database': 'charminles', 'username': 'admin', 'password': 'password'}
    }
    
    os.makedirs(os.path.dirname(config), exist_ok=True)
    
    with open(config, 'w', encoding='utf-8') as f:
        yaml.dump(default_config, f, default_flow_style=False, allow_unicode=True)
    
    click.echo(f"配置文件已创建: {config}")


if __name__ == '__main__':
    cli()
