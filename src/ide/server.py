# -*- coding: utf-8 -*-
"""
IDE集成服务 - v2.0
FastAPI本地RPC服务，支持IDE插件实时通信
"""

import os
import logging
from typing import Dict, List, Any, Optional
from fastapi import FastAPI, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel
import uvicorn

logger = logging.getLogger(__name__)

app = FastAPI(title="Charminles IDE Service", version="2.0.0")


class ScanRequest(BaseModel):
    """扫描请求模型"""
    target_path: str
    scan_type: str = "full"
    output_dir: Optional[str] = None


class LicenseCheckRequest(BaseModel):
    """许可证检查请求"""
    file_path: str
    content: Optional[str] = None


class DependencyResolveRequest(BaseModel):
    """依赖消解请求"""
    package_file: str
    constraints: Optional[Dict] = None


class HealthResponse(BaseModel):
    """健康检查响应"""
    status: str
    version: str
    uptime: float


class IDEIntegrationService:
    """IDE集成服务核心类"""

    def __init__(self):
        self.cache = {}
        self.scan_history = []

    def analyze_file(self, file_path: str, content: Optional[str] = None) -> Dict:
        """分析单个文件"""
        from ..licenses.identifier import license_identifier

        if content is None:
            try:
                with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read()
            except Exception as e:
                logger.error(f"无法读取文件 {file_path}: {e}")
                return {"error": str(e)}

        # 识别许可证
        license_result = license_identifier.identify_license(content, file_path)

        return {
            "file_path": file_path,
            "license_found": license_result.license is not None,
            "license_info": {
                "id": license_result.license.id if license_result.license else None,
                "name": license_result.license.name if license_result.license else None,
                "confidence": license_result.confidence,
                "method": license_result.method
            },
            "risk_level": license_result.license.risk_level.value if license_result.license else "unknown",
            "commercial_use": license_result.license.commercial_use if license_result.license else True
        }

    def quick_scan(self, target_path: str, output_dir: Optional[str] = None) -> Dict:
        """快速扫描项目"""
        try:
            from ..scanner.engine import ScannerEngine
            from ..licenses.knowledge_base import knowledge_base

            # 配置扫描器
            config = {
                'enabled': True,
                'depth': 5,
                'max_files': 500,
                'whitelist': ['*.py', '*.js', '*.java', '*.go', '*.ts'],
                'blacklist': ['*.pyc', 'node_modules', '.git']
            }

            scanner = ScannerEngine(config)
            scan_results = scanner.scan(target_path)

            # 简单风险分析
            issues = []
            files = scan_results.get('files', [])

            from ..licenses.identifier import license_identifier
            for file_info in files[:50]:  # 限制处理文件数量
                try:
                    file_path = file_info.get('path', '')
                    content = file_info.get('content', '')

                    if content:
                        result = self.analyze_file(file_path, content)
                        if result.get('risk_level') in ['high', 'critical']:
                            issues.append(result)
                except Exception as e:
                    logger.debug(f"分析文件时出错 {file_path}: {e}")

            return {
                "status": "success",
                "total_files": len(files),
                "issues_found": len(issues),
                "high_risk_count": len([i for i in issues if i['risk_level'] in ['high', 'critical']]),
                "issues": issues,
                "output_dir": output_dir
            }
        except Exception as e:
            logger.error(f"快速扫描失败: {e}")
            return {
                "status": "error",
                "error": str(e)
            }


# IDE服务实例
ide_service = IDEIntegrationService()


@app.get("/health", response_model=HealthResponse)
async def health_check():
    """健康检查端点"""
    import time
    return HealthResponse(
        status="healthy",
        version="2.0.0",
        uptime=time.time() - (app.state.start_time if hasattr(app.state, 'start_time') else time.time())
    )


@app.post("/api/scan/quick")
async def quick_scan(request: ScanRequest):
    """快速扫描端点"""
    try:
        result = ide_service.quick_scan(request.target_path, request.output_dir)
        return JSONResponse(result)
    except Exception as e:
        logger.error(f"快速扫描请求失败: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/license/check")
async def check_license(request: LicenseCheckRequest):
    """检查单个文件的许可证"""
    try:
        result = ide_service.analyze_file(request.file_path, request.content)
        return JSONResponse(result)
    except Exception as e:
        logger.error(f"许可证检查失败: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/license/compatibility")
async def get_compatibility_matrix():
    """获取许可证兼容性矩阵"""
    try:
        from ..licenses.knowledge_base import knowledge_base
        licenses_info = []
        for lic in knowledge_base.licenses.values():
            if hasattr(lic, 'id') and lic.id:
                licenses_info.append({
                    "id": lic.id,
                    "name": lic.name,
                    "type": lic.type.value if hasattr(lic.type, 'value') else str(lic.type),
                    "risk_level": lic.risk_level.value if hasattr(lic.risk_level, 'value') else str(lic.risk_level),
                    "compatible_with": getattr(lic, 'compatible_with', []),
                    "commercial_use": lic.commercial_use if hasattr(lic, 'commercial_use') else True
                })
        return JSONResponse({"licenses": licenses_info})
    except Exception as e:
        logger.error(f"获取兼容性矩阵失败: {e}")
        raise HTTPException(status_code=500, detail=str(e))


def start_server(host: str = "127.0.0.1", port: int = 8765):
    """启动IDE集成服务"""
    import time
    app.state.start_time = time.time()

    logger.info(f"启动IDE集成服务，监听 {host}:{port}")
    uvicorn.run(app, host=host, port=port, log_level="info")


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Charminles IDE Service")
    parser.add_argument("--host", default="127.0.0.1", help="监听地址")
    parser.add_argument("--port", type=int, default=8765, help="监听端口")
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO)
    start_server(args.host, args.port)
