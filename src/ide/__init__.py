# -*- coding: utf-8 -*-
"""
Charminles v2.0 - IDE集成模块
包含FastAPI服务和IDE插件集成
"""

from .server import (
    app,
    start_server,
    ide_service,
    IDEIntegrationService
)

__all__ = [
    'app',
    'start_server',
    'ide_service',
    'IDEIntegrationService'
]
