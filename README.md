# Charminles v2.0 - 企业级开源知识产权检测工具

## 简介

Charminles v2.0 是一款面向国内开源生态的企业级知识产权检测工具，特别优化了国产许可证识别和依赖冲突消解功能。

## 核心特性

### 1. 国产许可证智能识别
- 木兰系列许可证（MulanPSL-1.0、MulanPSL-2.0、MulanPubL-2.0）
- OpenAtom系列许可证
- 规则引擎+大模型混合识别
- 许可证兼容性分析

### 2. 依赖冲突智能消解
- 基于SMT（可满足性模理论）的约束求解
- 启发式优化搜索
- 代价评估与最小化方案推荐

### 3. IDE实时集成
- FastAPI本地RPC服务
- 支持VSCode等IDE插件集成
- 实时许可证检查与风险提示

### 4. 标准SBOM支持
- SPDX 2.3格式
- CycloneDX 1.5格式
- 信通院标准合规报告

### 5. 国内生态适配
- Gitee API集成
- openEuler合规数据同步
- 木兰开源社区最佳实践

## 快速开始

### 安装依赖

```bash
cd software-infringement-detector
pip install -e .
```

### 基本使用

1. 初始化配置

```bash
python -m src.cli.main init
```

2. 扫描项目

```bash
python -m src.cli.main scan --target /path/to/project --output /path/to/reports
```

3. 查看许可证列表

```bash
python -m src.cli.main license --list
```

4. 启动IDE服务

```bash
python -m src.cli.main ide --port 8765
```

### 高级功能

生成SPDX和CycloneDX SBOM报告：

```bash
python -m src.cli.main scan --target /path/to/project --output reports --formats spdx --formats cyclonedx
```

## 项目结构

```
software-infringement-detector/
├── src/
│   ├── licenses/          # 许可证模块（知识库+识别）
│   ├── dependency/        # 依赖模块（树结构+消解）
│   ├── ide/              # IDE集成模块
│   ├── report/           # 报告生成模块
│   ├── ecosystem/        # 生态集成模块
│   ├── detectors/        # 检测器模块
│   ├── scanner/          # 扫描引擎
│   └── cli/             # 命令行入口
├── config/               # 配置文件
└── tests/               # 测试代码
```

## 新功能详解

### 许可证模块

```python
from src.licenses import knowledge_base, license_identifier

# 获取许可证信息
lic = knowledge_base.get_license("MulanPSL-2.0")

# 识别许可证文本
text = "Mulan Public License Version 2"
result = license_identifier.identify_license(text)
```

### 依赖消解

```python
from src.dependency import DependencyResolver, ResolutionPlan

resolver = DependencyResolver(dependency_tree)
plan = resolver.resolve_conflicts()
```

### IDE服务API

```python
# 健康检查
GET /health

# 快速扫描
POST /api/scan/quick
{
    "target_path": "/path/to/project"
}

# 许可证检查
POST /api/license/check
{
    "file_path": "/path/to/file"
}
```

## 配置说明

主要配置项：
- `scanner`: 扫描引擎配置
- `detectors`: 各检测器配置
- `report`: 报告输出配置
- `ide`: IDE服务配置
- `ecosystem`: 生态集成配置

## 贡献指南

欢迎提交Issue和Pull Request！

## 许可证

本项目采用 MulanPSL-2.0 许可证。
