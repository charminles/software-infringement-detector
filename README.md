# 企业级软件侵权检测工具

## 项目简介

本工具是一款企业级软件侵权检测解决方案，专注于侵权行为判定、风险证据固定及合规追责支撑。适用于企业自研项目知识产权审查、商业软件侵权风险评估及开源项目侵权行为核查。

## 核心功能

- **开源组件侵权检测**：自动扫描项目依赖，检测未声明组件、版本违规、许可证兼容性冲突等问题
- **源代码抄袭检测**：通过代码指纹提取和相似度计算，识别直接复制、变量名修改等抄袭模式
- **许可证合规检测**：分析项目与依赖的许可证兼容性，检查版权声明和来源标注
- **隐性侵权风险检测**：检测过时组件、安全漏洞、无许可证组件等风险
- **多格式报告生成**：支持HTML、PDF、JSON、Markdown格式的检测报告
- **CI/CD集成**：提供GitHub Actions、GitLab CI、Jenkins等集成方案

## 技术栈

- **编程语言**：Python 3.10+
- **数据库**：PostgreSQL 14+
- **ORM框架**：SQLAlchemy
- **代码解析**：tree-sitter
- **报告生成**：Jinja2 + ReportLab
- **CLI开发**：Click
- **部署**：Docker容器化

## 安装与使用

### 本地安装

1. **克隆项目**
   ```bash
   git clone <repository-url>
   cd software-infringement-detector
   ```

2. **安装依赖**
   ```bash
   pip install poetry
   poetry install
   ```

3. **初始化数据库**
   ```bash
   poetry run python -m src.cli.main init_db
   ```

4. **运行扫描**
   ```bash
   poetry run python -m src.cli.main scan --target <项目目录> --output <报告输出目录>
   ```

### Docker部署

1. **构建并启动容器**
   ```bash
   cd docker
   chmod +x start.sh
   ./start.sh
   ```

2. **查看报告**
   报告将生成在 `reports` 目录中

## 配置说明

配置文件位于 `config/config.yaml`，可根据需要调整以下参数：

- **scanner**：扫描配置，包括目标目录、排除模式等
- **detectors**：检测器配置，包括各模块的启用状态和参数
- **report**：报告配置，包括输出格式和详细程度
- **database**：数据库连接信息
- **cicd**：CI/CD集成配置

## CI/CD集成

### GitHub Actions

将 `ci/github-actions.yml` 复制到项目的 `.github/workflows/` 目录

### GitLab CI

将 `ci/gitlab-ci.yml` 复制到项目根目录

### Jenkins

使用 `ci/jenkins.sh` 脚本作为Jenkins构建步骤

## 报告说明

检测报告包含以下内容：
- 项目基本信息和扫描时间
- 侵权概况和风险等级分布
- 高危侵权清单
- 详细侵权证据和整改建议

## 常见问题

1. **数据库连接失败**：检查 `config/config.yaml` 中的数据库配置
2. **扫描速度慢**：调整 `scanner.scan_depth` 参数减少扫描深度
3. **误报**：在配置文件中添加白名单排除特定文件或目录

## 许可证

MIT License
