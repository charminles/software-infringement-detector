#!/bin/bash

# Jenkins集成脚本

echo "开始软件侵权检测..."

# 安装依赖
echo "安装依赖..."
pip install poetry
poetry install

# 运行侵权检测
echo "运行侵权检测..."
poetry run python -m src.cli.main scan --target . --output reports

# 检查高危侵权
echo "检查高危侵权..."
if grep -q "高危" reports/report.md; then
    echo "检测到高危侵权，构建失败"
    exit 1
else
    echo "未检测到高危侵权，构建成功"
fi

# 归档报告
echo "归档报告..."
if [ -d "reports" ]; then
    echo "报告已生成到 reports 目录"
else
    echo "报告生成失败"
    exit 1
fi

echo "侵权检测完成！"
