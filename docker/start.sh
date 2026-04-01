#!/bin/bash

# 一键启动脚本
echo "开始启动软件侵权检测工具..."

# 进入docker目录
cd "$(dirname "$0")"

# 启动容器
echo "启动Docker容器..."
docker-compose up -d

# 检查启动状态
echo "检查容器状态..."
docker ps -a

echo "启动完成！"
echo "可以通过以下命令查看日志："
echo "docker logs -f software-infringement-detector"
echo "报告将生成在 reports 目录中"
