# 使用Python 3.10基础镜像
FROM python:3.10-slim

# 设置工作目录
WORKDIR /app

# 安装系统依赖
RUN apt-get update && apt-get install -y \
    git \
    gcc \
    libpq-dev \
    && rm -rf /var/lib/apt/lists/*

# 复制项目文件
COPY . .

# 安装Poetry
RUN pip install --upgrade pip && pip install poetry

# 安装项目依赖
RUN poetry install --no-dev

# 创建报告目录
RUN mkdir -p reports

# 设置环境变量
ENV PYTHONUNBUFFERED=1

# 暴露端口（如果需要）
# EXPOSE 8000

# 设置入口点
ENTRYPOINT ["poetry", "run", "python", "-m", "src.cli.main"]
