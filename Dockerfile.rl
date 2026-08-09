# ===== 完整版镜像(含 RL 训练) =====
# 仅在需要真实 PPO 训练时构建: docker build -f Dockerfile.rl -t security-agent:rl .
FROM python:3.11-slim

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8

WORKDIR /opt/security-agent

RUN pip config set global.index-url https://pypi.tuna.tsinghua.edu.cn/simple || true

COPY requirements.txt requirements-rl.txt /opt/security-agent/
RUN pip install --no-cache-dir -r /opt/security-agent/requirements.txt \
    && pip install --no-cache-dir -r /opt/security-agent/requirements-rl.txt \
    && pip install --no-cache-dir gunicorn==21.2.0

COPY . /opt/security-agent/

RUN mkdir -p /opt/security-agent/db \
             /opt/security-agent/model \
             /opt/security-agent/sample_data \
             /opt/security-agent/report

EXPOSE 5000

RUN printf '%s\n' \
    '#!/bin/bash' \
    'set -e' \
    'python init_db.py' \
    'exec gunicorn --workers=1 --threads=2 --bind=0.0.0.0:5000 main:app' \
    > /opt/security-agent/entrypoint.sh \
    && chmod +x /opt/security-agent/entrypoint.sh

CMD ["/opt/security-agent/entrypoint.sh"]
