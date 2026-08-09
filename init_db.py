# -*- coding: utf-8 -*-
"""数据库初始化脚本，复用后端统一入口."""

from backend.core.database import init_db


if __name__ == "__main__":
    init_db()
