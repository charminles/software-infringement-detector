# -*- coding: utf-8 -*-

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.ext.declarative import declarative_base

Base = declarative_base()

class DatabaseConnection:
    """数据库连接管理"""
    
    def __init__(self, config):
        """初始化数据库连接"""
        self.config = config
        self.engine = None
        self.Session = None
    
    def connect(self):
        """建立数据库连接"""
        db_url = f"postgresql://{self.config['user']}:{self.config['password']}@{self.config['host']}:{self.config['port']}/{self.config['database']}"
        self.engine = create_engine(db_url)
        self.Session = sessionmaker(bind=self.engine)
        return self.engine
    
    def get_session(self):
        """获取数据库会话"""
        if not self.Session:
            self.connect()
        return self.Session()
    
    def close(self):
        """关闭数据库连接"""
        if self.engine:
            self.engine.dispose()
