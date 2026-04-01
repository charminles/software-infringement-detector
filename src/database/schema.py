# -*- coding: utf-8 -*-

from sqlalchemy import Column, Integer, String, Text, Boolean, ForeignKey, DateTime, Float
from sqlalchemy.orm import relationship
from .connection import Base, DatabaseConnection
from datetime import datetime

def create_tables(config):
    """创建数据库表"""
    db = DatabaseConnection(config)
    engine = db.connect()
    Base.metadata.create_all(engine)
    db.close()

# 开源组件表
class OpenSourceComponent(Base):
    __tablename__ = 'open_source_components'
    
    id = Column(Integer, primary_key=True)
    name = Column(String(255), nullable=False)
    version = Column(String(50), nullable=False)
    package_manager = Column(String(50), nullable=False)
    license = Column(String(100))
    url = Column(String(500))
    description = Column(Text)
    created_at = Column(DateTime, default=datetime.utcnow)
    
    # 关系
    dependencies = relationship('Dependency', back_populates='component')

# 依赖关系表
class Dependency(Base):
    __tablename__ = 'dependencies'
    
    id = Column(Integer, primary_key=True)
    project_id = Column(Integer, ForeignKey('scan_projects.id'))
    component_id = Column(Integer, ForeignKey('open_source_components.id'))
    dependency_type = Column(String(50))  # direct, indirect
    version_range = Column(String(100))
    
    # 关系
    project = relationship('ScanProject', back_populates='dependencies')
    component = relationship('OpenSourceComponent', back_populates='dependencies')

# 许可证表
class License(Base):
    __tablename__ = 'licenses'
    
    id = Column(Integer, primary_key=True)
    name = Column(String(100), nullable=False)
    spdx_id = Column(String(50), unique=True)
    is_permissive = Column(Boolean, default=False)
    allows_commercial = Column(Boolean, default=True)
    requires_attribution = Column(Boolean, default=True)
    requires_source_code = Column(Boolean, default=False)
    description = Column(Text)

# 扫描项目表
class ScanProject(Base):
    __tablename__ = 'scan_projects'
    
    id = Column(Integer, primary_key=True)
    project_name = Column(String(255), nullable=False)
    scan_path = Column(String(1000), nullable=False)
    scan_time = Column(DateTime, default=datetime.utcnow)
    status = Column(String(50))
    
    # 关系
    dependencies = relationship('Dependency', back_populates='project')
    scan_results = relationship('ScanResult', back_populates='project')

# 扫描结果表
class ScanResult(Base):
    __tablename__ = 'scan_results'
    
    id = Column(Integer, primary_key=True)
    project_id = Column(Integer, ForeignKey('scan_projects.id'))
    detector_type = Column(String(50), nullable=False)  # open_source, code_plagiarism, license_compliance, hidden_risks
    risk_level = Column(String(50))  # low, medium, high
    description = Column(Text)
    evidence = Column(Text)
    created_at = Column(DateTime, default=datetime.utcnow)
    
    # 关系
    project = relationship('ScanProject', back_populates='scan_results')

# 代码指纹表
class CodeFingerprint(Base):
    __tablename__ = 'code_fingerprints'
    
    id = Column(Integer, primary_key=True)
    file_path = Column(String(1000), nullable=False)
    fingerprint = Column(String(255), nullable=False)
    language = Column(String(50))
    line_count = Column(Integer)
    created_at = Column(DateTime, default=datetime.utcnow)

# 侵权证据表
class InfringementEvidence(Base):
    __tablename__ = 'infringement_evidence'
    
    id = Column(Integer, primary_key=True)
    result_id = Column(Integer, ForeignKey('scan_results.id'))
    source_code = Column(Text)
    matched_code = Column(Text)
    similarity = Column(Float)
    source_url = Column(String(500))
    line_start = Column(Integer)
    line_end = Column(Integer)

# 报告表
class Report(Base):
    __tablename__ = 'reports'
    
    id = Column(Integer, primary_key=True)
    project_id = Column(Integer, ForeignKey('scan_projects.id'))
    report_type = Column(String(50))  # html, pdf, json, markdown
    report_path = Column(String(1000), nullable=False)
    generated_at = Column(DateTime, default=datetime.utcnow)
    
    # 关系
    project = relationship('ScanProject')
