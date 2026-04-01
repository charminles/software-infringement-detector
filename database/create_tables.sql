-- PostgreSQL数据库建表脚本

-- 开源组件表
CREATE TABLE IF NOT EXISTS open_source_components (
    id SERIAL PRIMARY KEY,
    name VARCHAR(255) NOT NULL,
    version VARCHAR(50) NOT NULL,
    package_manager VARCHAR(50) NOT NULL,
    license VARCHAR(100),
    url VARCHAR(500),
    description TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- 依赖关系表
CREATE TABLE IF NOT EXISTS dependencies (
    id SERIAL PRIMARY KEY,
    project_id INTEGER REFERENCES scan_projects(id),
    component_id INTEGER REFERENCES open_source_components(id),
    dependency_type VARCHAR(50),
    version_range VARCHAR(100)
);

-- 许可证表
CREATE TABLE IF NOT EXISTS licenses (
    id SERIAL PRIMARY KEY,
    name VARCHAR(100) NOT NULL,
    spdx_id VARCHAR(50) UNIQUE,
    is_permissive BOOLEAN DEFAULT FALSE,
    allows_commercial BOOLEAN DEFAULT TRUE,
    requires_attribution BOOLEAN DEFAULT TRUE,
    requires_source_code BOOLEAN DEFAULT FALSE,
    description TEXT
);

-- 扫描项目表
CREATE TABLE IF NOT EXISTS scan_projects (
    id SERIAL PRIMARY KEY,
    project_name VARCHAR(255) NOT NULL,
    scan_path VARCHAR(1000) NOT NULL,
    scan_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    status VARCHAR(50)
);

-- 扫描结果表
CREATE TABLE IF NOT EXISTS scan_results (
    id SERIAL PRIMARY KEY,
    project_id INTEGER REFERENCES scan_projects(id),
    detector_type VARCHAR(50) NOT NULL,
    risk_level VARCHAR(50),
    description TEXT,
    evidence TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- 代码指纹表
CREATE TABLE IF NOT EXISTS code_fingerprints (
    id SERIAL PRIMARY KEY,
    file_path VARCHAR(1000) NOT NULL,
    fingerprint VARCHAR(255) NOT NULL,
    language VARCHAR(50),
    line_count INTEGER,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- 侵权证据表
CREATE TABLE IF NOT EXISTS infringement_evidence (
    id SERIAL PRIMARY KEY,
    result_id INTEGER REFERENCES scan_results(id),
    source_code TEXT,
    matched_code TEXT,
    similarity FLOAT,
    source_url VARCHAR(500),
    line_start INTEGER,
    line_end INTEGER
);

-- 报告表
CREATE TABLE IF NOT EXISTS reports (
    id SERIAL PRIMARY KEY,
    project_id INTEGER REFERENCES scan_projects(id),
    report_type VARCHAR(50),
    report_path VARCHAR(1000) NOT NULL,
    generated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- 创建索引
CREATE INDEX IF NOT EXISTS idx_open_source_components_name ON open_source_components(name);
CREATE INDEX IF NOT EXISTS idx_dependencies_project_id ON dependencies(project_id);
CREATE INDEX IF NOT EXISTS idx_scan_results_project_id ON scan_results(project_id);
CREATE INDEX IF NOT EXISTS idx_code_fingerprints_file_path ON code_fingerprints(file_path);
CREATE INDEX IF NOT EXISTS idx_infringement_evidence_result_id ON infringement_evidence(result_id);
CREATE INDEX IF NOT EXISTS idx_reports_project_id ON reports(project_id);

-- 插入默认许可证数据
INSERT INTO licenses (name, spdx_id, is_permissive, allows_commercial, requires_attribution, requires_source_code, description)
VALUES
    ('MIT License', 'MIT', TRUE, TRUE, TRUE, FALSE, 'MIT许可证是一种宽松的开源许可证'),
    ('Apache License 2.0', 'Apache-2.0', TRUE, TRUE, TRUE, FALSE, 'Apache许可证是一种 permissive 许可证'),
    ('BSD 2-Clause "Simplified" License', 'BSD-2-Clause', TRUE, TRUE, TRUE, FALSE, 'BSD 2条款许可证'),
    ('BSD 3-Clause "New" or "Revised" License', 'BSD-3-Clause', TRUE, TRUE, TRUE, FALSE, 'BSD 3条款许可证'),
    ('GNU General Public License v2.0', 'GPL-2.0', FALSE, TRUE, TRUE, TRUE, 'GPL v2是一种强传染性许可证'),
    ('GNU General Public License v3.0', 'GPL-3.0', FALSE, TRUE, TRUE, TRUE, 'GPL v3是一种强传染性许可证'),
    ('GNU Affero General Public License v3.0', 'AGPL-3.0', FALSE, TRUE, TRUE, TRUE, 'AGPL v3是一种强传染性许可证，适用于网络服务'),
    ('Mozilla Public License 2.0', 'MPL-2.0', FALSE, TRUE, TRUE, TRUE, 'MPL是一种弱传染性许可证')
ON CONFLICT (spdx_id) DO NOTHING;
