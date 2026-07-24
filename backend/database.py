"""
Temu ERP 数据库模块
SQLite 数据库，支持产品全流程追踪
"""

import sqlite3
import os
from datetime import datetime

DB_PATH = os.path.join(os.path.dirname(__file__), "temu_erp.db")


def get_connection():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=5000")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init_db():
    """初始化数据库表结构"""
    conn = get_connection()
    cursor = conn.cursor()

    # 用户表
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            display_name TEXT NOT NULL,
            role TEXT DEFAULT 'user',
            is_active INTEGER DEFAULT 1,
            created_at TIMESTAMP DEFAULT (datetime('now', 'localtime'))
        )
    """)

    # 供应商表
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS suppliers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            contact_person TEXT,
            phone TEXT,
            email TEXT,
            address TEXT,
            remark TEXT,
            created_at TIMESTAMP DEFAULT (datetime('now', 'localtime'))
        )
    """)

    # 产品表（核心）
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS products (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sku TEXT UNIQUE NOT NULL,
            name TEXT NOT NULL,
            image_url TEXT,
            category TEXT,
            supplier_id INTEGER,
            current_stage TEXT DEFAULT 'selection',
            stage_status TEXT DEFAULT 'pending',
            -- 选品
            selection_date TEXT,
            selection_remark TEXT,
            -- 安排供应商
            supplier_assignment_date TEXT,
            -- 样品时间
            sample_due_date TEXT,
            sample_status TEXT DEFAULT 'pending',
            -- 供应商报价
            supplier_quote_amount REAL,
            supplier_quote_date TEXT,
            -- 平台审核
            platform_review_status TEXT DEFAULT 'pending',
            platform_review_date TEXT,
            platform_review_remark TEXT,
            -- 首单备货
            first_order_qty INTEGER,
            first_order_due_date TEXT,
            first_order_date TEXT,
            -- 通用
            remark TEXT,
            priority TEXT DEFAULT 'normal',
            owner_name TEXT,
            created_by INTEGER,
            created_at TIMESTAMP DEFAULT (datetime('now', 'localtime')),
            updated_at TIMESTAMP DEFAULT (datetime('now', 'localtime')),
            FOREIGN KEY (supplier_id) REFERENCES suppliers(id),
            FOREIGN KEY (created_by) REFERENCES users(id)
        )
    """)

    # 阶段操作历史
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS stage_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            product_id INTEGER NOT NULL,
            stage TEXT NOT NULL,
            status TEXT NOT NULL,
            operator_id INTEGER,
            remark TEXT,
            created_at TIMESTAMP DEFAULT (datetime('now', 'localtime')),
            FOREIGN KEY (product_id) REFERENCES products(id) ON DELETE CASCADE,
            FOREIGN KEY (operator_id) REFERENCES users(id)
        )
    """)

    # 登录日志
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS login_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            username TEXT,
            display_name TEXT,
            role TEXT,
            ip_address TEXT,
            user_agent TEXT,
            login_at TIMESTAMP DEFAULT (datetime('now', 'localtime'))
        )
    """)

    # 公告栏
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS announcements (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT,
            content TEXT NOT NULL,
            is_active INTEGER DEFAULT 1,
            created_by INTEGER,
            created_at TIMESTAMP DEFAULT (datetime('now', 'localtime')),
            updated_at TIMESTAMP DEFAULT (datetime('now', 'localtime')),
            FOREIGN KEY (created_by) REFERENCES users(id)
        )
    """)
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_announcements_active ON announcements(is_active, updated_at)")

    # 迁移：增加归档字段（兼容已有数据库）
    try:
        cursor.execute("ALTER TABLE products ADD COLUMN archived INTEGER DEFAULT 0")
    except sqlite3.OperationalError:
        pass  # 已存在则忽略

    # 迁移：增加负责人字段（兼容已有数据库）
    try:
        cursor.execute("ALTER TABLE products ADD COLUMN owner_name TEXT")
    except sqlite3.OperationalError:
        pass  # 已存在则忽略

    # 迁移：旧版优先级"紧急"合并到"高"
    cursor.execute("UPDATE products SET priority = 'high' WHERE priority = 'urgent'")

    # 迁移：软删除（回收站）
    try:
        cursor.execute("ALTER TABLE products ADD COLUMN deleted_at TEXT")
    except sqlite3.OperationalError:
        pass

    # 迁移：供应商报价阶段完成日期
    try:
        cursor.execute("ALTER TABLE products ADD COLUMN sample_time_date TEXT")
    except sqlite3.OperationalError:
        pass

    # 迁移：阶段终止支持
    try:
        cursor.execute("ALTER TABLE products ADD COLUMN is_failed INTEGER DEFAULT 0")
    except sqlite3.OperationalError:
        pass
    try:
        cursor.execute("ALTER TABLE products ADD COLUMN failure_stage TEXT")
    except sqlite3.OperationalError:
        pass
    try:
        cursor.execute("ALTER TABLE products ADD COLUMN failure_reason TEXT")
    except sqlite3.OperationalError:
        pass
    try:
        cursor.execute("ALTER TABLE products ADD COLUMN failed_at TEXT")
    except sqlite3.OperationalError:
        pass

    # 迁移：用户软删除
    try:
        cursor.execute("ALTER TABLE users ADD COLUMN deleted_at TIMESTAMP")
    except sqlite3.OperationalError:
        pass

    # 产品标签表
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS product_tags (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            product_id INTEGER NOT NULL,
            tag TEXT NOT NULL,
            FOREIGN KEY (product_id) REFERENCES products(id) ON DELETE CASCADE
        )
    """)

    # 迁移：用户头像
    try:
        cursor.execute("ALTER TABLE users ADD COLUMN avatar_url TEXT")
    except sqlite3.OperationalError:
        pass

    # 供应商评分列
    try:
        cursor.execute("ALTER TABLE suppliers ADD COLUMN score INTEGER DEFAULT 0")
    except sqlite3.OperationalError:
        pass
    try:
        cursor.execute("ALTER TABLE suppliers ADD COLUMN score_remark TEXT")
    except sqlite3.OperationalError:
        pass
    try:
        cursor.execute("ALTER TABLE suppliers ADD COLUMN tags TEXT")
    except sqlite3.OperationalError:
        pass

    # 创建索引
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_products_stage ON products(current_stage)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_products_supplier ON products(supplier_id)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_products_archived ON products(archived)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_products_deleted ON products(deleted_at)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_products_owner ON products(owner_name)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_products_created_by ON products(created_by)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_products_updated_at ON products(updated_at)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_products_priority ON products(priority)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_products_review_status ON products(platform_review_status)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_history_product ON stage_history(product_id)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_history_created_at ON stage_history(created_at)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_login_logs_user ON login_logs(user_id)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_login_logs_time ON login_logs(login_at)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_product_tags_product ON product_tags(product_id)")

    # 创建默认管理员账户
    cursor.execute(
        "SELECT id FROM users WHERE username = ?", ("admin",)
    )
    if not cursor.fetchone():
        import hashlib
        password_hash = hashlib.sha256("admin123".encode('utf-8')).hexdigest()
        cursor.execute(
            "INSERT INTO users (username, password_hash, display_name, role) VALUES (?, ?, ?, ?)",
            ("admin", password_hash, "管理员", "admin")
        )

    conn.commit()
    conn.close()
    print(f"[数据库] 初始化完成: {DB_PATH}")


STAGES = [
    {"key": "selection", "label": "产品上架", "order": 1},
    {"key": "supplier_assignment", "label": "安排供应商", "order": 2},
    {"key": "sample_time", "label": "供应商报价", "order": 3},
    {"key": "supplier_quote", "label": "样品", "order": 4},
    {"key": "platform_review", "label": "平台审核", "order": 5},
    {"key": "first_order", "label": "首单备货", "order": 6},
]

STATUS_MAP = {
    "pending": "待处理",
    "in_progress": "进行中",
    "completed": "已完成",
    "rejected": "已驳回",
}

PRIORITY_MAP = {
    "low": "低",
    "normal": "中",
    "high": "高",
}
