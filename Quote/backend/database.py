"""
辛孚营销Agent - 数据库层
SQLite 数据库，存储所有业务数据 + 用户认证
"""
import sqlite3
import json
import os
import hashlib
import secrets
from datetime import datetime

DB_PATH = os.path.join(os.path.dirname(__file__), 'sales_agent.db')


def hash_password(password, salt=None):
    """SHA-256 密码哈希 + 盐"""
    if salt is None:
        salt = secrets.token_hex(16)
    h = hashlib.sha256((salt + password).encode('utf-8')).hexdigest()
    return f'{salt}${h}'


def verify_password(password, hashed):
    """验证密码"""
    try:
        salt, _ = hashed.split('$', 1)
        return hash_password(password, salt) == hashed
    except (ValueError, AttributeError):
        return False


def get_db():
    """获取数据库连接"""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init_db():
    """初始化数据库表"""
    conn = get_db()
    cursor = conn.cursor()

    cursor.executescript('''
        CREATE TABLE IF NOT EXISTS products (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            category TEXT NOT NULL,
            sub_category TEXT DEFAULT '',
            unit TEXT DEFAULT '',
            tax_rate REAL DEFAULT 0.13,
            cost_price REAL DEFAULT 0,
            standard_price REAL DEFAULT 0,
            discount_min REAL DEFAULT 80,
            discount_max REAL DEFAULT 100,
            approval_threshold REAL DEFAULT 85,
            implementation_days INTEGER DEFAULT 0,
            tiered_pricing TEXT DEFAULT '[]',
            historical_prices TEXT DEFAULT '[]',
            created_at TEXT DEFAULT '',
            updated_at TEXT DEFAULT ''
        );

        CREATE TABLE IF NOT EXISTS projects (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            customer_name TEXT DEFAULT '',
            customer_type TEXT DEFAULT '',
            region TEXT DEFAULT '',
            salesperson TEXT DEFAULT '',
            expected_close TEXT DEFAULT '',
            status TEXT DEFAULT '意向',
            notes TEXT DEFAULT '',
            products TEXT DEFAULT '[]',
            personnel TEXT DEFAULT '[]',
            travel TEXT DEFAULT '{}',
            base_quote REAL DEFAULT 0,
            adjusted_quote REAL DEFAULT 0,
            costs TEXT DEFAULT '{}',
            profit_margin TEXT DEFAULT '{}',
            snapshot TEXT DEFAULT '{}',
            created_at TEXT DEFAULT '',
            created_by TEXT DEFAULT '',
            approval_status TEXT DEFAULT 'none'
        );

        CREATE TABLE IF NOT EXISTS approvals (
            id TEXT PRIMARY KEY,
            project_id TEXT NOT NULL,
            submitted_by TEXT NOT NULL,
            submitted_at TEXT DEFAULT '',
            status TEXT DEFAULT 'pending',
            reviewed_by TEXT DEFAULT '',
            reviewed_at TEXT DEFAULT '',
            reason TEXT DEFAULT '',
            snapshot TEXT DEFAULT '{}'
        );

        CREATE TABLE IF NOT EXISTS purchase_records (
            id TEXT PRIMARY KEY,
            product_id TEXT DEFAULT '',
            product_name TEXT NOT NULL,
            unit_price REAL NOT NULL,
            quantity REAL DEFAULT 1,
            supplier TEXT DEFAULT '',
            purchase_date TEXT DEFAULT '',
            source TEXT DEFAULT 'manual',
            created_at TEXT DEFAULT ''
        );

        CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'sales',
            display_name TEXT NOT NULL,
            created_at TEXT DEFAULT ''
        );

        CREATE TABLE IF NOT EXISTS personnel (
            id TEXT PRIMARY KEY,
            type TEXT NOT NULL,
            daily_rate REAL DEFAULT 1000
        );

        CREATE TABLE IF NOT EXISTS travel_config (
            id INTEGER PRIMARY KEY DEFAULT 1,
            hotel_rate REAL DEFAULT 200,
            round_trip_rate REAL DEFAULT 1500
        );

        CREATE TABLE IF NOT EXISTS rules (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            target_product_id TEXT DEFAULT '',
            source_param TEXT DEFAULT '',
            ratio REAL DEFAULT 0,
            round_method TEXT DEFAULT 'ceil'
        );

        CREATE TABLE IF NOT EXISTS settings (
            id INTEGER PRIMARY KEY DEFAULT 1,
            profit_threshold REAL DEFAULT 20
        );

        CREATE TABLE IF NOT EXISTS templates (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            products TEXT DEFAULT '[]',
            personnel TEXT DEFAULT '[]',
            travel TEXT DEFAULT '{}',
            created_at TEXT DEFAULT ''
        );

        CREATE TABLE IF NOT EXISTS preferences (
            id TEXT PRIMARY KEY,
            customer_name TEXT NOT NULL UNIQUE,
            preferred_products TEXT DEFAULT '[]',
            notes TEXT DEFAULT '',
            updated_at TEXT DEFAULT ''
        );
    ''')

    # 迁移：为已有 projects 表添加 created_by 列
    try:
        cursor.execute("ALTER TABLE projects ADD COLUMN created_by TEXT DEFAULT ''")
    except sqlite3.OperationalError:
        pass

    # 迁移：为已有 projects 表添加 approval_status 列
    try:
        cursor.execute("ALTER TABLE projects ADD COLUMN approval_status TEXT DEFAULT 'none'")
    except sqlite3.OperationalError:
        pass

    # 插入默认数据（仅当表为空时）
    _seed_defaults(cursor)
    _seed_users(cursor)

    conn.commit()
    conn.close()
    print(f"✅ 数据库初始化完成: {DB_PATH}")


def _seed_defaults(cursor):
    """插入默认数据"""
    now = datetime.now().isoformat()

    # 默认人员类型
    cursor.execute("SELECT COUNT(*) FROM personnel")
    if cursor.fetchone()[0] == 0:
        cursor.execute("INSERT INTO personnel (id, type, daily_rate) VALUES (?,?,?)",
                       ('default_rd', '研发工程师', 1500))
        cursor.execute("INSERT INTO personnel (id, type, daily_rate) VALUES (?,?,?)",
                       ('default_impl', '实施工程师', 1000))

    # 默认差旅配置
    cursor.execute("SELECT COUNT(*) FROM travel_config")
    if cursor.fetchone()[0] == 0:
        cursor.execute("INSERT INTO travel_config (id, hotel_rate, round_trip_rate) VALUES (1, 200, 1500)")

    # 默认设置
    cursor.execute("SELECT COUNT(*) FROM settings")
    if cursor.fetchone()[0] == 0:
        cursor.execute("INSERT INTO settings (id, profit_threshold) VALUES (1, 20)")

    # 示例产品
    cursor.execute("SELECT COUNT(*) FROM products")
    if cursor.fetchone()[0] == 0:
        sample_products = [
            ('p001', '拉曼分析仪主机', '硬件产品', '拉曼', '台', 0.13, 300000, 500000, 80, 100, 85, 30, '[]', '[]'),
            ('p002', '拉曼探头', '硬件产品', '拉曼', '个', 0.13, 20000, 35000, 80, 100, 85, 0, '[]', '[]'),
            ('p003', '中红外分析仪', '硬件产品', '中红外', '台', 0.13, 200000, 350000, 80, 100, 85, 20, '[]', '[]'),
            ('p004', '建模服务', '服务', '服务', '股', 0.06, 20000, 30000, 70, 100, 75, 5,
             json.dumps([{"min":1,"max":3,"unitPrice":30000},{"min":4,"max":6,"unitPrice":20000},{"min":7,"max":999,"unitPrice":15000}]), '[]'),
            ('p005', '数据分析软件', '软件产品', '自有软件', '套', 0.13, 50000, 100000, 70, 100, 75, 0, '[]', '[]'),
            ('p006', '色谱分析软件', '软件产品', '外采软件', '套', 0.13, 80000, 120000, 85, 100, 90, 0, '[]', '[]'),
            ('p007', '年度维保服务', '服务', '服务', '年', 0.06, 15000, 25000, 80, 100, 85, 0, '[]', '[]'),
            ('p008', '光纤', '硬件产品', '拉曼', '米', 0.13, 300, 400, 90, 100, 95, 0, '[]', '[]'),
            ('p009', '安装调试服务', '服务', '服务', '次', 0.06, 8000, 15000, 80, 100, 85, 3, '[]', '[]'),
        ]
        for p in sample_products:
            cursor.execute(
                "INSERT INTO products (id, name, category, sub_category, unit, tax_rate, cost_price, standard_price, discount_min, discount_max, approval_threshold, implementation_days, tiered_pricing, historical_prices, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (*p, now, now)
            )

    # 示例规则
    cursor.execute("SELECT COUNT(*) FROM rules")
    if cursor.fetchone()[0] == 0:
        cursor.execute("INSERT INTO rules (id, name, target_product_id, source_param, ratio, round_method) VALUES (?,?,?,?,?,?)",
                       ('r001', '拉曼主机-物料检测', 'p001', '物料', 4, 'ceil'))


def _seed_users(cursor):
    """种子默认用户"""
    cursor.execute("SELECT COUNT(*) FROM users")
    if cursor.fetchone()[0] == 0:
        now = datetime.now().isoformat()
        default_users = [
            ('user_admin', 'admin', hash_password('admin123'), 'admin', '系统管理员'),
            ('user_manager', 'manager', hash_password('manager123'), 'manager', '销售经理'),
            ('user_sales', 'sales', hash_password('sales123'), 'sales', '销售代表'),
        ]
        for uid, uname, pwd_hash, role, dname in default_users:
            cursor.execute(
                "INSERT INTO users (id, username, password_hash, role, display_name, created_at) VALUES (?,?,?,?,?,?)",
                (uid, uname, pwd_hash, role, dname, now)
            )


# ==================== CRUD 工具函数 ====================

def row_to_dict(row):
    """将 sqlite3.Row 转为普通字典"""
    if row is None:
        return None
    return dict(row)


def rows_to_list(rows):
    """将 sqlite3.Row 列表转为字典列表"""
    return [dict(r) for r in rows]


def now_iso():
    return datetime.now().isoformat()
