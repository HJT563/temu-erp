"""
Temu 全托管新品上架 ERP 系统 - 后端服务 (Flask 版本)
"""
import os
import json
import secrets
import hashlib
import sqlite3
import logging
import traceback
from datetime import datetime, timedelta

import jwt
from flask import Flask, request, jsonify, send_from_directory, g, redirect
from functools import wraps

from database import get_connection, init_db, STAGES

# ============= 日志配置 =============
LOG_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "logs")
os.makedirs(LOG_DIR, exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler(os.path.join(LOG_DIR, "erp.log"), encoding="utf-8"),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

# ============= 配置 =============
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
KEY_FILE = os.path.join(BASE_DIR, ".secret_key")

SECRET_KEY = os.environ.get("SECRET_KEY")
if not SECRET_KEY:
    if os.path.exists(KEY_FILE):
        with open(KEY_FILE, "r") as f:
            SECRET_KEY = f.read().strip()
    else:
        SECRET_KEY = secrets.token_hex(32)
        with open(KEY_FILE, "w") as f:
            f.write(SECRET_KEY)

TOKEN_EXPIRE_HOURS = 24 * 365 * 100  # 永久登录：100年有效期

# ============= Flask 应用 =============
app = Flask(__name__, static_folder="static", static_url_path="/static")
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024  # 限制上传文件最大 5MB

# CORS 和 JSON 错误处理
@app.after_request
def after_request(response):
    response.headers["Access-Control-Allow-Origin"] = "*"
    response.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization"
    response.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, DELETE, OPTIONS"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response

@app.before_request
def before_request():
    g.start_time = datetime.utcnow()

@app.errorhandler(500)
def handle_500(e):
    logger.error(f"[500] {request.method} {request.path} - {traceback.format_exc()}")
    return jsonify({"detail": "服务器内部错误"}), 500

@app.errorhandler(404)
def handle_404(e):
    return jsonify({"detail": "接口不存在"}), 404

@app.errorhandler(405)
def handle_405(e):
    return jsonify({"detail": "请求方法不允许"}), 405

@app.before_request
def log_request():
    if request.path.startswith("/api/") and request.path not in ("/api/auth/login",):
        g.request_log = True

@app.after_request
def log_response(response):
    if hasattr(g, "request_log") and g.request_log:
        elapsed = (datetime.utcnow() - g.start_time).total_seconds() if hasattr(g, "start_time") else 0
        logger.info(f"{request.method} {request.path} -> {response.status_code} ({elapsed:.3f}s)")
    return response

init_db()
logger.info(f"ERP 服务启动 - 前端: http://localhost:8001/")
print(f"[服务] 前端页面: http://localhost:8001/")


# ============= 工具函数 =============
def is_admin(user):
    return user and user.get("role") == "admin"


def check_ownership(user, product, allow_admin=True):
    """检查用户对产品的所有权，非管理员用户只能操作自己创建的产品"""
    if allow_admin and is_admin(user):
        return True
    return product.get("created_by") == user["user_id"]


def ownership_filter(user, table_alias=None):
    """返回产品列表查询中的所有权过滤条件

    table_alias: 指定 products 表的别名，如 "p"；为 None 时直接用 created_by
    """
    if is_admin(user):
        return "", []
    prefix = f"{table_alias}." if table_alias else ""
    return f" AND {prefix}created_by = ?", [user["user_id"]]


def hash_password(password: str) -> str:
    return hashlib.sha256(password.encode('utf-8')).hexdigest()


def get_json_body():
    """安全获取 JSON 请求体，为空或无效时返回空字典"""
    try:
        data = request.get_json(force=True, silent=True)
        if data is None:
            raw = request.get_data()
            if raw:
                try:
                    data = json.loads(raw.decode("utf-8"))
                except UnicodeDecodeError:
                    data = json.loads(raw.decode("latin-1"))
            else:
                data = {}
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def safe_int(value, default=1, min_value=None, max_value=None):
    """安全转换为整数，支持范围限制"""
    try:
        v = int(value)
    except (TypeError, ValueError):
        v = default
    if min_value is not None:
        v = max(v, min_value)
    if max_value is not None:
        v = min(v, max_value)
    return v


def verify_password(password: str, hashed: str) -> bool:
    return hash_password(password) == hashed


def create_token(user_id: int, username: str, role: str) -> str:
    payload = {
        "user_id": user_id,
        "username": username,
        "role": role,
        "exp": datetime.utcnow() + timedelta(hours=TOKEN_EXPIRE_HOURS),
    }
    return jwt.encode(payload, SECRET_KEY, algorithm="HS256")


def verify_token(token: str) -> dict:
    try:
        return jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
    except jwt.ExpiredSignatureError:
        return None
    except jwt.InvalidTokenError:
        return None


def auth_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            return jsonify({"detail": "请先登录"}), 401
        token = auth_header[7:]
        user = verify_token(token)
        if not user:
            return jsonify({"detail": "Token 无效或已过期"}), 401
        # 验证用户当前状态：必须存在、未禁用、未删除
        conn = get_connection()
        try:
            db_user = conn.execute(
                "SELECT id, is_active, deleted_at FROM users WHERE id = ?",
                (user.get("user_id"),)
            ).fetchone()
        finally:
            conn.close()
        if not db_user:
            return jsonify({"detail": "用户不存在"}), 401
        if not db_user["is_active"]:
            return jsonify({"detail": "账号已被禁用"}), 401
        if db_user["deleted_at"]:
            return jsonify({"detail": "账号已被删除"}), 401
        return f(user, *args, **kwargs)
    return decorated


def admin_required(f):
    @wraps(f)
    def decorated(user, *args, **kwargs):
        if user.get("role") != "admin":
            return jsonify({"detail": "需要管理员权限"}), 403
        return f(user, *args, **kwargs)
    return decorated


STAGE_LABEL_MAP = {s["key"]: s["label"] for s in STAGES}

def get_stage_label(stage_key: str) -> str:
    return STAGE_LABEL_MAP.get(stage_key, stage_key)


def optional_auth(f):
    """可选认证，用于需要知道用户但不强制登录的场景"""
    @wraps(f)
    def decorated(*args, **kwargs):
        auth_header = request.headers.get("Authorization", "")
        user = None
        if auth_header.startswith("Bearer "):
            token = auth_header[7:]
            user = verify_token(token)
        return f(user, *args, **kwargs)
    return decorated


# ============= 静态文件 =============
@app.route("/")
def index():
    # 每次访问都重定向到带时间戳的URL，彻底绕过浏览器缓存
    import time
    ts = int(time.time())
    response = redirect(f"/entry?_v={ts}", code=302)
    response.headers["Cache-Control"] = "no-store, max-age=0, must-revalidate"
    response.headers["Pragma"] = "no-cache"
    response.headers["Expires"] = "0"
    return response


@app.route("/entry")
def entry():
    response = send_from_directory(app.static_folder, "index.html")
    response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate, max-age=0, s-maxage=0"
    response.headers["Pragma"] = "no-cache"
    response.headers["Expires"] = "0"
    response.headers["X-Version"] = "20260724-permanent-login"



    return response


# ============= 图片上传 =============
UPLOAD_DIR = os.path.join(os.path.dirname(__file__), "static", "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)


@app.route("/api/upload", methods=["POST"])
@auth_required
def upload_image(user):
    if "file" not in request.files:
        return jsonify({"detail": "未选择文件"}), 400
    file = request.files["file"]
    if file.filename == "":
        return jsonify({"detail": "文件名为空"}), 400

    # 生成唯一文件名
    ext = os.path.splitext(file.filename)[1].lower()
    if ext not in [".jpg", ".jpeg", ".png", ".gif", ".webp"]:
        return jsonify({"detail": "仅支持 jpg/png/gif/webp 格式"}), 400

    unique_name = secrets.token_hex(12) + ext
    filepath = os.path.join(UPLOAD_DIR, unique_name)
    file.save(filepath)

    return jsonify({"url": f"/static/uploads/{unique_name}"})


# ============= 认证 API =============
@app.route("/api/auth/login", methods=["POST"])
def login():
    data = get_json_body()
    username = data.get("username", "")
    password = data.get("password", "")

    conn = get_connection()
    user = conn.execute(
        "SELECT id, username, password_hash, display_name, role, avatar_url, is_active, deleted_at FROM users WHERE username = ?",
        (username,)
    ).fetchone()
    conn.close()

    if not user:
        return jsonify({"detail": "用户名或密码错误"}), 401
    if not user["is_active"]:
        return jsonify({"detail": "账户已被禁用"}), 403
    if user["deleted_at"]:
        return jsonify({"detail": "账户已被删除，请联系管理员恢复"}), 403
    if not verify_password(password, user["password_hash"]):
        return jsonify({"detail": "用户名或密码错误"}), 401

    token = create_token(user["id"], user["username"], user["role"])

    # 记录登录日志
    conn2 = None
    try:
        conn2 = get_connection()
        ua = request.headers.get("User-Agent", "")[:500]
        conn2.execute(
            "INSERT INTO login_logs (user_id, username, display_name, role, ip_address, user_agent) VALUES (?, ?, ?, ?, ?, ?)",
            (user["id"], user["username"], user["display_name"], user["role"], request.remote_addr, ua)
        )
        conn2.commit()
    except Exception as e:
        logging.warning(f"登录日志记录失败: {e}")
    finally:
        if conn2:
            try:
                conn2.close()
            except Exception:
                pass

    return jsonify({
        "token": token,
        "user": {"id": user["id"], "username": user["username"],
                  "display_name": user["display_name"], "role": user["role"],
                  "avatar_url": user["avatar_url"]}
    })


@app.route("/api/auth/register", methods=["POST"])
@auth_required
@admin_required
def register(user):
    data = get_json_body()
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    display_name = (data.get("display_name") or "").strip()
    if not username:
        return jsonify({"detail": "用户名不能为空"}), 400
    if not password:
        return jsonify({"detail": "密码不能为空"}), 400
    if not display_name:
        display_name = username
    conn = get_connection()
    try:
        # 用户名 UNIQUE 约束包含已删除用户，因此不能仅查未删除用户
        existing = conn.execute("SELECT id, deleted_at FROM users WHERE username = ?", (username,)).fetchone()
        if existing:
            return jsonify({"detail": "用户名已存在" + ("（该账号在回收站中）" if existing["deleted_at"] else "")}), 400

        password_hash = hash_password(password)
        role = data.get("role", "user")
        if role not in ("admin", "user"):
            role = "user"
        conn.execute(
            "INSERT INTO users (username, password_hash, display_name, role, is_active, deleted_at) VALUES (?, ?, ?, ?, ?, ?)",
            (username, password_hash, display_name, role, 1, None)
        )
        conn.commit()
    finally:
        conn.close()
    return jsonify({"message": "用户创建成功"})


@app.route("/api/auth/public_register", methods=["POST"])
def public_register():
    """公开注册接口，无需登录，新用户默认为普通用户角色"""
    data = get_json_body()
    if not data:
        return jsonify({"detail": "请求数据无效"}), 400

    username = (data.get("username") or "").strip()
    password = (data.get("password") or "").strip()
    display_name = (data.get("display_name") or "").strip()

    if not username or len(username) < 2:
        return jsonify({"detail": "用户名至少2个字符"}), 400
    if not password or len(password) < 4:
        return jsonify({"detail": "密码至少4个字符"}), 400
    if not display_name:
        display_name = username

    conn = get_connection()
    try:
        existing = conn.execute("SELECT id, deleted_at FROM users WHERE username = ?", (username,)).fetchone()
        if existing:
            return jsonify({"detail": "用户名已存在" + ("（该账号在回收站中）" if existing["deleted_at"] else "")}), 400

        password_hash = hash_password(password)
        conn.execute(
            "INSERT INTO users (username, password_hash, display_name, role, is_active, deleted_at) VALUES (?, ?, ?, ?, ?, ?)",
            (username, password_hash, display_name, "user", 1, None)
        )
        conn.commit()
    finally:
        conn.close()
    return jsonify({"message": "注册成功，请登录", "username": username})


@app.route("/api/auth/me")
@auth_required
def get_me(user):
    conn = get_connection()
    u = conn.execute("SELECT id, username, display_name, role, avatar_url FROM users WHERE id = ?", (user["user_id"],)).fetchone()
    conn.close()
    return jsonify(dict(u)) if u else jsonify({})


@app.route("/api/auth/avatar", methods=["POST"])
@auth_required
def upload_avatar(user):
    if "file" not in request.files:
        return jsonify({"detail": "未选择文件"}), 400
    file = request.files["file"]
    if file.filename == "":
        return jsonify({"detail": "文件名为空"}), 400

    ext = os.path.splitext(file.filename)[1].lower()
    if ext not in [".jpg", ".jpeg", ".png", ".gif", ".webp"]:
        return jsonify({"detail": "仅支持 jpg/png/gif/webp 格式"}), 400

    unique_name = secrets.token_hex(12) + ext
    filepath = os.path.join(UPLOAD_DIR, unique_name)
    file.save(filepath)

    avatar_url = f"/static/uploads/{unique_name}"
    conn = get_connection()
    conn.execute("UPDATE users SET avatar_url = ? WHERE id = ?", (avatar_url, user["user_id"]))
    conn.commit()
    conn.close()
    return jsonify({"url": avatar_url, "message": "头像更新成功"})


@app.route("/api/users")
@auth_required
@admin_required
def list_users(user):
    conn = get_connection()
    users = conn.execute("SELECT id, username, display_name, role, is_active, created_at FROM users WHERE deleted_at IS NULL ORDER BY id").fetchall()
    conn.close()
    return jsonify([dict(u) for u in users])


@app.route("/api/users/trash")
@auth_required
@admin_required
def list_user_trash(user):
    conn = get_connection()
    users = conn.execute(
        "SELECT id, username, display_name, role, is_active, created_at, deleted_at FROM users WHERE deleted_at IS NOT NULL ORDER BY deleted_at DESC"
    ).fetchall()
    conn.close()
    return jsonify([dict(u) for u in users])


@app.route("/api/users/<int:uid>/role", methods=["PUT"])
@auth_required
@admin_required
def update_user_role(user, uid):
    if uid == user["user_id"]:
        return jsonify({"detail": "不能修改自己的角色"}), 400
    if uid == 1:
        return jsonify({"detail": "不能修改系统管理员的角色"}), 400
    data = get_json_body()
    role = data.get("role")
    if role not in ("admin", "user"):
        return jsonify({"detail": "角色只能是 admin 或 user"}), 400
    conn = get_connection()
    cur = conn.execute("UPDATE users SET role = ? WHERE id = ?", (role, uid))
    conn.commit()
    conn.close()
    if cur.rowcount == 0:
        return jsonify({"detail": "用户不存在"}), 404
    return jsonify({"message": "角色已更新"})


@app.route("/api/users/<int:uid>/status", methods=["PUT"])
@auth_required
@admin_required
def update_user_status(user, uid):
    if uid == user["user_id"]:
        return jsonify({"detail": "不能禁用自己的账户"}), 400
    if uid == 1:
        return jsonify({"detail": "不能禁用系统管理员"}), 400
    data = get_json_body()
    is_active = data.get("is_active")
    if not isinstance(is_active, bool):
        return jsonify({"detail": "is_active 必须是布尔值"}), 400
    conn = get_connection()
    cur = conn.execute("UPDATE users SET is_active = ? WHERE id = ?", (1 if is_active else 0, uid))
    conn.commit()
    conn.close()
    if cur.rowcount == 0:
        return jsonify({"detail": "用户不存在"}), 404
    return jsonify({"message": "状态已更新"})


@app.route("/api/users/<int:uid>", methods=["DELETE"])
@auth_required
@admin_required
def delete_user(user, uid):
    if uid == user["user_id"]:
        return jsonify({"detail": "不能删除自己"}), 400
    conn = get_connection()
    try:
        target = conn.execute("SELECT role, deleted_at FROM users WHERE id = ?", (uid,)).fetchone()
        if not target:
            return jsonify({"detail": "用户不存在"}), 404
        if target["role"] == "admin":
            return jsonify({"detail": "不能删除管理员"}), 400
        if target["deleted_at"]:
            return jsonify({"detail": "用户已在回收站中"}), 400
        conn.execute("UPDATE users SET deleted_at = datetime('now', 'localtime') WHERE id = ?", (uid,))
        conn.commit()
    finally:
        conn.close()
    return jsonify({"message": "用户已移至回收站"})


@app.route("/api/users/<int:uid>/restore", methods=["PUT"])
@auth_required
@admin_required
def restore_user(user, uid):
    conn = get_connection()
    try:
        target = conn.execute("SELECT username, deleted_at FROM users WHERE id = ?", (uid,)).fetchone()
        if not target:
            return jsonify({"detail": "用户不存在"}), 404
        if not target["deleted_at"]:
            return jsonify({"detail": "用户未被删除"}), 400
        # 检查是否已有同名未删除用户
        conflict = conn.execute(
            "SELECT id FROM users WHERE username = ? AND deleted_at IS NULL",
            (target["username"],)
        ).fetchone()
        if conflict:
            return jsonify({"detail": "已存在同名活跃用户，无法恢复"}), 400
        conn.execute("UPDATE users SET deleted_at = NULL WHERE id = ?", (uid,))
        conn.commit()
    finally:
        conn.close()
    return jsonify({"message": "用户已恢复"})


@app.route("/api/users/<int:uid>/purge", methods=["DELETE"])
@auth_required
@admin_required
def purge_user(user, uid):
    if uid == user["user_id"]:
        return jsonify({"detail": "不能永久删除自己"}), 400
    conn = get_connection()
    try:
        target = conn.execute("SELECT role, deleted_at FROM users WHERE id = ?", (uid,)).fetchone()
        if not target:
            return jsonify({"detail": "用户不存在"}), 404
        if not target["deleted_at"]:
            return jsonify({"detail": "只能永久删除回收站中的用户"}), 400
        if target["role"] == "admin":
            return jsonify({"detail": "不能永久删除管理员"}), 400
        # 解除外键引用，避免触发外键约束错误
        conn.execute("UPDATE stage_history SET operator_id = NULL WHERE operator_id = ?", (uid,))
        conn.execute("UPDATE products SET created_by = NULL WHERE created_by = ?", (uid,))
        conn.execute("UPDATE announcements SET created_by = NULL WHERE created_by = ?", (uid,))
        conn.execute("DELETE FROM users WHERE id = ?", (uid,))
        conn.commit()
    finally:
        conn.close()
    return jsonify({"message": "用户已永久删除"})


@app.route("/api/login_logs")
@auth_required
@admin_required
def list_login_logs(user):
    conn = get_connection()
    logs = conn.execute(
        "SELECT id, user_id, username, display_name, role, ip_address, user_agent, login_at FROM login_logs ORDER BY login_at DESC LIMIT 500"
    ).fetchall()
    conn.close()
    return jsonify([dict(r) for r in logs])


# ============= 供应商 API =============
@app.route("/api/suppliers", methods=["GET", "POST"])
@auth_required
def suppliers(user):
    conn = get_connection()
    if request.method == "GET":
        rows = conn.execute("SELECT * FROM suppliers ORDER BY name").fetchall()
        conn.close()
        return jsonify([dict(r) for r in rows])
    else:
        data = get_json_body()
        cursor = conn.execute(
            "INSERT INTO suppliers (name, contact_person, phone, email, address, remark) VALUES (?, ?, ?, ?, ?, ?)",
            (data.get("name"), data.get("contact_person"), data.get("phone"),
             data.get("email"), data.get("address"), data.get("remark"))
        )
        sid = cursor.lastrowid
        conn.commit()
        row = conn.execute("SELECT * FROM suppliers WHERE id = ?", (sid,)).fetchone()
        conn.close()
        return jsonify(dict(row))


@app.route("/api/suppliers/<int:sid>", methods=["GET", "PUT", "DELETE"])
@auth_required
def supplier_detail(user, sid):
    conn = get_connection()
    row = conn.execute("SELECT * FROM suppliers WHERE id = ?", (sid,)).fetchone()
    if not row:
        conn.close()
        return jsonify({"detail": "供应商不存在"}), 404

    if request.method == "GET":
        conn.close()
        return jsonify(dict(row))

    if request.method == "PUT":
        data = get_json_body()
        updates = {k: v for k, v in data.items()
                   if k in ["name", "contact_person", "phone", "email", "address", "remark", "score", "score_remark", "tags"] and v is not None}
        if updates:
            set_clause = ", ".join(f"{k} = ?" for k in updates)
            values = list(updates.values()) + [sid]
            conn.execute(f"UPDATE suppliers SET {set_clause} WHERE id = ?", values)
            conn.commit()
        row = conn.execute("SELECT * FROM suppliers WHERE id = ?", (sid,)).fetchone()
        conn.close()
        return jsonify(dict(row))

    # DELETE
    used = conn.execute("SELECT COUNT(*) FROM products WHERE supplier_id = ?", (sid,)).fetchone()[0]
    if used:
        conn.close()
        return jsonify({"detail": f"该供应商已被 {used} 个产品引用，无法删除"}), 400
    conn.execute("DELETE FROM suppliers WHERE id = ?", (sid,))
    conn.commit()
    conn.close()
    return jsonify({"message": "供应商已删除"})


# ============= 产品 API =============
@app.route("/api/products", methods=["GET", "POST"])
@auth_required
def products(user):
    conn = get_connection()
    if request.method == "GET":
        stage = request.args.get("stage")
        status = request.args.get("status")
        supplier_id = request.args.get("supplier_id")
        search = request.args.get("search")
        priority = request.args.get("priority")
        archived = request.args.get("archived", "0")
        failed = request.args.get("failed", "0")
        page = safe_int(request.args.get("page", 1), min_value=1)
        page_size = safe_int(request.args.get("page_size", 50), min_value=1, max_value=200)

        where = ["p.deleted_at IS NULL"]
        params = []
        if archived == "1":
            where.append("p.archived = 1")
        elif archived == "0":
            where.append("p.archived = 0")
        # archived="all" 不添加条件，显示全部
        if failed == "1":
            where.append("p.is_failed = 1")
        elif failed == "0":
            where.append("p.is_failed = 0")
        if stage:
            where.append("p.current_stage = ?"); params.append(stage)
        if status:
            where.append("p.stage_status = ?"); params.append(status)
        if supplier_id:
            sid = safe_int(supplier_id, default=None)
            if sid is not None:
                where.append("p.supplier_id = ?"); params.append(sid)
        if search:
            where.append("(p.sku LIKE ? OR p.name LIKE ?)"); params.extend([f"%{search}%", f"%{search}%"])
        if priority:
            where.append("p.priority = ?"); params.append(priority)
        if request.args.get("platform_review_status"):
            where.append("p.platform_review_status = ?")
            params.append(request.args.get("platform_review_status"))

        # 非管理员只能看自己创建的产品
        own_filter, own_params = ownership_filter(user, table_alias="p")
        if own_filter:
            where.append(own_filter.lstrip(" AND ")); params.extend(own_params)

        where_clause = ""
        if where:
            where_clause = "WHERE " + " AND ".join(where)
        count = conn.execute(f"SELECT COUNT(*) FROM products p {where_clause}", params).fetchone()[0]
        offset = (page - 1) * page_size

        rows = conn.execute(f"""
            SELECT p.*, s.name as supplier_name FROM products p
            LEFT JOIN suppliers s ON p.supplier_id = s.id
            {where_clause} ORDER BY p.updated_at DESC LIMIT ? OFFSET ?
        """, params + [page_size, offset]).fetchall()
        products_list = []
        for row in rows:
            d = dict(row)
            d["stage_label"] = get_stage_label(d["current_stage"])
            products_list.append(d)
        conn.close()
        return jsonify({"items": products_list, "total": count, "page": page, "page_size": page_size})
    else:
        data = get_json_body()
        sku = (data.get("sku") or "").strip()
        name = (data.get("name") or "").strip()
        if not sku:
            return jsonify({"detail": "SKU 不能为空"}), 400
        if not name:
            return jsonify({"detail": "产品名称不能为空"}), 400

        try:
            existing = conn.execute("SELECT id FROM products WHERE sku = ?", (sku,)).fetchone()
            if existing:
                return jsonify({"detail": "SKU 已存在"}), 400

            # 非管理员添加产品时，负责人只能是自己
            owner_name = (data.get("owner_name") or "").strip()
            if user.get("role") != "admin":
                me_names = {user["username"], user.get("display_name", "")}
                owner_name = owner_name if owner_name in me_names else user.get("display_name") or user["username"]
            if not owner_name:
                owner_name = user.get("display_name") or user["username"]

            now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            cursor = conn.execute("""
                INSERT INTO products (sku, name, image_url, category, supplier_id, priority, remark, owner_name, created_by)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (sku, name, data.get("image_url"), data.get("category"),
                  data.get("supplier_id"), data.get("priority", "normal"), data.get("remark"), owner_name, user["user_id"]))
            pid = cursor.lastrowid
            conn.execute("UPDATE products SET stage_status = 'in_progress', updated_at = ? WHERE id = ?", (now, pid))
            conn.execute(
                "INSERT INTO stage_history (product_id, stage, status, operator_id, remark) VALUES (?, 'selection', 'in_progress', ?, '产品创建')",
                (pid, user["user_id"]))
            conn.commit()
            row = conn.execute("SELECT p.*, s.name as supplier_name FROM products p LEFT JOIN suppliers s ON p.supplier_id = s.id WHERE p.id = ?", (pid,)).fetchone()
            result = dict(row)
            result["stage_label"] = get_stage_label(result["current_stage"])
            return jsonify(result)
        except sqlite3.IntegrityError:
            conn.rollback()
            return jsonify({"detail": "SKU 已存在或数据冲突"}), 400
        finally:
            conn.close()


@app.route("/api/products/<int:pid>", methods=["GET", "PUT", "DELETE"])
@auth_required
def product_detail(user, pid):
    conn = get_connection()
    if request.method == "GET":
        row = conn.execute(
            "SELECT p.*, s.name as supplier_name FROM products p LEFT JOIN suppliers s ON p.supplier_id = s.id WHERE p.id = ?",
            (pid,)).fetchone()
        if not row:
            conn.close()
            return jsonify({"detail": "产品不存在"}), 404
        result = dict(row)
        # 非管理员只能看自己创建的产品
        if not check_ownership(user, result):
            conn.close()
            return jsonify({"detail": "无权查看此产品"}), 403
        result["stage_label"] = get_stage_label(result["current_stage"])
        history = conn.execute(
            "SELECT h.*, u.display_name as operator_name FROM stage_history h LEFT JOIN users u ON h.operator_id = u.id WHERE h.product_id = ? ORDER BY h.created_at DESC",
            (pid,)).fetchall()
        result["stage_history"] = [dict(h) for h in history]
        conn.close()
        return jsonify(result)

    elif request.method == "PUT":
        existing = conn.execute("SELECT * FROM products WHERE id = ?", (pid,)).fetchone()
        if not existing:
            conn.close()
            return jsonify({"detail": "产品不存在"}), 404
        # 非管理员只能编辑自己创建的产品
        if not check_ownership(user, dict(existing)):
            conn.close()
            return jsonify({"detail": "无权编辑此产品"}), 403
        data = get_json_body()
        # 基础信息编辑：只允许修改通用字段，阶段相关字段通过 /stage 接口管理
        allowed_fields = ["name", "image_url", "category", "priority", "remark", "owner_name"]
        updates = {k: v for k, v in data.items() if k in allowed_fields and v is not None}

        # 非管理员编辑产品时，负责人只能是自己
        if "owner_name" in updates and user.get("role") != "admin":
            me_names = {user["username"], user.get("display_name", "")}
            owner_name = str(updates["owner_name"]).strip()
            updates["owner_name"] = owner_name if owner_name in me_names else (user.get("display_name") or user["username"])

        if updates:
            updates["updated_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            set_clause = ", ".join(f"{k} = ?" for k in updates)
            values = list(updates.values()) + [pid]
            conn.execute(f"UPDATE products SET {set_clause} WHERE id = ?", values)
            conn.commit()
        row = conn.execute(
            "SELECT p.*, s.name as supplier_name FROM products p LEFT JOIN suppliers s ON p.supplier_id = s.id WHERE p.id = ?",
            (pid,)).fetchone()
        conn.close()
        result = dict(row)
        result["stage_label"] = get_stage_label(result["current_stage"])
        return jsonify(result)

    elif request.method == "DELETE":
        if user.get("role") != "admin":
            conn.close()
            return jsonify({"detail": "需要管理员权限"}), 403
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        conn.execute("UPDATE products SET deleted_at = ?, archived = 1, updated_at = ? WHERE id = ?", (now, now, pid))
        conn.commit()
        conn.close()
        return jsonify({"message": "产品已移到回收站，30天内可恢复"})


@app.route("/api/products/<int:pid>/stage", methods=["PUT"])
@auth_required
def update_stage(user, pid):
    data = get_json_body()
    conn = get_connection()
    existing = conn.execute("SELECT * FROM products WHERE id = ?", (pid,)).fetchone()
    if not existing:
        conn.close()
        return jsonify({"detail": "产品不存在"}), 404

    # 非管理员只能操作自己创建的产品
    if not check_ownership(user, dict(existing)):
        conn.close()
        return jsonify({"detail": "无权操作此产品"}), 403

    # 已终止产品不能通过阶段推进修改，必须先恢复
    if existing["is_failed"]:
        conn.close()
        return jsonify({"detail": "该产品已终止，请先恢复后再操作"}), 400

    stage = data.get("stage")
    status = data.get("status", "in_progress")
    if status not in ("pending", "in_progress", "completed", "rejected"):
        conn.close()
        return jsonify({"detail": "无效状态，有效值: pending/in_progress/completed/rejected"}), 400
    valid_stages = [s["key"] for s in STAGES]
    if stage not in valid_stages:
        conn.close()
        return jsonify({"detail": f"无效阶段，有效值: {valid_stages}"}), 400

    # 安排供应商阶段完成时必须已选择供应商（允许同请求中设置supplier_id）
    if stage == "supplier_assignment" and status == "completed" and not existing["supplier_id"] and not data.get("supplier_id"):
        conn.close()
        return jsonify({"detail": "完成安排供应商前必须先选择供应商"}), 400

    # 阶段顺序校验
    stage_keys = [s["key"] for s in STAGES]
    current_idx = stage_keys.index(existing["current_stage"]) if existing["current_stage"] in stage_keys else None
    target_idx = stage_keys.index(stage) if stage in stage_keys else None
    if current_idx is not None and target_idx is not None:
        if status == "completed":
            # 只能完成当前阶段
            if stage != existing["current_stage"]:
                conn.close()
                return jsonify({"detail": "只能完成当前所处阶段"}), 400
        elif status == "in_progress":
            # 推进下一阶段时，当前阶段必须已完成
            if target_idx == current_idx + 1 and existing["stage_status"] != "completed":
                conn.close()
                return jsonify({"detail": "请先完成当前阶段再推进"}), 400
            # 向前回退允许（通过 PUT /products 接口处理）
            if target_idx > current_idx + 1:
                conn.close()
                return jsonify({"detail": "不能跳过中间阶段"}), 400

    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    updates = {"current_stage": stage, "stage_status": status, "updated_at": now}

    # 进入安排供应商阶段时，保存供应商信息
    if stage == "supplier_assignment" and data.get("supplier_id") is not None:
        updates["supplier_id"] = safe_int(data.get("supplier_id"), default=None)
        if updates["supplier_id"] is None:
            conn.close()
            return jsonify({"detail": "供应商 ID 格式错误"}), 400

    # 供应商报价阶段保存报价金额和样品截止日
    if stage == "sample_time":
        if data.get("supplier_quote_amount") is not None:
            try:
                amount = float(data.get("supplier_quote_amount"))
                if amount < 0:
                    conn.close()
                    return jsonify({"detail": "报价金额不能为负数"}), 400
                updates["supplier_quote_amount"] = amount
            except (ValueError, TypeError):
                conn.close()
                return jsonify({"detail": "报价金额格式错误"}), 400
        # 允许手动设置样品截止日
        if data.get("sample_due_date"):
            updates["sample_due_date"] = data["sample_due_date"]

    # 平台审核阶段保存审核结果和备注
    if stage == "platform_review":
        if data.get("platform_review_status"):
            status_val = data["platform_review_status"]
            if status_val in ("approved", "rejected", "pending"):
                updates["platform_review_status"] = status_val
        if data.get("platform_review_remark"):
            updates["platform_review_remark"] = data["platform_review_remark"]

    # 首单备货阶段保存数量和截止日期
    if stage == "first_order":
        if data.get("first_order_qty") is not None:
            try:
                qty = int(data["first_order_qty"])
                if qty > 0:
                    updates["first_order_qty"] = qty
            except (ValueError, TypeError):
                pass
        if data.get("first_order_due_date"):
            updates["first_order_due_date"] = data["first_order_due_date"]

    if status == "completed":
        stage_date_map = {
            "selection": "selection_date", "supplier_assignment": "supplier_assignment_date",
            "sample_time": "sample_time_date", "supplier_quote": "supplier_quote_date",
            "platform_review": "platform_review_date", "first_order": "first_order_date",
        }
        if stage in stage_date_map:
            updates[stage_date_map[stage]] = now
        # 完成"样品"阶段时，自动更新样品状态为已完成
        if stage == "supplier_quote":
            updates["sample_status"] = "completed"

    # 如果回退到之前的阶段，清除后续阶段的日期
    if current_idx is not None and target_idx is not None and target_idx < current_idx:
        all_date_fields = {
            "selection": "selection_date", "supplier_assignment": "supplier_assignment_date",
            "sample_time": "sample_time_date", "supplier_quote": "supplier_quote_date",
            "platform_review": "platform_review_date", "first_order": "first_order_date",
        }
        for i in range(target_idx + 1, len(stage_keys)):
            field = all_date_fields.get(stage_keys[i])
            if field:
                updates[field] = None
        # 回退后也清除 sample_due_date 和 sample_status（仅在回退到样品阶段之前）
        if target_idx < stage_keys.index("sample_time"):
            updates["sample_due_date"] = None
            updates["sample_status"] = None

    set_clause = ", ".join(f"{k} = ?" for k in updates)
    values = list(updates.values()) + [pid]
    conn.execute(f"UPDATE products SET {set_clause} WHERE id = ?", values)
    conn.execute(
        "INSERT INTO stage_history (product_id, stage, status, operator_id, remark) VALUES (?, ?, ?, ?, ?)",
        (pid, stage, status, user["user_id"], data.get("remark")))
    conn.commit()

    row = conn.execute(
        "SELECT p.*, s.name as supplier_name FROM products p LEFT JOIN suppliers s ON p.supplier_id = s.id WHERE p.id = ?",
        (pid,)).fetchone()
    conn.close()
    result = dict(row)
    result["stage_label"] = get_stage_label(result["current_stage"])
    return jsonify(result)


@app.route("/api/products/<int:pid>/fail", methods=["POST"])
@auth_required
def fail_product(user, pid):
    """将产品标记为阶段终止（如审款不通过、供应商无法生产、报价过高等）"""
    data = get_json_body()
    conn = get_connection()
    existing = conn.execute("SELECT * FROM products WHERE id = ?", (pid,)).fetchone()
    if not existing:
        conn.close()
        return jsonify({"detail": "产品不存在"}), 404
    if not check_ownership(user, dict(existing)):
        conn.close()
        return jsonify({"detail": "无权操作此产品"}), 403
    if existing["is_failed"]:
        conn.close()
        return jsonify({"detail": "该产品已是终止状态"}), 400

    reason = (data.get("reason") or "").strip()
    if not reason:
        conn.close()
        return jsonify({"detail": "请填写终止原因"}), 400

    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn.execute("""
        UPDATE products SET is_failed = 1, failure_stage = ?, failure_reason = ?, failed_at = ?, updated_at = ?
        WHERE id = ?
    """, (existing["current_stage"], reason, now, now, pid))
    conn.execute(
        "INSERT INTO stage_history (product_id, stage, status, operator_id, remark) VALUES (?, ?, ?, ?, ?)",
        (pid, existing["current_stage"], "failed", user["user_id"], f"阶段终止: {reason}"))
    conn.commit()
    row = conn.execute(
        "SELECT p.*, s.name as supplier_name FROM products p LEFT JOIN suppliers s ON p.supplier_id = s.id WHERE p.id = ?",
        (pid,)).fetchone()
    conn.close()
    result = dict(row)
    result["stage_label"] = get_stage_label(result["current_stage"])
    return jsonify({"message": "产品已标记为终止", "product": result})


@app.route("/api/products/<int:pid>/revive", methods=["POST"])
@auth_required
def revive_product(user, pid):
    """恢复已终止产品，回到原阶段继续推进"""
    conn = get_connection()
    existing = conn.execute("SELECT * FROM products WHERE id = ?", (pid,)).fetchone()
    if not existing:
        conn.close()
        return jsonify({"detail": "产品不存在"}), 404
    if not check_ownership(user, dict(existing)):
        conn.close()
        return jsonify({"detail": "无权操作此产品"}), 403
    if not existing["is_failed"]:
        conn.close()
        return jsonify({"detail": "该产品未处于终止状态"}), 400

    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn.execute("""
        UPDATE products SET is_failed = 0, failure_stage = NULL, failure_reason = NULL, failed_at = NULL,
        stage_status = 'in_progress', updated_at = ? WHERE id = ?
    """, (now, pid))
    conn.execute(
        "INSERT INTO stage_history (product_id, stage, status, operator_id, remark) VALUES (?, ?, ?, ?, ?)",
        (pid, existing["current_stage"] or existing["failure_stage"] or "selection", "revived", user["user_id"], "恢复推进"))
    conn.commit()
    row = conn.execute(
        "SELECT p.*, s.name as supplier_name FROM products p LEFT JOIN suppliers s ON p.supplier_id = s.id WHERE p.id = ?",
        (pid,)).fetchone()
    conn.close()
    result = dict(row)
    result["stage_label"] = get_stage_label(result["current_stage"])
    return jsonify({"message": "产品已恢复", "product": result})


# ============= 看板 / 统计 API =============
@app.route("/api/dashboard/kanban")
@auth_required
def kanban(user):
    conn = get_connection()
    result = {}

    # 筛选参数
    owner_name = request.args.get("owner_name", "").strip()
    priority = request.args.get("priority", "").strip()
    search = request.args.get("search", "").strip()

    conditions = "p.archived = 0 AND p.deleted_at IS NULL AND p.is_failed = 0"
    params_base = []

    if owner_name:
        owners = [o.strip() for o in owner_name.split(",") if o.strip()]
        if owners:
            placeholders = ",".join(["?" for _ in owners])
            conditions += f" AND p.owner_name IN ({placeholders})"
            params_base.extend(owners)

    if priority:
        priorities = [p.strip() for p in priority.split(",") if p.strip()]
        if priorities:
            placeholders = ",".join(["?" for _ in priorities])
            conditions += f" AND p.priority IN ({placeholders})"
            params_base.extend(priorities)

    if search:
        conditions += " AND (p.sku LIKE ? OR p.name LIKE ?)"
        params_base.extend([f"%{search}%", f"%{search}%"])

    # 非管理员只能看自己创建的产品
    own_filter, own_params = ownership_filter(user, table_alias="p")
    if own_filter:
        conditions += own_filter
        params_base.extend(own_params)

    for stage in STAGES:
        params = [stage["key"]] + params_base
        sql = f"""
            SELECT p.*, s.name as supplier_name FROM products p
            LEFT JOIN suppliers s ON p.supplier_id = s.id
            WHERE p.current_stage = ? AND {conditions} ORDER BY CASE p.priority WHEN 'high' THEN 1 WHEN 'normal' THEN 2 ELSE 3 END, p.updated_at DESC
        """
        rows = conn.execute(sql, params).fetchall()
        items = []
        for row in rows:
            d = dict(row)
            d["stage_label"] = stage["label"]
            # 防御性填充：确保前端不会收到 undefined/null 导致渲染报错
            for k in ["owner_name", "name", "sku", "priority", "image_url", "supplier_name", "sample_due_date", "sample_status", "stage_status", "platform_review_status"]:
                d[k] = d.get(k) or ""
            items.append(d)
        # 过滤掉异常空值
        items = [d for d in items if d and isinstance(d, dict)]
        result[stage["key"]] = {"label": stage["label"], "count": len(items), "items": items}

    # 已终止产品单独列
    failed_conditions = "p.archived = 0 AND p.deleted_at IS NULL AND p.is_failed = 1"
    failed_params = []
    if owner_name:
        owners = [o.strip() for o in owner_name.split(",") if o.strip()]
        if owners:
            placeholders = ",".join(["?" for _ in owners])
            failed_conditions += f" AND p.owner_name IN ({placeholders})"
            failed_params.extend(owners)
    if priority:
        priorities = [p.strip() for p in priority.split(",") if p.strip()]
        if priorities:
            placeholders = ",".join(["?" for _ in priorities])
            failed_conditions += f" AND p.priority IN ({placeholders})"
            failed_params.extend(priorities)
    if search:
        failed_conditions += " AND (p.sku LIKE ? OR p.name LIKE ?)"
        failed_params.extend([f"%{search}%", f"%{search}%"])
    if own_filter:
        failed_conditions += own_filter
        failed_params.extend(own_params)
    failed_rows = conn.execute(f"""
        SELECT p.*, s.name as supplier_name FROM products p
        LEFT JOIN suppliers s ON p.supplier_id = s.id
        WHERE {failed_conditions} ORDER BY p.failed_at DESC
    """, failed_params).fetchall()
    failed_items = []
    for row in failed_rows:
        d = dict(row)
        d["stage_label"] = get_stage_label(d.get("failure_stage") or d["current_stage"])
        for k in ["owner_name", "name", "sku", "priority", "image_url", "supplier_name", "sample_due_date", "sample_status", "stage_status", "platform_review_status", "failure_reason"]:
            d[k] = d.get(k) or ""
        failed_items.append(d)
    result["failed"] = {"label": "已终止", "count": len(failed_items), "items": failed_items}

    conn.close()
    return jsonify(result)


@app.route("/api/dashboard/stats")
@auth_required
def stats(user):
    conn = get_connection()
    own_filter, own_params = ownership_filter(user, table_alias="p")
    own_clause = own_filter.replace(" AND ", "", 1) if own_filter else "1=1"

    total = conn.execute(f"SELECT COUNT(*) FROM products p WHERE p.archived = 0 AND p.deleted_at IS NULL AND {own_clause}", own_params).fetchone()[0]
    archived = conn.execute(f"SELECT COUNT(*) FROM products p WHERE p.archived = 1 AND p.deleted_at IS NULL AND {own_clause}", own_params).fetchone()[0]
    failed_count = conn.execute(f"SELECT COUNT(*) FROM products p WHERE p.is_failed = 1 AND p.archived = 0 AND p.deleted_at IS NULL AND {own_clause}", own_params).fetchone()[0]
    today = datetime.now().strftime("%Y-%m-%d")
    today_new = conn.execute(f"SELECT COUNT(*) FROM products p WHERE date(p.created_at) = ? AND p.archived = 0 AND p.deleted_at IS NULL AND {own_clause}", [today] + own_params).fetchone()[0]

    stage_counts = {}
    for stage in STAGES:
        count = conn.execute(f"SELECT COUNT(*) FROM products p WHERE p.current_stage = ? AND p.archived = 0 AND p.is_failed = 0 AND p.deleted_at IS NULL AND {own_clause}", [stage["key"]] + own_params).fetchone()[0]
        stage_counts[stage["key"]] = {"label": stage["label"], "count": count}

    approved = conn.execute(f"SELECT COUNT(*) FROM products p WHERE p.platform_review_status = 'approved' AND p.archived = 0 AND p.is_failed = 0 AND p.deleted_at IS NULL AND {own_clause}", own_params).fetchone()[0]
    rejected = conn.execute(f"SELECT COUNT(*) FROM products p WHERE p.platform_review_status = 'rejected' AND p.archived = 0 AND p.is_failed = 0 AND p.deleted_at IS NULL AND {own_clause}", own_params).fetchone()[0]
    pending_review = conn.execute(
        f"SELECT COUNT(*) FROM products p WHERE p.platform_review_status = 'pending' AND p.current_stage = 'platform_review' AND p.archived = 0 AND p.is_failed = 0 AND p.deleted_at IS NULL AND {own_clause}", own_params
    ).fetchone()[0]

    priority_stats = {}
    for p in ["high", "normal", "low"]:
        priority_stats[p] = conn.execute(f"SELECT COUNT(*) FROM products p WHERE p.priority = ? AND p.archived = 0 AND p.deleted_at IS NULL AND {own_clause}", [p] + own_params).fetchone()[0]

    # 负责人工作量统计
    owner_rows = conn.execute(
        f"SELECT p.owner_name, COUNT(*) as cnt FROM products p WHERE p.owner_name IS NOT NULL AND p.owner_name != '' AND p.archived = 0 AND p.deleted_at IS NULL AND {own_clause} GROUP BY p.owner_name ORDER BY cnt DESC", own_params
    ).fetchall()
    owner_stats = {r[0]: r[1] for r in owner_rows}

    conn.close()
    return jsonify({
        "total": total, "archived": archived, "failed_count": failed_count, "today_new": today_new, "stage_counts": stage_counts,
        "review_stats": {"approved": approved, "rejected": rejected, "pending": pending_review},
        "priority_stats": priority_stats,
        "owner_stats": owner_stats,
    })


@app.route("/api/dashboard/owner_names")
@auth_required
def owner_names(user):
    conn = get_connection()
    own_filter, own_params = ownership_filter(user, table_alias="p")
    own_clause = own_filter.replace(" AND ", "", 1) if own_filter else "1=1"
    rows = conn.execute(
        f"SELECT DISTINCT p.owner_name FROM products p WHERE p.owner_name IS NOT NULL AND p.owner_name != '' AND p.archived = 0 AND p.deleted_at IS NULL AND {own_clause} ORDER BY p.owner_name", own_params
    ).fetchall()
    conn.close()
    return jsonify([r[0] for r in rows])


@app.route("/api/products/<int:pid>/archive", methods=["PUT"])
@auth_required
def archive_product(user, pid):
    conn = get_connection()
    existing = conn.execute("SELECT * FROM products WHERE id = ?", (pid,)).fetchone()
    if not existing:
        conn.close()
        return jsonify({"detail": "产品不存在"}), 404
    if not check_ownership(user, dict(existing)):
        conn.close()
        return jsonify({"detail": "无权操作此产品"}), 403
    conn.execute("UPDATE products SET archived = 1, updated_at = ? WHERE id = ?",
                 (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), pid))
    conn.execute(
        "INSERT INTO stage_history (product_id, stage, status, operator_id, remark) VALUES (?, ?, ?, ?, ?)",
        (pid, "first_order", "completed", user["user_id"], "产品归档"))
    conn.commit()
    conn.close()
    return jsonify({"message": "产品已归档"})


@app.route("/api/products/<int:pid>/unarchive", methods=["PUT"])
@auth_required
def unarchive_product(user, pid):
    conn = get_connection()
    existing = conn.execute("SELECT * FROM products WHERE id = ?", (pid,)).fetchone()
    if not existing:
        conn.close()
        return jsonify({"detail": "产品不存在"}), 404
    if not check_ownership(user, dict(existing)):
        conn.close()
        return jsonify({"detail": "无权操作此产品"}), 403
    conn.execute("UPDATE products SET archived = 0, updated_at = ? WHERE id = ?",
                 (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), pid))
    conn.commit()
    conn.close()
    return jsonify({"message": "产品已取消归档"})


# ============= 修改密码 =============
@app.route("/api/auth/change-password", methods=["POST"])
@auth_required
def change_password(user):
    data = get_json_body()
    old_password = data.get("old_password", "")
    new_password = data.get("new_password", "")
    if not old_password or not new_password:
        return jsonify({"detail": "请填写旧密码和新密码"}), 400
    if len(new_password) < 6:
        return jsonify({"detail": "新密码至少6位"}), 400

    conn = get_connection()
    u = conn.execute("SELECT password_hash FROM users WHERE id = ?", (user["user_id"],)).fetchone()
    if not u or not verify_password(old_password, u["password_hash"]):
        conn.close()
        return jsonify({"detail": "旧密码错误"}), 400

    new_hash = hash_password(new_password)
    conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (new_hash, user["user_id"]))
    conn.commit()
    conn.close()
    return jsonify({"message": "密码修改成功"})


# ============= 修改当前用户真实姓名 =============
@app.route("/api/auth/me/display-name", methods=["PUT"])
@auth_required
def update_display_name(user):
    data = get_json_body()
    display_name = (data.get("display_name") or "").strip()
    if not display_name:
        return jsonify({"detail": "真实姓名不能为空"}), 400
    if len(display_name) > 50:
        return jsonify({"detail": "真实姓名最多50个字符"}), 400

    conn = get_connection()
    conn.execute("UPDATE users SET display_name = ? WHERE id = ?", (display_name, user["user_id"]))
    conn.commit()
    conn.close()
    return jsonify({"message": "真实姓名已更新", "display_name": display_name})


# ============= 批量操作 =============
@app.route("/api/products/batch", methods=["PUT"])
@auth_required
def batch_products(user):
    data = get_json_body()
    ids = data.get("ids", [])
    action = data.get("action", "")

    if not ids or not action:
        return jsonify({"detail": "缺少产品ID或操作类型"}), 400
    # 过滤有效 ID
    valid_ids = [safe_int(pid, default=None) for pid in ids]
    valid_ids = [pid for pid in valid_ids if pid is not None]
    if not valid_ids:
        return jsonify({"detail": "产品ID无效"}), 400

    conn = get_connection()
    try:
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        affected = 0
        stage_keys = [s["key"] for s in STAGES]

        if action == "assign_owner":
            owner_name = (data.get("owner_name") or "").strip()
            if not owner_name:
                return jsonify({"detail": "请输入负责人姓名"}), 400
            for pid in valid_ids:
                existing = conn.execute("SELECT id, created_by FROM products WHERE id = ? AND deleted_at IS NULL", (pid,)).fetchone()
                if existing and check_ownership(user, dict(existing)):
                    cur = conn.execute("UPDATE products SET owner_name = ?, updated_at = ? WHERE id = ?", (owner_name, now, pid))
                    if cur.rowcount > 0:
                        affected += 1

        elif action == "advance_stage":
            target_stage = data.get("stage", "")
            if target_stage not in stage_keys:
                return jsonify({"detail": f"无效阶段: {target_stage}"}), 400
            target_idx = stage_keys.index(target_stage)
            for pid in valid_ids:
                existing = conn.execute("SELECT current_stage, stage_status, created_by, is_failed FROM products WHERE id = ? AND deleted_at IS NULL", (pid,)).fetchone()
                if not existing or not check_ownership(user, dict(existing)):
                    continue
                if existing["is_failed"]:
                    continue
                if existing["stage_status"] != "completed":
                    continue
                current_idx = stage_keys.index(existing["current_stage"]) if existing["current_stage"] in stage_keys else -1
                # 只能推进到下一阶段
                if current_idx < 0 or target_idx != current_idx + 1:
                    continue
                cur = conn.execute("UPDATE products SET current_stage = ?, stage_status = 'in_progress', updated_at = ? WHERE id = ?",
                                   (target_stage, now, pid))
                if cur.rowcount > 0:
                    conn.execute("INSERT INTO stage_history (product_id, stage, status, operator_id, remark) VALUES (?, ?, ?, ?, ?)",
                                 (pid, target_stage, "in_progress", user["user_id"], "批量推进"))
                    affected += 1

        elif action == "archive":
            for pid in valid_ids:
                existing = conn.execute("SELECT id, created_by, current_stage FROM products WHERE id = ? AND archived = 0 AND deleted_at IS NULL", (pid,)).fetchone()
                if existing and check_ownership(user, dict(existing)):
                    cur = conn.execute("UPDATE products SET archived = 1, updated_at = ? WHERE id = ?", (now, pid))
                    if cur.rowcount > 0:
                        conn.execute("INSERT INTO stage_history (product_id, stage, status, operator_id, remark) VALUES (?, ?, ?, ?, ?)",
                                     (pid, existing["current_stage"] or "first_order", "completed", user["user_id"], "批量归档"))
                        affected += 1

        elif action == "set_priority":
            priority = data.get("priority", "")
            if priority not in ("high", "normal", "low"):
                return jsonify({"detail": "无效优先级"}), 400
            for pid in valid_ids:
                existing = conn.execute("SELECT id, created_by FROM products WHERE id = ? AND deleted_at IS NULL", (pid,)).fetchone()
                if existing and check_ownership(user, dict(existing)):
                    cur = conn.execute("UPDATE products SET priority = ?, updated_at = ? WHERE id = ?", (priority, now, pid))
                    if cur.rowcount > 0:
                        affected += 1

        elif action == "delete":
            # 软删除：移到回收站，非管理员只能删除自己的产品
            for pid in valid_ids:
                if is_admin(user):
                    cur = conn.execute("UPDATE products SET deleted_at = ?, archived = 1, updated_at = ? WHERE id = ? AND deleted_at IS NULL", (now, now, pid))
                else:
                    cur = conn.execute("UPDATE products SET deleted_at = ?, archived = 1, updated_at = ? WHERE id = ? AND deleted_at IS NULL AND created_by = ?",
                                       (now, now, pid, user["user_id"]))
                if cur.rowcount > 0:
                    affected += 1

        else:
            return jsonify({"detail": f"未知操作: {action}"}), 400

        conn.commit()
        return jsonify({"message": f"已处理 {affected} 个产品", "affected": affected})
    finally:
        conn.close()


# ============= Excel 导出 =============
@app.route("/api/products/export")
@auth_required
def export_products(user):
    from openpyxl import Workbook
    from io import BytesIO
    from flask import send_file

    stage = request.args.get("stage")
    priority = request.args.get("priority")
    search = request.args.get("search")
    archived = request.args.get("archived", "0")
    supplier_id = request.args.get("supplier_id")

    conn = get_connection()
    try:
        where = ["p.deleted_at IS NULL"]
        params = []
        if archived == "1":
            where.append("p.archived = 1")
        elif archived == "0":
            where.append("p.archived = 0")
        # archived="all" 不添加条件，导出全部
        if stage:
            where.append("p.current_stage = ?"); params.append(stage)
        if priority:
            where.append("p.priority = ?"); params.append(priority)
        if search:
            where.append("(p.sku LIKE ? OR p.name LIKE ?)"); params.extend([f"%{search}%", f"%{search}%"])
        if supplier_id:
            sid = safe_int(supplier_id, default=None)
            if sid is not None:
                where.append("p.supplier_id = ?"); params.append(sid)

        # 非管理员只能导出自己创建的产品
        own_filter, own_params = ownership_filter(user, table_alias="p")
        if own_filter:
            where.append(own_filter.lstrip(" AND ")); params.extend(own_params)

        where_clause = "WHERE " + " AND ".join(where)
        rows = conn.execute(f"""
            SELECT p.*, s.name as supplier_name FROM products p
            LEFT JOIN suppliers s ON p.supplier_id = s.id
            {where_clause}
            ORDER BY p.updated_at DESC
        """, params).fetchall()
    finally:
        conn.close()

    wb = Workbook()
    ws = wb.active
    ws.title = "产品列表"

    headers = ["SKU", "产品名称", "分类", "负责人", "当前阶段", "阶段状态", "供应商", "供应商报价",
               "平台审核状态", "样品截止日", "首单数量", "优先级", "备注", "创建时间", "更新时间", "是否归档"]
    ws.append(headers)

    for r in rows:
        ws.append([
            r["sku"], r["name"], r["category"] or "", r["owner_name"] or "",
            get_stage_label(r["current_stage"]), r["stage_status"],
            r["supplier_name"] or "", r["supplier_quote_amount"] or "",
            r["platform_review_status"] or "", r["sample_due_date"] or "",
            r["first_order_qty"] or "", r["priority"], r["remark"] or "",
            (r["created_at"] or "")[:19], (r["updated_at"] or "")[:19],
            "是" if r["archived"] else "否"
        ])

    # 调整列宽
    for col in ws.columns:
        max_len = 0
        for cell in col:
            if cell.value:
                max_len = max(max_len, len(str(cell.value)))
        ws.column_dimensions[col[0].column_letter].width = min(max_len + 4, 30)

    buffer = BytesIO()
    wb.save(buffer)
    buffer.seek(0)

    return send_file(buffer, mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                     as_attachment=True, download_name=f"产品报表_{datetime.now().strftime('%Y%m%d')}.xlsx")


# ============= 预警信息 =============
@app.route("/api/dashboard/alerts")
@auth_required
def dashboard_alerts(user):
    conn = get_connection()
    alerts = []
    today_dt = datetime.now()
    today = today_dt.strftime("%Y-%m-%d")
    three_days_later = (today_dt + timedelta(days=3)).strftime("%Y-%m-%d")

    own_filter, own_params = ownership_filter(user, table_alias="p")
    own_clause = own_filter.replace(" AND ", "", 1) if own_filter else "1=1"

    # 已过期样品
    overdue = conn.execute(f"""
        SELECT p.id, p.sku, p.name, p.sample_due_date, p.owner_name, p.current_stage
        FROM products p
        WHERE p.sample_due_date IS NOT NULL AND p.sample_due_date != ''
          AND p.sample_due_date < ?
          AND p.sample_status != 'completed' AND p.archived = 0 AND p.deleted_at IS NULL
          AND p.is_failed = 0
          AND {own_clause}
        ORDER BY p.sample_due_date
    """, [today] + own_params).fetchall()
    for r in overdue:
        dd = r["sample_due_date"][:10] if r["sample_due_date"] else ""
        try:
            days = (today_dt - datetime.strptime(dd, "%Y-%m-%d")).days
        except:
            days = "?"
        alerts.append({"type": "sample_overdue", "product_id": r["id"], "sku": r["sku"],
                        "name": r["name"], "due_date": dd,
                        "owner_name": r["owner_name"] or "-",
                        "current_stage": r["current_stage"],
                        "days": -days if isinstance(days, int) else "?",
                        "message": f"已逾期{days}天"})

    # 即将到期样品（今天~3天内）
    sample_alerts = conn.execute(f"""
        SELECT p.id, p.sku, p.name, p.sample_due_date, p.owner_name, p.current_stage
        FROM products p
        WHERE p.sample_due_date IS NOT NULL AND p.sample_due_date != ''
          AND p.sample_due_date >= ? AND p.sample_due_date <= ?
          AND p.sample_status != 'completed' AND p.archived = 0 AND p.deleted_at IS NULL
          AND p.is_failed = 0
          AND {own_clause}
        ORDER BY p.sample_due_date
    """, [today, three_days_later] + own_params).fetchall()
    for r in sample_alerts:
        dd = r["sample_due_date"][:10] if r["sample_due_date"] else ""
        try:
            days = (datetime.strptime(dd, "%Y-%m-%d") - today_dt).days
        except:
            days = "?"
        label = "今天到期" if dd == today else f"剩余{days}天"
        alerts.append({"type": "sample_deadline", "product_id": r["id"], "sku": r["sku"],
                        "name": r["name"], "due_date": dd,
                        "owner_name": r["owner_name"] or "-",
                        "current_stage": r["current_stage"],
                        "days": days if isinstance(days, int) else "?",
                        "message": label})

    # 审核中超过3天
    review_ddl = (today_dt - timedelta(days=3)).strftime("%Y-%m-%d")
    review_alerts = conn.execute(f"""
        SELECT p.id, p.sku, p.name, p.updated_at, p.owner_name, p.current_stage
        FROM products p
        WHERE p.current_stage = 'platform_review'
          AND p.stage_status IN ('pending','in_progress')
          AND p.archived = 0 AND p.deleted_at IS NULL
          AND p.is_failed = 0
          AND p.updated_at IS NOT NULL AND p.updated_at != ''
          AND date(p.updated_at) <= ?
          AND {own_clause}
        ORDER BY p.updated_at
    """, [review_ddl] + own_params).fetchall()
    for r in review_alerts:
        try:
            days = (today_dt - datetime.strptime(r["updated_at"][:10], "%Y-%m-%d")).days
        except:
            days = "?"
        alerts.append({"type": "review_stuck", "product_id": r["id"], "sku": r["sku"],
                        "name": r["name"],
                        "owner_name": r["owner_name"] or "-",
                        "current_stage": r["current_stage"],
                        "days": days if isinstance(days, int) else "?",
                        "message": f"审核中已{days}天"})

    # 停滞超过7天未更新（排除审核中/已归档）
    stuck_ddl = (today_dt - timedelta(days=7)).strftime("%Y-%m-%d")
    stuck = conn.execute(f"""
        SELECT p.id, p.sku, p.name, p.updated_at, p.owner_name, p.current_stage
        FROM products p
        WHERE p.archived = 0 AND p.deleted_at IS NULL
          AND p.current_stage != 'platform_review'
          AND p.updated_at IS NOT NULL AND p.updated_at != ''
          AND date(p.updated_at) <= ?
          AND {own_clause}
        ORDER BY p.updated_at
    """, [stuck_ddl] + own_params).fetchall()
    for r in stuck:
        try:
            days = (today_dt - datetime.strptime(r["updated_at"][:10], "%Y-%m-%d")).days
        except:
            days = "?"
        alerts.append({"type": "stage_stuck", "product_id": r["id"], "sku": r["sku"],
                        "name": r["name"],
                        "owner_name": r["owner_name"] or "-",
                        "current_stage": r["current_stage"],
                        "days": days if isinstance(days, int) else "?",
                        "message": f"停滞{days}天"})

    # 按紧急程度排序：逾期 > 审核滞留 > 今天到期 > 其他即将到期 > 停滞
    def sort_key(a):
        t = a["type"]
        if t == "sample_overdue": return 0
        if t == "review_stuck": return 1
        if t == "sample_deadline" and a["due_date"] == today: return 2
        if t == "sample_deadline": return 3
        return 4
    alerts.sort(key=sort_key)

    # 限制最多返回200条，避免性能问题
    alerts = alerts[:200]

    conn.close()
    return jsonify(alerts)


# ============= 操作日志 =============
@app.route("/api/audit/logs")
@auth_required
def audit_logs(user):
    conn = get_connection()
    try:
        page = safe_int(request.args.get("page", 1), min_value=1)
        page_size = safe_int(request.args.get("page_size", 50), min_value=1, max_value=200)
        search = request.args.get("search", "").strip()
        stg = request.args.get("stage", "").strip()
        date_from = request.args.get("date_from", "").strip()
        date_to = request.args.get("date_to", "").strip()

        where = "1=1"
        params = []
        if search:
            where += " AND (p.sku LIKE ? OR p.name LIKE ? OR u.display_name LIKE ?)"
            params.extend([f"%{search}%", f"%{search}%", f"%{search}%"])
        if stg:
            where += " AND h.stage = ?"
            params.append(stg)
        if date_from:
            where += " AND date(h.created_at) >= ?"
            params.append(date_from)
        if date_to:
            where += " AND date(h.created_at) <= ?"
            params.append(date_to)

        # 非管理员只能看自己产品的操作日志
        own_filter, own_params = ownership_filter(user, table_alias="p")
        if own_filter:
            where += own_filter
            params.extend(own_params)

        count = conn.execute(f"""
            SELECT COUNT(*) FROM stage_history h
            LEFT JOIN products p ON h.product_id = p.id
            LEFT JOIN users u ON h.operator_id = u.id
            WHERE {where}
        """, params).fetchone()[0]

        offset = (page - 1) * page_size
        rows = conn.execute(f"""
            SELECT h.*, p.sku, p.name as product_name, u.display_name as operator_name
            FROM stage_history h
            LEFT JOIN products p ON h.product_id = p.id
            LEFT JOIN users u ON h.operator_id = u.id
            WHERE {where}
            ORDER BY h.created_at DESC LIMIT ? OFFSET ?
        """, params + [page_size, offset]).fetchall()

        logs = []
        for r in rows:
            d = dict(r)
            d["stage_label"] = get_stage_label(d["stage"])
            logs.append(d)

        return jsonify({"items": logs, "total": count, "page": page, "page_size": page_size})
    finally:
        conn.close()


@app.route("/api/audit/logs/export")
@auth_required
def export_audit_logs(user):
    from openpyxl import Workbook
    from io import BytesIO
    from flask import send_file

    conn = get_connection()
    try:
        where = "1=1"
        params = []
        own_filter, own_params = ownership_filter(user, table_alias="p")
        if own_filter:
            where += own_filter
            params.extend(own_params)
        rows = conn.execute(f"""
            SELECT h.*, p.sku, p.name as product_name, u.display_name as operator_name
            FROM stage_history h
            LEFT JOIN products p ON h.product_id = p.id
            LEFT JOIN users u ON h.operator_id = u.id
            WHERE {where}
            ORDER BY h.created_at DESC
        """, params).fetchall()
    finally:
        conn.close()

    wb = Workbook()
    ws = wb.active
    ws.title = "操作日志"
    ws.append(["时间", "SKU", "产品名", "阶段", "状态", "操作人", "备注"])
    for r in rows:
        ws.append([(r["created_at"] or "")[:19], r["sku"] or "", r["product_name"] or "",
                   get_stage_label(r["stage"]), r["status"],
                   r["operator_name"] or "", r["remark"] or ""])
    for col in ws.columns:
        max_len = 0
        for cell in col:
            if cell.value:
                max_len = max(max_len, len(str(cell.value)))
        ws.column_dimensions[col[0].column_letter].width = min(max_len + 4, 30)

    buf = BytesIO()
    wb.save(buf)
    buf.seek(0)
    return send_file(buf, mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                     as_attachment=True, download_name=f"操作日志_{datetime.now().strftime('%Y%m%d')}.xlsx")


@app.route("/api/products/trash")
@auth_required
def trash_list(user):
    conn = get_connection()
    try:
        where = "p.deleted_at IS NOT NULL"
        params = []
        if not is_admin(user):
            where += " AND p.created_by = ?"
            params.append(user["user_id"])
        rows = conn.execute(f"""
            SELECT p.*, s.name as supplier_name FROM products p
            LEFT JOIN suppliers s ON p.supplier_id = s.id
            WHERE {where}
            ORDER BY p.deleted_at DESC
        """, params).fetchall()
        items = []
        for r in rows:
            d = dict(r)
            d["stage_label"] = get_stage_label(d["current_stage"])
            items.append(d)
        return jsonify(items)
    finally:
        conn.close()


@app.route("/api/products/<int:pid>/restore", methods=["PUT"])
@auth_required
def restore_product(user, pid):
    conn = get_connection()
    try:
        existing = conn.execute("SELECT * FROM products WHERE id = ? AND deleted_at IS NOT NULL", (pid,)).fetchone()
        if not existing:
            return jsonify({"detail": "产品不存在或不在回收站中"}), 404
        if not check_ownership(user, dict(existing)):
            return jsonify({"detail": "无权恢复此产品"}), 403
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        conn.execute("UPDATE products SET deleted_at = NULL, updated_at = ? WHERE id = ?", (now, pid))
        conn.execute(
            "INSERT INTO stage_history (product_id, stage, status, operator_id, remark) VALUES (?, ?, ?, ?, ?)",
            (pid, existing["current_stage"] or "selection", "restored", user["user_id"], "从回收站恢复"))
        conn.commit()
        return jsonify({"message": "产品已恢复"})
    finally:
        conn.close()


@app.route("/api/products/<int:pid>/purge", methods=["DELETE"])
@auth_required
def purge_product(user, pid):
    if user.get("role") != "admin":
        return jsonify({"detail": "需要管理员权限"}), 403
    conn = get_connection()
    conn.execute("DELETE FROM products WHERE id = ? AND deleted_at IS NOT NULL", (pid,))
    conn.commit()
    conn.close()
    return jsonify({"message": "产品已彻底删除"})


@app.route("/api/products/trash/empty", methods=["DELETE"])
@auth_required
def empty_trash(user):
    if user.get("role") != "admin":
        return jsonify({"detail": "需要管理员权限"}), 403
    conn = get_connection()
    conn.execute("DELETE FROM products WHERE deleted_at IS NOT NULL")
    conn.commit()
    conn.close()
    return jsonify({"message": "回收站已清空"})


# ============= Excel 导入 =============
@app.route("/api/products/import", methods=["POST"])
@auth_required
def import_products(user):
    if "file" not in request.files:
        return jsonify({"detail": "请上传Excel文件"}), 400
    file = request.files["file"]
    try:
        from openpyxl import load_workbook
        from io import BytesIO
        data = file.read()
        wb = load_workbook(BytesIO(data))
        ws = wb.active
    except Exception:
        return jsonify({"detail": "无法读取Excel文件，请确认格式为.xlsx"}), 400

    conn = get_connection()
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    imported = 0
    skipped = 0
    for row in ws.iter_rows(min_row=2, values_only=True):
        if not row or not row[0] or not row[1]:
            continue
        sku = str(row[0]).strip()
        name = str(row[1]).strip()
        existing = conn.execute("SELECT id FROM products WHERE sku = ?", (sku,)).fetchone()
        if existing:
            skipped += 1
            continue
        category = str(row[2]).strip() if len(row) > 2 and row[2] else ""
        owner = str(row[3]).strip() if len(row) > 3 and row[3] else ""
        # 非管理员导入时，负责人只能是自己
        if user.get("role") != "admin":
            me_names = {user["username"], user.get("display_name", "")}
            owner = owner if owner in me_names else user.get("display_name") or user["username"]
        if not owner:
            owner = user.get("display_name") or user["username"]
        priority = str(row[4]).strip() if len(row) > 4 and row[4] else "normal"
        if priority not in ("high", "normal", "low"):
            priority = "normal"
        remark = str(row[5]).strip() if len(row) > 5 and row[5] else ""
        pid = conn.execute(
            "INSERT INTO products (sku, name, category, owner_name, priority, remark, created_by, stage_status, supplier_id) VALUES (?,?,?,?,?,?,?,'in_progress',NULL)",
            (sku, name, category, owner, priority, remark, user["user_id"])
        ).lastrowid
        conn.execute("UPDATE products SET updated_at = ? WHERE id = ?", (now, pid))
        conn.execute("INSERT INTO stage_history (product_id, stage, status, operator_id, remark) VALUES (?,?,?,?,?)",
                     (pid, "selection", "in_progress", user["user_id"], "批量导入"))
        imported += 1

    conn.commit()
    conn.close()
    return jsonify({"message": f"导入完成: {imported} 条新增, {skipped} 条已存在跳过", "imported": imported, "skipped": skipped})


# ============= 回收站 =============

# ============= 首单备货阶段完善 =============
# 已整合到 update_stage 中，在 first_order 阶段支持录入数量

# ============= 产品标签 =============
@app.route("/api/products/<int:pid>/tags", methods=["GET", "PUT"])
@auth_required
def product_tags(user, pid):
    conn = get_connection()
    # 检查产品所有权
    existing = conn.execute("SELECT created_by FROM products WHERE id = ?", (pid,)).fetchone()
    if not existing:
        conn.close()
        return jsonify({"detail": "产品不存在"}), 404
    if not check_ownership(user, dict(existing)):
        conn.close()
        return jsonify({"detail": "无权操作此产品"}), 403

    if request.method == "GET":
        rows = conn.execute("SELECT tag FROM product_tags WHERE product_id = ?", (pid,)).fetchall()
        conn.close()
        return jsonify([r["tag"] for r in rows])
    else:
        data = get_json_body()
        tags = data.get("tags", [])
        conn.execute("DELETE FROM product_tags WHERE product_id = ?", (pid,))
        for t in tags:
            if t.strip():
                conn.execute("INSERT INTO product_tags (product_id, tag) VALUES (?, ?)", (pid, t.strip()))
        conn.commit()
        conn.close()
        return jsonify({"message": "标签已更新", "tags": tags})


@app.route("/api/products/tags/all")
@auth_required
def all_tags(user):
    conn = get_connection()
    own_filter, own_params = ownership_filter(user, table_alias="p")
    own_clause = own_filter.replace(" AND ", "", 1) if own_filter else "1=1"
    rows = conn.execute(
        f"SELECT DISTINCT t.tag FROM product_tags t JOIN products p ON t.product_id = p.id WHERE p.deleted_at IS NULL AND {own_clause} ORDER BY t.tag",
        own_params
    ).fetchall()
    conn.close()
    return jsonify([r["tag"] for r in rows])


# ============= 供应商评分 =============
@app.route("/api/suppliers/<int:sid>/score", methods=["PUT"])
@auth_required
def supplier_score(user, sid):
    data = get_json_body()
    score = int(data.get("score", 0))
    if score < 0 or score > 5:
        return jsonify({"detail": "评分须在 0-5 之间"}), 400
    conn = get_connection()
    conn.execute("UPDATE suppliers SET score = ?, score_remark = ? WHERE id = ?",
                 (score, data.get("remark", ""), sid))
    conn.commit()
    row = conn.execute("SELECT * FROM suppliers WHERE id = ?", (sid,)).fetchone()
    conn.close()
    if not row:
        return jsonify({"detail": "供应商不存在"}), 404
    return jsonify(dict(row))


# ============= 阶段耗时分析 =============
@app.route("/api/dashboard/stage_duration")
@auth_required
def stage_duration(user):
    """计算每个阶段从进入到完成平均耗时"""
    conn = get_connection()
    result = []
    for stg in STAGES:
        rows = conn.execute("""
            SELECT strftime('%s', MIN(h1.created_at)) as enter_time,
                   strftime('%s', MIN(h2.created_at)) as done_time
            FROM stage_history h1
            JOIN products p ON h1.product_id = p.id AND p.deleted_at IS NULL
            LEFT JOIN stage_history h2 ON h1.product_id = h2.product_id
                AND h2.stage = h1.stage AND h2.status = 'completed'
            WHERE h1.stage = ? AND h1.status = 'in_progress'
            GROUP BY h1.product_id
        """, (stg["key"],)).fetchall()
        durations = []
        for r in rows:
            if r["enter_time"] and r["done_time"]:
                try:
                    dur = int(r["done_time"]) - int(r["enter_time"])
                    if 0 < dur < 86400 * 365:
                        durations.append(dur)
                except (ValueError, TypeError):
                    pass
        avg_h = round(sum(durations) / len(durations) / 3600, 1) if durations else 0
        result.append({
            "stage_key": stg["key"],
            "stage_label": stg["label"],
            "count": len(durations),
            "avg_hours": avg_h,
            "avg_days": round(avg_h / 24, 1) if avg_h else 0,
        })
    conn.close()
    return jsonify(result)


# ============= 产品周期报表 =============
@app.route("/api/dashboard/cycle_report")
@auth_required
def cycle_report(user):
    conn = get_connection()
    rows = conn.execute("""
        SELECT p.id, p.sku, p.name, p.priority, p.owner_name, p.created_at,
               p.selection_date, p.supplier_assignment_date, p.sample_time_date,
               p.supplier_quote_date, p.platform_review_date, p.first_order_date, p.archived
        FROM products p WHERE p.deleted_at IS NULL AND p.archived = 1
        ORDER BY p.updated_at DESC LIMIT 500
    """).fetchall()
    items = []
    for r in rows:
        d = dict(r)
        stages = [("selection", "selection_date"), ("supplier_assignment", "supplier_assignment_date"),
                  ("sample_time", "sample_time_date"), ("supplier_quote", "supplier_quote_date"),
                  ("platform_review", "platform_review_date")]
        total_hours = 0
        milestones = []
        for sk, df in stages:
            milestones.append({
                "stage": get_stage_label(sk),
                "date": d.get(df, "")[:10] if d.get(df) else "",
            })
        if d.get("created_at") and d.get("first_order_date"):
            try:
                t1 = datetime.strptime(d["created_at"][:19], "%Y-%m-%d %H:%M:%S")
                t2 = datetime.strptime(d["first_order_date"][:19], "%Y-%m-%d %H:%M:%S")
                total_hours = round((t2 - t1).total_seconds() / 3600, 1)
            except:
                pass
        d["milestones"] = milestones
        d["total_days"] = round(total_hours / 24, 1) if total_hours else None
        items.append(d)
    conn.close()
    return jsonify(items)


# ============= 负责人工作量 =============
@app.route("/api/dashboard/owner_workload")
@auth_required
def owner_workload(user):
    conn = get_connection()
    rows = conn.execute("""
        SELECT owner_name, current_stage, stage_status, COUNT(*) as cnt
        FROM products WHERE owner_name IS NOT NULL AND owner_name != ''
          AND archived = 0 AND deleted_at IS NULL
        GROUP BY owner_name, current_stage, stage_status
        ORDER BY owner_name, cnt DESC
    """).fetchall()
    owners = {}
    for r in rows:
        name = r["owner_name"]
        if name not in owners:
            owners[name] = {"owner_name": name, "total": 0, "stages": {}}
        owners[name]["total"] += r["cnt"]
        owners[name]["stages"][f"{r['current_stage']}:{r['stage_status']}"] = r["cnt"]
    conn.close()
    return jsonify(sorted(owners.values(), key=lambda x: x["total"], reverse=True))


# ============= 数据库备份 =============
@app.route("/api/backup", methods=["POST"])
@auth_required
def backup_db(user):
    if user.get("role") != "admin":
        return jsonify({"detail": "需要管理员权限"}), 403
    import shutil
    backup_dir = os.path.join(os.path.dirname(__file__), "backups")
    os.makedirs(backup_dir, exist_ok=True)
    backup_name = f"temu_erp_{datetime.now().strftime('%Y%m%d_%H%M%S')}.db"
    backup_path = os.path.join(backup_dir, backup_name)
    shutil.copy2(os.path.join(os.path.dirname(__file__), "temu_erp.db"), backup_path)
    # 保留最近30个备份
    files = sorted(os.listdir(backup_dir), reverse=True)
    for f in files[30:]:
        os.remove(os.path.join(backup_dir, f))
    return jsonify({"message": f"备份完成: {backup_name}", "size": os.path.getsize(backup_path)})


@app.route("/api/backup/list")
@auth_required
@admin_required
def backup_list(user):
    backup_dir = os.path.join(os.path.dirname(__file__), "backups")
    if not os.path.exists(backup_dir):
        return jsonify([])
    files = sorted(os.listdir(backup_dir), reverse=True)
    result = []
    for f in files:
        path = os.path.join(backup_dir, f)
        result.append({"name": f, "size": os.path.getsize(path),
                       "date": datetime.fromtimestamp(os.path.getmtime(path)).strftime("%Y-%m-%d %H:%M:%S")})
    return jsonify(result)


# ============= 公告栏 =============
@app.route("/api/announcements", methods=["GET"])
@auth_required
def list_announcements(user):
    """获取当前有效公告列表（所有人可见）"""
    conn = get_connection()
    rows = conn.execute(
        """SELECT a.id, a.title, a.content, a.is_active, a.created_at, a.updated_at,
                  u.username, u.display_name as creator_name
           FROM announcements a
           LEFT JOIN users u ON a.created_by = u.id
           WHERE a.is_active = 1
           ORDER BY a.updated_at DESC LIMIT 10"""
    ).fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])


@app.route("/api/announcements/all", methods=["GET"])
@auth_required
@admin_required
def list_all_announcements(user):
    """管理员查看全部公告（含已停用）"""
    conn = get_connection()
    rows = conn.execute(
        """SELECT a.id, a.title, a.content, a.is_active, a.created_at, a.updated_at,
                  u.username, u.display_name as creator_name
           FROM announcements a
           LEFT JOIN users u ON a.created_by = u.id
           ORDER BY a.updated_at DESC"""
    ).fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])


@app.route("/api/announcements", methods=["POST"])
@auth_required
@admin_required
def create_announcement(user):
    """管理员发布公告"""
    data = get_json_body()
    title = (data.get("title") or "").strip()
    content = (data.get("content") or "").strip()
    if not content:
        return jsonify({"detail": "公告内容不能为空"}), 400
    if len(title) > 100:
        return jsonify({"detail": "标题不能超过100字"}), 400
    if len(content) > 500:
        return jsonify({"detail": "公告内容不能超过500字"}), 400

    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn = get_connection()
    cursor = conn.execute(
        "INSERT INTO announcements (title, content, is_active, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
        (title, content, 1, user["user_id"], now, now)
    )
    aid = cursor.lastrowid
    row = conn.execute(
        """SELECT a.id, a.title, a.content, a.is_active, a.created_at, a.updated_at,
                  u.username, u.display_name as creator_name
           FROM announcements a
           LEFT JOIN users u ON a.created_by = u.id
           WHERE a.id = ?""", (aid,)
    ).fetchone()
    conn.commit()
    conn.close()
    return jsonify({"message": "公告发布成功", "announcement": dict(row)}), 201


@app.route("/api/announcements/<int:aid>", methods=["PUT"])
@auth_required
@admin_required
def update_announcement(user, aid):
    """管理员编辑或启停公告"""
    data = get_json_body()
    title = (data.get("title") or "").strip()
    content = (data.get("content") or "").strip()
    is_active = data.get("is_active")

    if not content:
        return jsonify({"detail": "公告内容不能为空"}), 400
    if len(title) > 100:
        return jsonify({"detail": "标题不能超过100字"}), 400
    if len(content) > 500:
        return jsonify({"detail": "公告内容不能超过500字"}), 400

    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn = get_connection()
    existing = conn.execute("SELECT id FROM announcements WHERE id = ?", (aid,)).fetchone()
    if not existing:
        conn.close()
        return jsonify({"detail": "公告不存在"}), 404

    conn.execute(
        "UPDATE announcements SET title = ?, content = ?, is_active = ?, updated_at = ? WHERE id = ?",
        (title, content, 1 if is_active else 0, now, aid)
    )
    row = conn.execute(
        """SELECT a.id, a.title, a.content, a.is_active, a.created_at, a.updated_at,
                  u.username, u.display_name as creator_name
           FROM announcements a
           LEFT JOIN users u ON a.created_by = u.id
           WHERE a.id = ?""", (aid,)
    ).fetchone()
    conn.commit()
    conn.close()
    return jsonify({"message": "公告更新成功", "announcement": dict(row)})


@app.route("/api/announcements/<int:aid>", methods=["DELETE"])
@auth_required
@admin_required
def delete_announcement(user, aid):
    """管理员删除公告"""
    conn = get_connection()
    existing = conn.execute("SELECT id FROM announcements WHERE id = ?", (aid,)).fetchone()
    if not existing:
        conn.close()
        return jsonify({"detail": "公告不存在"}), 404
    conn.execute("DELETE FROM announcements WHERE id = ?", (aid,))
    conn.commit()
    conn.close()
    return jsonify({"message": "公告已删除"})


# ============= 启动 =============
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8001, debug=False)
