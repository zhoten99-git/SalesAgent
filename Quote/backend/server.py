"""
辛孚营销Agent - 后端 API 服务
Flask + SQLite，提供 RESTful API + 用户认证
端口: 3001
"""
import json
import uuid
import os
import io
import hmac
import hashlib
import base64
import time
import secrets
from functools import wraps
from datetime import datetime
from flask import Flask, request, jsonify, send_file, send_from_directory
from flask_cors import CORS
from openpyxl import Workbook, load_workbook
from database import get_db, init_db, row_to_dict, rows_to_list, now_iso, hash_password, verify_password

app = Flask(__name__)
CORS(app)

# ==================== Token 密钥 ====================
SECRET_KEY = secrets.token_hex(32)
API_KEY = 'sac_api_key_' + secrets.token_hex(8)  # 财务模块推送数据用
print(f'🔑 API Key: {API_KEY}')


def create_token(user_id, role):
    """生成认证 token（24小时有效）"""
    payload = json.dumps({'id': user_id, 'role': role, 'exp': time.time() + 86400})
    sig = hmac.new(SECRET_KEY.encode(), payload.encode(), hashlib.sha256).hexdigest()
    return base64.urlsafe_b64encode(f'{payload}${sig}'.encode()).decode()


def verify_token(token):
    """验证 token，返回用户信息或 None"""
    try:
        decoded = base64.urlsafe_b64decode(token.encode()).decode()
        payload, sig = decoded.rsplit('$', 1)
        expected = hmac.new(SECRET_KEY.encode(), payload.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return None
        data = json.loads(payload)
        if data['exp'] < time.time():
            return None
        return data
    except Exception:
        return None


# ==================== 权限中间件 ====================
def require_auth(f):
    """验证登录状态，注入 request.current_user（支持 Header 和 query 参数）"""
    @wraps(f)
    def decorated(*args, **kwargs):
        token = request.headers.get('Authorization', '').replace('Bearer ', '')
        # 文件下载等场景无法设置 Header，支持 ?token= 参数
        if not token:
            token = request.args.get('token', '')
        user = verify_token(token)
        if not user:
            return jsonify({'error': '未登录或登录已过期'}), 401
        request.current_user = user
        return f(*args, **kwargs)
    return decorated


def require_role(*roles):
    """验证角色权限（需配合 @require_auth 使用）"""
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            if not hasattr(request, 'current_user'):
                return jsonify({'error': '未登录'}), 401
            if request.current_user['role'] not in roles:
                return jsonify({'error': '权限不足，当前角色：' + request.current_user['role']}), 403
            return f(*args, **kwargs)
        return decorated
    return decorator


# ==================== 启动时初始化数据库 ====================
init_db()


# ==================== 用户认证 API ====================
@app.route('/api/auth/login', methods=['POST'])
def login():
    data = request.json
    username = data.get('username', '').strip()
    password = data.get('password', '')
    if not username or not password:
        return jsonify({'ok': False, 'error': '请输入用户名和密码'}), 400

    conn = get_db()
    row = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    conn.close()
    if not row:
        return jsonify({'ok': False, 'error': '用户名或密码错误'}), 401

    user = row_to_dict(row)
    if not verify_password(password, user['password_hash']):
        return jsonify({'ok': False, 'error': '用户名或密码错误'}), 401

    token = create_token(user['id'], user['role'])
    return jsonify({
        'ok': True,
        'token': token,
        'user': {
            'id': user['id'],
            'username': user['username'],
            'role': user['role'],
            'displayName': user['display_name']
        }
    })


@app.route('/api/auth/me', methods=['GET'])
@require_auth
def me():
    conn = get_db()
    row = conn.execute("SELECT * FROM users WHERE id=?", (request.current_user['id'],)).fetchone()
    conn.close()
    if not row:
        return jsonify({'ok': False, 'error': '用户不存在'}), 404
    user = row_to_dict(row)
    return jsonify({
        'ok': True,
        'user': {
            'id': user['id'],
            'username': user['username'],
            'role': user['role'],
            'displayName': user['display_name']
        }
    })


@app.route('/api/users', methods=['GET'])
@require_auth
@require_role('admin')
def list_users():
    conn = get_db()
    rows = conn.execute("SELECT id, username, role, display_name, created_at FROM users ORDER BY created_at").fetchall()
    conn.close()
    return jsonify(rows_to_list(rows))


@app.route('/api/users', methods=['POST'])
@require_auth
@require_role('admin')
def create_user():
    data = request.json
    username = data.get('username', '').strip()
    password = data.get('password', '')
    role = data.get('role', 'sales')
    display_name = data.get('displayName', username)
    if not username or not password:
        return jsonify({'ok': False, 'error': '用户名和密码不能为空'}), 400
    if role not in ('admin', 'manager', 'sales'):
        return jsonify({'ok': False, 'error': '无效角色'}), 400

    uid = 'user_' + uuid.uuid4().hex[:8]
    conn = get_db()
    existing = conn.execute("SELECT id FROM users WHERE username=?", (username,)).fetchone()
    if existing:
        conn.close()
        return jsonify({'ok': False, 'error': '用户名已存在'}), 409

    conn.execute(
        "INSERT INTO users (id, username, password_hash, role, display_name, created_at) VALUES (?,?,?,?,?,?)",
        (uid, username, hash_password(password), role, display_name, now_iso())
    )
    conn.commit()
    conn.close()
    return jsonify({'ok': True, 'id': uid}), 201


@app.route('/api/users/<uid>', methods=['DELETE'])
@require_auth
@require_role('admin')
def delete_user(uid):
    conn = get_db()
    conn.execute("DELETE FROM users WHERE id=? AND id!='user_admin'", (uid,))
    conn.commit()
    conn.close()
    return jsonify({'ok': True})


# ==================== 产品 API ====================
@app.route('/api/products', methods=['GET'])
@require_auth
def get_products():
    conn = get_db()
    rows = conn.execute("SELECT * FROM products ORDER BY created_at DESC").fetchall()
    products = rows_to_list(rows)
    # 解析 JSON 字段
    for p in products:
        p['tieredPricing'] = json.loads(p.pop('tiered_pricing', '[]'))
        p['historicalPrices'] = json.loads(p.pop('historical_prices', '[]'))
        p['subCategory'] = p.pop('sub_category', '')
        p['discountMin'] = p.pop('discount_min', 80)
        p['discountMax'] = p.pop('discount_max', 100)
        p['approvalThreshold'] = p.pop('approval_threshold', 85)
        p['implementationDays'] = p.pop('implementation_days', 0)
        p['standardPrice'] = p.pop('standard_price', 0)
        p['costPrice'] = p.pop('cost_price', 0)
        p['taxRate'] = p.pop('tax_rate', 0.13)
        p['createdAt'] = p.pop('created_at', '')
        p['updatedAt'] = p.pop('updated_at', '')
    conn.close()
    return jsonify(products)


@app.route('/api/products', methods=['POST'])
@require_auth
@require_role('admin')
def create_product():
    data = request.json
    product_id = data.get('id') or ('p_' + uuid.uuid4().hex[:12])
    now = now_iso()
    conn = get_db()
    conn.execute('''
        INSERT OR REPLACE INTO products
        (id, name, category, sub_category, unit, tax_rate, cost_price, standard_price,
         discount_min, discount_max, approval_threshold, implementation_days,
         tiered_pricing, historical_prices, created_at, updated_at)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
    ''', (
        product_id,
        data.get('name', ''),
        data.get('category', ''),
        data.get('subCategory', ''),
        data.get('unit', ''),
        data.get('taxRate', 0.13),
        data.get('costPrice', 0),
        data.get('standardPrice', 0),
        data.get('discountMin', 80),
        data.get('discountMax', 100),
        data.get('approvalThreshold', 85),
        data.get('implementationDays', 0),
        json.dumps(data.get('tieredPricing', [])),
        json.dumps(data.get('historicalPrices', [])),
        data.get('createdAt', now),
        now
    ))
    conn.commit()
    conn.close()
    return jsonify({'ok': True, 'id': product_id}), 201


@app.route('/api/products/<product_id>', methods=['PUT'])
@require_auth
@require_role('admin')
def update_product(product_id):
    data = request.json
    now = now_iso()
    conn = get_db()
    conn.execute('''
        UPDATE products SET name=?, category=?, sub_category=?, unit=?, tax_rate=?,
        cost_price=?, standard_price=?, discount_min=?, discount_max=?,
        approval_threshold=?, implementation_days=?, tiered_pricing=?,
        historical_prices=?, updated_at=?
        WHERE id=?
    ''', (
        data.get('name', ''),
        data.get('category', ''),
        data.get('subCategory', ''),
        data.get('unit', ''),
        data.get('taxRate', 0.13),
        data.get('costPrice', 0),
        data.get('standardPrice', 0),
        data.get('discountMin', 80),
        data.get('discountMax', 100),
        data.get('approvalThreshold', 85),
        data.get('implementationDays', 0),
        json.dumps(data.get('tieredPricing', [])),
        json.dumps(data.get('historicalPrices', [])),
        now,
        product_id
    ))
    conn.commit()
    affected = conn.total_changes
    conn.close()
    return jsonify({'ok': True, 'updated': affected > 0})


@app.route('/api/products/<product_id>', methods=['DELETE'])
@require_auth
@require_role('admin')
def delete_product(product_id):
    conn = get_db()
    conn.execute("DELETE FROM products WHERE id=?", (product_id,))
    conn.commit()
    conn.close()
    return jsonify({'ok': True})


# ==================== 产品 Excel 导入/导出 ====================
PRODUCT_TEMPLATE_HEADERS = [
    '产品名称', '分类', '子类', '单位', '成本价(元)', '标准报价(元)',
    '税率(0.06或0.13)', '最低折扣(%)', '最高折扣(%)', '审批阈值(%)', '实施周期(天)'
]
PRODUCT_CATEGORIES = ['软件产品', '硬件产品', '服务', '人员差旅']


@app.route('/api/products/template', methods=['GET'])
@require_auth
@require_role('admin')
def download_template():
    """下载产品导入 Excel 模板"""
    wb = Workbook()
    ws = wb.active
    ws.title = '产品导入模板'

    # 表头样式
    from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
    header_font = Font(name='微软雅黑', bold=True, size=11, color='FFFFFF')
    header_fill = PatternFill(start_color='3853E2', end_color='3853E2', fill_type='solid')
    header_alignment = Alignment(horizontal='center', vertical='center', wrap_text=True)
    thin_border = Border(
        left=Side(style='thin', color='D1D5DB'),
        right=Side(style='thin', color='D1D5DB'),
        top=Side(style='thin', color='D1D5DB'),
        bottom=Side(style='thin', color='D1D5DB'),
    )
    data_font = Font(name='微软雅黑', size=10)

    # 写入表头
    for col, header in enumerate(PRODUCT_TEMPLATE_HEADERS, 1):
        cell = ws.cell(row=1, column=col, value=header)
        cell.font = header_font
        cell.fill = header_fill
        cell.alignment = header_alignment
        cell.border = thin_border

    # 示例数据
    examples = [
        ['拉曼分析仪主机', '硬件产品', '拉曼', '台', 300000, 500000, 0.13, 80, 100, 85, 30],
        ['建模服务', '服务', '服务', '股', 20000, 30000, 0.06, 70, 100, 75, 5],
        ['数据分析软件', '软件产品', '自有软件', '套', 50000, 100000, 0.13, 70, 100, 75, 0],
    ]
    for row_idx, example in enumerate(examples, 2):
        for col_idx, value in enumerate(example, 1):
            cell = ws.cell(row=row_idx, column=col_idx, value=value)
            cell.font = data_font
            cell.border = thin_border
            if col_idx in (5, 6):
                cell.number_format = '#,##0'
            elif col_idx == 7:
                cell.number_format = '0.00'

    # 添加说明 sheet
    ws2 = wb.create_sheet('填写说明')
    notes = [
        ['字段', '说明', '可选值/示例'],
        ['产品名称', '必填，产品中文名称', '如：拉曼分析仪主机'],
        ['分类', '必填，产品大类', '软件产品 / 硬件产品 / 服务 / 人员差旅'],
        ['子类', '选填，产品子分类', '如：拉曼、中红外、自有软件、外采软件'],
        ['单位', '选填，计量单位', '台、套、股、米、年、次、项、人天'],
        ['成本价(元)', '必填，不含税成本（元）', '如：300000'],
        ['标准报价(元)', '必填，不含税标准报价（元）', '如：500000'],
        ['税率', '必填', '0.06（6%）或 0.13（13%）'],
        ['最低折扣(%)', '选填，默认80', '80'],
        ['最高折扣(%)', '选填，默认100', '100'],
        ['审批阈值(%)', '选填，默认85', '低于该折扣需审批'],
        ['实施周期(天)', '选填，默认0', '如：30'],
    ]
    for row_idx, note in enumerate(notes, 1):
        for col_idx, value in enumerate(note, 1):
            cell = ws2.cell(row=row_idx, column=col_idx, value=value)
            if row_idx == 1:
                cell.font = Font(name='微软雅黑', bold=True, size=11, color='FFFFFF')
                cell.fill = PatternFill(start_color='6B7280', end_color='6B7280', fill_type='solid')
            else:
                cell.font = Font(name='微软雅黑', size=10)
            cell.border = thin_border
            cell.alignment = Alignment(vertical='center', wrap_text=True)
    ws2.column_dimensions['A'].width = 16
    ws2.column_dimensions['B'].width = 36
    ws2.column_dimensions['C'].width = 36

    # 列宽
    col_widths = [22, 12, 12, 8, 14, 14, 14, 14, 14, 14, 14]
    for i, w in enumerate(col_widths, 1):
        ws.column_dimensions[chr(64 + i)].width = w

    # 数据验证
    from openpyxl.worksheet.datavalidation import DataValidation
    dv_cat = DataValidation(type='list', formula1='"软件产品,硬件产品,服务,人员差旅"', allow_blank=True)
    dv_cat.error = '建议从列表中选择，也可手动输入新分类'
    dv_cat.errorTitle = '分类提示'
    dv_cat.showErrorMessage = False  # 允许输入自定义值
    ws.add_data_validation(dv_cat)
    dv_cat.add(f'B2:B1000')

    dv_tax = DataValidation(type='list', formula1='"0.06,0.13"', allow_blank=True)
    dv_tax.error = '税率只能填 0.06 或 0.13'
    ws.add_data_validation(dv_tax)
    dv_tax.add(f'G2:G1000')

    # 保存到内存
    output = io.BytesIO()
    wb.save(output)
    output.seek(0)

    return send_file(
        output,
        mimetype='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
        as_attachment=True,
        download_name='产品导入模板.xlsx'
    )


@app.route('/api/products/import-excel', methods=['POST'])
@require_auth
@require_role('admin')
def import_excel():
    """批量导入 Excel 产品数据"""
    if 'file' not in request.files:
        return jsonify({'ok': False, 'error': '请上传 Excel 文件'}), 400

    file = request.files['file']
    if not file.filename.endswith(('.xlsx', '.xls')):
        return jsonify({'ok': False, 'error': '仅支持 .xlsx 或 .xls 格式'}), 400

    try:
        wb = load_workbook(file, data_only=True)
        ws = wb.active
    except Exception as e:
        return jsonify({'ok': False, 'error': f'Excel 文件解析失败: {str(e)}'}), 400

    rows = list(ws.iter_rows(min_row=2, values_only=True))  # 跳过表头
    if not rows:
        return jsonify({'ok': False, 'error': '文件中没有数据行'}), 400

    conn = get_db()
    now = now_iso()
    imported = 0
    errors = []

    for row_idx, row in enumerate(rows, 2):
        # 跳过完全空行
        if not row or all(v is None for v in row):
            continue

        name = str(row[0] or '').strip()
        if not name:
            errors.append(f'第{row_idx}行: 产品名称为空，跳过')
            continue

        category = str(row[1] or '').strip()
        if not category:
            errors.append(f'第{row_idx}行 "{name}": 分类为空，已设为"服务"')
            category = '服务'
        elif category not in PRODUCT_CATEGORIES:
            # 新分类自动接受，仅提示
            errors.append(f'第{row_idx}行 "{name}": 新分类"{category}"已自动添加')

        sub_category = str(row[2] or '').strip()
        unit = str(row[3] or '').strip()
        cost_price = float(row[4] or 0)
        standard_price = float(row[5] or 0)
        tax_rate = float(row[6] or 0.13)
        discount_min = float(row[7] or 80)
        discount_max = float(row[8] or 100)
        approval_threshold = float(row[9] or 85)
        impl_days = int(row[10] or 0)

        if tax_rate not in (0.06, 0.13):
            errors.append(f'第{row_idx}行 "{name}": 税率应为 0.06 或 0.13，已修正为 0.13')
            tax_rate = 0.13

        pid = 'p_' + uuid.uuid4().hex[:10]
        conn.execute('''
            INSERT OR REPLACE INTO products
            (id, name, category, sub_category, unit, tax_rate, cost_price, standard_price,
             discount_min, discount_max, approval_threshold, implementation_days,
             tiered_pricing, historical_prices, created_at, updated_at)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        ''', (pid, name, category, sub_category, unit, tax_rate, cost_price, standard_price,
              discount_min, discount_max, approval_threshold, impl_days,
              '[]', '[]', now, now))
        imported += 1

    conn.commit()
    conn.close()

    return jsonify({
        'ok': True,
        'imported': imported,
        'errors': errors[:20]  # 最多返回20条错误
    })


# ==================== 项目 API ====================
@app.route('/api/projects', methods=['GET'])
@require_auth
def get_projects():
    conn = get_db()
    user_role = request.current_user['role']
    user_id = request.current_user['id']
    if user_role in ('admin', 'manager'):
        rows = conn.execute("SELECT * FROM projects ORDER BY created_at DESC").fetchall()
    else:
        rows = conn.execute("SELECT * FROM projects WHERE created_by=? ORDER BY created_at DESC", (user_id,)).fetchall()
    projects = rows_to_list(rows)
    for p in projects:
        p['customerName'] = p.pop('customer_name', '')
        p['customerType'] = p.pop('customer_type', '')
        p['expectedClose'] = p.pop('expected_close', '')
        p['baseQuote'] = p.pop('base_quote', 0)
        p['adjustedQuote'] = p.pop('adjusted_quote', 0)
        p['profitMargin'] = json.loads(p.pop('profit_margin', '{}'))
        p['products'] = json.loads(p.pop('products', '[]'))
        p['personnel'] = json.loads(p.pop('personnel', '[]'))
        p['travel'] = json.loads(p.pop('travel', '{}'))
        p['costs'] = json.loads(p.pop('costs', '{}'))
        p['snapshot'] = json.loads(p.pop('snapshot', '{}'))
        p['createdAt'] = p.pop('created_at', '')
        p['notes'] = p.pop('notes', '')
        p['createdBy'] = p.pop('created_by', '')
        p['approvalStatus'] = p.pop('approval_status', 'none')
    conn.close()
    return jsonify(projects)


@app.route('/api/projects', methods=['POST'])
@require_auth
def create_project():
    data = request.json
    project_id = data.get('id') or ('pj_' + uuid.uuid4().hex[:12])
    now = now_iso()
    conn = get_db()
    conn.execute('''
        INSERT OR REPLACE INTO projects
        (id, name, customer_name, customer_type, region, salesperson,
         expected_close, status, notes, products, personnel, travel,
         base_quote, adjusted_quote, costs, profit_margin, snapshot, created_at, created_by)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
    ''', (
        project_id,
        data.get('name', ''),
        data.get('customerName', ''),
        data.get('customerType', ''),
        data.get('region', ''),
        data.get('salesperson', ''),
        data.get('expectedClose', ''),
        data.get('status', '意向'),
        data.get('notes', ''),
        json.dumps(data.get('products', [])),
        json.dumps(data.get('personnel', [])),
        json.dumps(data.get('travel', {})),
        data.get('baseQuote', 0),
        data.get('adjustedQuote', 0),
        json.dumps(data.get('costs', {})),
        json.dumps(data.get('profitMargin', {})),
        json.dumps(data.get('snapshot', {})),
        data.get('createdAt', now),
        request.current_user['id']
    ))
    conn.commit()
    conn.close()
    return jsonify({'ok': True, 'id': project_id}), 201


@app.route('/api/projects/<project_id>', methods=['PUT'])
@require_auth
def update_project(project_id):
    data = request.json
    conn = get_db()
    conn.execute('''
        UPDATE projects SET name=?, customer_name=?, customer_type=?, region=?,
        salesperson=?, expected_close=?, status=?, notes=?,
        products=?, personnel=?, travel=?, base_quote=?, adjusted_quote=?,
        costs=?, profit_margin=?, snapshot=?
        WHERE id=?
    ''', (
        data.get('name', ''),
        data.get('customerName', ''),
        data.get('customerType', ''),
        data.get('region', ''),
        data.get('salesperson', ''),
        data.get('expectedClose', ''),
        data.get('status', ''),
        data.get('notes', ''),
        json.dumps(data.get('products', [])),
        json.dumps(data.get('personnel', [])),
        json.dumps(data.get('travel', {})),
        data.get('baseQuote', 0),
        data.get('adjustedQuote', 0),
        json.dumps(data.get('costs', {})),
        json.dumps(data.get('profitMargin', {})),
        json.dumps(data.get('snapshot', {})),
        project_id
    ))
    conn.commit()
    conn.close()
    return jsonify({'ok': True})


@app.route('/api/projects/<project_id>', methods=['DELETE'])
@require_auth
def delete_project(project_id):
    conn = get_db()
    user_role = request.current_user['role']
    user_id = request.current_user['id']
    if user_role in ('admin', 'manager'):
        conn.execute("DELETE FROM projects WHERE id=?", (project_id,))
    else:
        conn.execute("DELETE FROM projects WHERE id=? AND created_by=?", (project_id, user_id))
    conn.commit()
    conn.close()
    return jsonify({'ok': True})


# ==================== 人员配置 API ====================
@app.route('/api/personnel', methods=['GET'])
@require_auth
def get_personnel():
    conn = get_db()
    rows = conn.execute("SELECT * FROM personnel").fetchall()
    result = rows_to_list(rows)
    for r in result:
        r['dailyRate'] = r.pop('daily_rate', 1000)
    conn.close()
    return jsonify(result)


@app.route('/api/personnel', methods=['POST'])
@require_auth
@require_role('admin')
def create_personnel():
    data = request.json
    pid = data.get('id') or ('per_' + uuid.uuid4().hex[:8])
    conn = get_db()
    conn.execute("INSERT OR REPLACE INTO personnel (id, type, daily_rate) VALUES (?,?,?)",
                 (pid, data.get('type', ''), data.get('dailyRate', 1000)))
    conn.commit()
    conn.close()
    return jsonify({'ok': True, 'id': pid}), 201


@app.route('/api/personnel/<pid>', methods=['PUT'])
@require_auth
@require_role('admin')
def update_personnel(pid):
    data = request.json
    conn = get_db()
    conn.execute("UPDATE personnel SET type=?, daily_rate=? WHERE id=?",
                 (data.get('type', ''), data.get('dailyRate', 1000), pid))
    conn.commit()
    conn.close()
    return jsonify({'ok': True})


@app.route('/api/personnel/<pid>', methods=['DELETE'])
@require_auth
@require_role('admin')
def delete_personnel(pid):
    conn = get_db()
    conn.execute("DELETE FROM personnel WHERE id=?", (pid,))
    conn.commit()
    conn.close()
    return jsonify({'ok': True})


# ==================== 差旅配置 API ====================
@app.route('/api/travel-config', methods=['GET'])
@require_auth
def get_travel_config():
    conn = get_db()
    row = conn.execute("SELECT * FROM travel_config WHERE id=1").fetchone()
    if row is None:
        conn.close()
        return jsonify({'hotelRate': 200, 'roundTripRate': 1500})
    d = row_to_dict(row)
    d['hotelRate'] = d.pop('hotel_rate', 200)
    d['roundTripRate'] = d.pop('round_trip_rate', 1500)
    conn.close()
    return jsonify(d)


@app.route('/api/travel-config', methods=['PUT'])
@require_auth
@require_role('admin')
def update_travel_config():
    data = request.json
    conn = get_db()
    conn.execute("INSERT OR REPLACE INTO travel_config (id, hotel_rate, round_trip_rate) VALUES (1,?,?)",
                 (data.get('hotelRate', 200), data.get('roundTripRate', 1500)))
    conn.commit()
    conn.close()
    return jsonify({'ok': True})


# ==================== 规则 API ====================
@app.route('/api/rules', methods=['GET'])
@require_auth
def get_rules():
    conn = get_db()
    rows = conn.execute("SELECT * FROM rules").fetchall()
    result = rows_to_list(rows)
    for r in result:
        r['targetProductId'] = r.pop('target_product_id', '')
        r['sourceParam'] = r.pop('source_param', '')
        r['roundMethod'] = r.pop('round_method', 'ceil')
    conn.close()
    return jsonify(result)


@app.route('/api/rules', methods=['POST'])
@require_auth
@require_role('admin')
def create_rule():
    data = request.json
    rid = data.get('id') or ('r_' + uuid.uuid4().hex[:8])
    conn = get_db()
    conn.execute('''INSERT OR REPLACE INTO rules (id, name, target_product_id, source_param, ratio, round_method)
                    VALUES (?,?,?,?,?,?)''',
                 (rid, data.get('name', ''), data.get('targetProductId', ''),
                  data.get('sourceParam', ''), data.get('ratio', 0),
                  data.get('roundMethod', 'ceil')))
    conn.commit()
    conn.close()
    return jsonify({'ok': True, 'id': rid}), 201


@app.route('/api/rules/<rid>', methods=['PUT'])
@require_auth
@require_role('admin')
def update_rule(rid):
    data = request.json
    conn = get_db()
    conn.execute('''UPDATE rules SET name=?, target_product_id=?, source_param=?, ratio=?, round_method=?
                    WHERE id=?''',
                 (data.get('name', ''), data.get('targetProductId', ''),
                  data.get('sourceParam', ''), data.get('ratio', 0),
                  data.get('roundMethod', 'ceil'), rid))
    conn.commit()
    conn.close()
    return jsonify({'ok': True})


@app.route('/api/rules/<rid>', methods=['DELETE'])
@require_auth
@require_role('admin')
def delete_rule(rid):
    conn = get_db()
    conn.execute("DELETE FROM rules WHERE id=?", (rid,))
    conn.commit()
    conn.close()
    return jsonify({'ok': True})


# ==================== 设置 API ====================
@app.route('/api/settings', methods=['GET'])
@require_auth
def get_settings():
    conn = get_db()
    row = conn.execute("SELECT * FROM settings WHERE id=1").fetchone()
    if row is None:
        conn.close()
        return jsonify({'profitThreshold': 20})
    d = row_to_dict(row)
    d['profitThreshold'] = d.pop('profit_threshold', 20)
    conn.close()
    return jsonify(d)


@app.route('/api/settings', methods=['PUT'])
@require_auth
@require_role('admin')
def update_settings():
    data = request.json
    conn = get_db()
    conn.execute("INSERT OR REPLACE INTO settings (id, profit_threshold) VALUES (1,?)",
                 (data.get('profitThreshold', 20),))
    conn.commit()
    conn.close()
    return jsonify({'ok': True})


# ==================== 模板 API ====================
@app.route('/api/templates', methods=['GET'])
@require_auth
def get_templates():
    conn = get_db()
    rows = conn.execute("SELECT * FROM templates ORDER BY created_at DESC").fetchall()
    result = rows_to_list(rows)
    for r in result:
        r['products'] = json.loads(r.pop('products', '[]'))
        r['personnel'] = json.loads(r.pop('personnel', '[]'))
        r['travel'] = json.loads(r.pop('travel', '{}'))
        r['createdAt'] = r.pop('created_at', '')
    conn.close()
    return jsonify(result)


@app.route('/api/templates', methods=['POST'])
@require_auth
def create_template():
    data = request.json
    tid = data.get('id') or ('tpl_' + uuid.uuid4().hex[:8])
    now = now_iso()
    conn = get_db()
    conn.execute('''INSERT OR REPLACE INTO templates (id, name, products, personnel, travel, created_at)
                    VALUES (?,?,?,?,?,?)''',
                 (tid, data.get('name', ''),
                  json.dumps(data.get('products', [])),
                  json.dumps(data.get('personnel', [])),
                  json.dumps(data.get('travel', {})),
                  now))
    conn.commit()
    conn.close()
    return jsonify({'ok': True, 'id': tid}), 201


@app.route('/api/templates/<tid>', methods=['DELETE'])
@require_auth
def delete_template(tid):
    conn = get_db()
    conn.execute("DELETE FROM templates WHERE id=?", (tid,))
    conn.commit()
    conn.close()
    return jsonify({'ok': True})


# ==================== 客户偏好 API ====================
@app.route('/api/preferences', methods=['GET'])
@require_auth
def get_preferences():
    conn = get_db()
    rows = conn.execute("SELECT * FROM preferences ORDER BY updated_at DESC").fetchall()
    result = rows_to_list(rows)
    for r in result:
        r['customerName'] = r.pop('customer_name', '')
        r['preferredProducts'] = json.loads(r.pop('preferred_products', '[]'))
        r['updatedAt'] = r.pop('updated_at', '')
    conn.close()
    return jsonify(result)


@app.route('/api/preferences', methods=['POST'])
@require_auth
def save_preference():
    data = request.json
    pid = data.get('id') or ('pref_' + uuid.uuid4().hex[:8])
    now = now_iso()
    conn = get_db()
    conn.execute('''INSERT OR REPLACE INTO preferences (id, customer_name, preferred_products, notes, updated_at)
                    VALUES (?,?,?,?,?)''',
                 (pid, data.get('customerName', ''),
                  json.dumps(data.get('preferredProducts', [])),
                  data.get('notes', ''),
                  now))
    conn.commit()
    conn.close()
    return jsonify({'ok': True}), 201


@app.route('/api/preferences/<pid>', methods=['DELETE'])
@require_auth
def delete_preference(pid):
    conn = get_db()
    conn.execute("DELETE FROM preferences WHERE id=?", (pid,))
    conn.commit()
    conn.close()
    return jsonify({'ok': True})


# ==================== 备份 API ====================
@app.route('/api/backup/export', methods=['GET'])
@require_auth
def export_backup():
    conn = get_db()
    tables = ['products', 'projects', 'personnel', 'travel_config', 'rules', 'settings', 'templates', 'preferences']
    data = {'_meta': {'exportedAt': now_iso(), 'version': '3.0'}}
    for table in tables:
        rows = conn.execute(f"SELECT * FROM {table}").fetchall()
        data[table] = rows_to_list(rows)
    conn.close()
    return jsonify(data)


@app.route('/api/backup/import', methods=['POST'])
@require_auth
@require_role('admin')
def import_backup():
    data = request.json
    conn = get_db()
    count = 0
    table_map = {
        'products': ('id, name, category, sub_category, unit, tax_rate, cost_price, standard_price, discount_min, discount_max, approval_threshold, implementation_days, tiered_pricing, historical_prices, created_at, updated_at',
                      ['name', 'category', 'sub_category', 'unit', 'tax_rate', 'cost_price', 'standard_price', 'discount_min', 'discount_max', 'approval_threshold', 'implementation_days', 'tiered_pricing', 'historical_prices', 'created_at', 'updated_at']),
        'projects': ('id, name, customer_name, customer_type, region, salesperson, expected_close, status, notes, products, personnel, travel, base_quote, adjusted_quote, costs, profit_margin, snapshot, created_at',
                      ['name', 'customer_name', 'customer_type', 'region', 'salesperson', 'expected_close', 'status', 'notes', 'products', 'personnel', 'travel', 'base_quote', 'adjusted_quote', 'costs', 'profit_margin', 'snapshot', 'created_at']),
    }

    for table, (cols, camel_keys) in table_map.items():
        if table in data and isinstance(data[table], list):
            for row in data[table]:
                if not row.get('id'):
                    continue
                # Map camelCase to snake_case if needed
                values = []
                for k in camel_keys:
                    # Try both snake_case and camelCase
                    snake_k = k
                    camel_k = ''.join(
                        word.capitalize() if i > 0 else word
                        for i, word in enumerate(k.split('_'))
                    )
                    v = row.get(snake_k, row.get(camel_k, ''))
                    if isinstance(v, (list, dict)):
                        v = json.dumps(v)
                    values.append(v)
                placeholders = ','.join(['?'] * (len(values) + 1))
                conn.execute(
                    f"INSERT OR REPLACE INTO {table} (id, {', '.join(camel_keys)}) VALUES (?, {placeholders})",
                    [row['id']] + values
                )
                count += 1

    conn.commit()
    conn.close()
    return jsonify({'ok': True, 'imported': count})


# ==================== AI 智能解析（LLM） ====================
@app.route('/api/parse-chat', methods=['POST'])
@require_auth
def parse_chat():
    """
    LLM 驱动的对话解析端点。
    需要环境变量 ANTHROPIC_API_KEY，未配置时返回 503。
    请求体: { text, products, rules }
    返回: { matched, unmatched, personnel, clarifications }
    """
    api_key = os.environ.get('ANTHROPIC_API_KEY', '')
    if not api_key:
        return jsonify({'ok': False, 'error': '未配置 ANTHROPIC_API_KEY，请设置环境变量后重试'}), 503

    data = request.json
    if not data:
        return jsonify({'ok': False, 'error': '请求体为空'}), 400

    text = data.get('text', '').strip()
    products = data.get('products', [])
    rules = data.get('rules', [])

    if not text:
        return jsonify({'ok': False, 'error': '请输入方案描述'}), 400

    # 构建产品目录文本
    product_lines = []
    for p in products:
        name = p.get('name', '')
        cat = p.get('category', '')
        sub = p.get('subCategory', '')
        unit = p.get('unit', '')
        price = p.get('standardPrice', 0)
        pid = p.get('id', '')
        tiers = p.get('tieredPricing', [])
        tier_text = ''
        if tiers:
            tier_text = ' | 阶梯价:' + ', '.join(
                f"{t.get('min')}-{t.get('max')}{unit}={t.get('unitPrice')}元"
                for t in tiers
            )
        product_lines.append(
            f"- ID:{pid} | {name} | {cat}/{sub} | 单位:{unit} | "
            f"标准报价:{price}元{tier_text}"
        )

    rules_text = ''
    if rules:
        rules_text = '\n'.join(
            f"- {r.get('name')}: 参数\"{r.get('sourceParam')}\" → "
            f"{'ceil(参数值÷' + str(r.get('ratio')) + ')' if r.get('ratio', 0) > 0 else '参数值×' + str(abs(r.get('ratio', 0)))}"
            f" | 目标产品ID:{r.get('targetProductId', '任意')}"
            for r in rules
        )

    prompt = f"""你是一个销售报价AI助手。请解析用户的方案描述，匹配产品并提取数量。

## 产品目录
{chr(10).join(product_lines)}

## 数量规则
{rules_text or '无特殊规则'}

## 用户输入
{text}

## 任务
1. 从用户输入中识别需要的产品（精确匹配产品名，或模糊匹配关键词）
2. 确定每个产品的数量（注意单位匹配）
3. 如果有数量规则触发，应用规则计算
4. 提取人员配置信息（人数、实施天数）
5. 对不确定的匹配标注 confidence 并给出 clarification

## 返回 JSON（只返回 JSON，不要其他文字）
{{
  "matched": [
    {{"productId": "产品ID", "name": "产品名", "quantity": 数量, "unit": "单位", "confidence": 0.0-1.0, "reason": "匹配理由"}}
  ],
  "unmatched": [
    {{"text": "原始文本片段", "guess": "可能的产品名"}}
  ],
  "personnel": {{"people": 人数或null, "days": 天数或null}},
  "clarifications": [
    {{"question": "需要确认的问题", "keyword": "关键词", "options": ["候选1", "候选2"]}}
  ]
}}"""

    try:
        import anthropic
        client = anthropic.Anthropic(api_key=api_key)
        message = client.messages.create(
            model='claude-sonnet-4-6',
            max_tokens=2048,
            temperature=0.1,
            system='你是一个精准的销售报价解析器。只返回 JSON，不要额外文字。',
            messages=[{'role': 'user', 'content': prompt}]
        )
        response_text = message.content[0].text.strip()

        # 清理可能的 markdown 代码块包装
        if response_text.startswith('```'):
            response_text = response_text.split('\n', 1)[-1]
            if response_text.endswith('```'):
                response_text = response_text[:-3]
            response_text = response_text.strip()
            if response_text.startswith('json'):
                response_text = response_text[4:].strip()

        result = json.loads(response_text)
        return jsonify({'ok': True, **result})

    except ImportError:
        return jsonify({'ok': False, 'error': 'anthropic 库未安装，请执行 pip install anthropic'}), 503
    except json.JSONDecodeError as e:
        return jsonify({'ok': False, 'error': f'AI 返回格式解析失败: {str(e)}', 'raw': response_text[:500] if 'response_text' in dir() else ''}), 500
    except Exception as e:
        error_msg = str(e)
        if 'api_key' in error_msg.lower() or 'auth' in error_msg.lower():
            return jsonify({'ok': False, 'error': 'API Key 无效，请检查 ANTHROPIC_API_KEY 环境变量'}), 503
        return jsonify({'ok': False, 'error': f'AI 解析失败: {error_msg}'}), 500


# ==================== 审批 API ====================
@app.route('/api/approvals/submit', methods=['POST'])
@require_auth
def submit_approval():
    """提交审批"""
    data = request.json
    project_id = data.get('projectId', '')
    if not project_id:
        return jsonify({'ok': False, 'error': '缺少项目ID'}), 400

    conn = get_db()
    project = conn.execute("SELECT * FROM projects WHERE id=?", (project_id,)).fetchone()
    if not project:
        conn.close()
        return jsonify({'ok': False, 'error': '项目不存在'}), 404

    project = row_to_dict(project)

    # 检查是否满足审批条件
    profit_margin = json.loads(project.get('profit_margin', '{}'))
    profit_rate = profit_margin.get('profitRate', 100)
    products = json.loads(project.get('products', '[]'))
    settings = conn.execute("SELECT * FROM settings WHERE id=1").fetchone()
    threshold = dict(settings).get('profit_threshold', 20) if settings else 20

    needs_approval = False
    reasons = []

    if profit_rate < threshold:
        needs_approval = True
        reasons.append(f'毛利率 {profit_rate:.1f}% 低于阈值 {threshold}%')

    for p in products:
        standard_price = p.get('standardPrice', 0)
        adjusted_price = p.get('adjustedPrice', standard_price)
        approval_threshold = p.get('approvalThreshold', 85)
        if standard_price > 0 and adjusted_price < standard_price:
            discount_pct = round(adjusted_price / standard_price * 100, 1)
            if discount_pct < approval_threshold:
                needs_approval = True
                reasons.append(f'「{p.get("name","")}」折扣 {discount_pct}% 低于审批阈值 {approval_threshold}%')

    if not needs_approval:
        conn.close()
        return jsonify({'ok': False, 'error': '当前报价无需审批'}), 400

    # 检查是否已有待审批的记录
    existing = conn.execute(
        "SELECT id FROM approvals WHERE project_id=? AND status='pending'", (project_id,)
    ).fetchone()
    if existing:
        conn.close()
        return jsonify({'ok': False, 'error': '该项目已提交审批，请等待处理'}), 409

    # 创建审批记录
    aid = 'apr_' + uuid.uuid4().hex[:10]
    now = now_iso()
    snapshot = json.dumps({
        'products': products,
        'personnel': json.loads(project.get('personnel', '[]')),
        'travel': json.loads(project.get('travel', '{}')),
        'profitMargin': profit_margin,
        'baseQuote': project.get('base_quote', 0),
        'adjustedQuote': project.get('adjusted_quote', 0),
    })

    conn.execute('''
        INSERT INTO approvals (id, project_id, submitted_by, submitted_at, status, snapshot)
        VALUES (?,?,?,?,?,?)
    ''', (aid, project_id, request.current_user['id'], now, 'pending', snapshot))

    conn.execute("UPDATE projects SET approval_status='pending' WHERE id=?", (project_id,))
    conn.commit()
    conn.close()

    return jsonify({'ok': True, 'id': aid, 'reasons': reasons}), 201


@app.route('/api/approvals/pending', methods=['GET'])
@require_auth
@require_role('manager')
def list_pending():
    """待审批列表"""
    conn = get_db()
    rows = conn.execute('''
        SELECT a.*, p.name as project_name, p.customer_name, p.adjusted_quote,
               p.profit_margin, u.display_name as submitter_name
        FROM approvals a
        JOIN projects p ON a.project_id = p.id
        JOIN users u ON a.submitted_by = u.id
        WHERE a.status = 'pending'
        ORDER BY a.submitted_at DESC
    ''').fetchall()
    result = []
    for r in rows:
        d = row_to_dict(r)
        d['projectName'] = d.pop('project_name', '')
        d['customerName'] = d.pop('customer_name', '')
        d['adjustedQuote'] = d.pop('adjusted_quote', 0)
        d['profitMargin'] = json.loads(d.pop('profit_margin', '{}'))
        d['submitterName'] = d.pop('submitter_name', '')
        d['submittedAt'] = d.pop('submitted_at', '')
        d['submittedBy'] = d.pop('submitted_by', '')
        d['reviewedBy'] = d.pop('reviewed_by', '')
        d['reviewedAt'] = d.pop('reviewed_at', '')
        result.append(d)
    conn.close()
    return jsonify(result)


@app.route('/api/approvals/<aid>/approve', methods=['POST'])
@require_auth
@require_role('manager')
def approve_approval(aid):
    """审批通过"""
    conn = get_db()
    approval = conn.execute("SELECT * FROM approvals WHERE id=?", (aid,)).fetchone()
    if not approval:
        conn.close()
        return jsonify({'ok': False, 'error': '审批记录不存在'}), 404

    now = now_iso()
    reason = request.json.get('reason', '') if request.json else ''
    conn.execute('''
        UPDATE approvals SET status='approved', reviewed_by=?, reviewed_at=?, reason=?
        WHERE id=?
    ''', (request.current_user['id'], now, reason, aid))
    conn.execute("UPDATE projects SET approval_status='approved', status='已报价' WHERE id=?",
                 (approval['project_id'],))
    conn.commit()
    conn.close()
    return jsonify({'ok': True})


@app.route('/api/approvals/<aid>/reject', methods=['POST'])
@require_auth
@require_role('manager')
def reject_approval(aid):
    """驳回审批"""
    data = request.json
    reason = data.get('reason', '').strip()
    if not reason:
        return jsonify({'ok': False, 'error': '请填写驳回理由'}), 400

    conn = get_db()
    approval = conn.execute("SELECT * FROM approvals WHERE id=?", (aid,)).fetchone()
    if not approval:
        conn.close()
        return jsonify({'ok': False, 'error': '审批记录不存在'}), 404

    now = now_iso()
    conn.execute('''
        UPDATE approvals SET status='rejected', reviewed_by=?, reviewed_at=?, reason=?
        WHERE id=?
    ''', (request.current_user['id'], now, reason, aid))
    conn.execute("UPDATE projects SET approval_status='rejected' WHERE id=?",
                 (approval['project_id'],))
    conn.commit()
    conn.close()
    return jsonify({'ok': True})


@app.route('/api/approvals/history/<project_id>', methods=['GET'])
@require_auth
def approval_history(project_id):
    """某项目的审批历史"""
    conn = get_db()
    rows = conn.execute('''
        SELECT a.*, u.display_name as reviewer_name
        FROM approvals a
        LEFT JOIN users u ON a.reviewed_by = u.id
        WHERE a.project_id = ?
        ORDER BY a.submitted_at DESC
    ''', (project_id,)).fetchall()
    result = []
    for r in rows:
        d = row_to_dict(r)
        d['submittedAt'] = d.pop('submitted_at', '')
        d['submittedBy'] = d.pop('submitted_by', '')
        d['reviewedBy'] = d.pop('reviewed_by', '')
        d['reviewedAt'] = d.pop('reviewed_at', '')
        d['reviewerName'] = d.pop('reviewer_name', '')
        result.append(d)
    conn.close()
    return jsonify(result)


# ==================== 采购单价追踪 API ====================
def _check_api_key():
    """验证 API Key（财务模块推送用）"""
    return request.args.get('api_key', '') == API_KEY or request.headers.get('X-API-Key', '') == API_KEY


@app.route('/api/purchases', methods=['POST'])
def record_purchase():
    """记录采购单价（支持 API Key 或登录认证）"""
    if not _check_api_key():
        token = request.headers.get('Authorization', '').replace('Bearer ', '')
        user = verify_token(token)
        if not user or user['role'] != 'admin':
            return jsonify({'error': '未授权'}), 401

    data = request.json
    product_name = data.get('productName', '').strip()
    unit_price = data.get('unitPrice', 0)
    if not product_name or unit_price <= 0:
        return jsonify({'ok': False, 'error': '产品名称和单价不能为空'}), 400

    pid = 'pr_' + uuid.uuid4().hex[:10]
    now = now_iso()
    conn = get_db()
    conn.execute('''
        INSERT INTO purchase_records (id, product_id, product_name, unit_price, quantity, supplier, purchase_date, source, created_at)
        VALUES (?,?,?,?,?,?,?,?,?)
    ''', (pid, data.get('productId', ''), product_name, unit_price,
          data.get('quantity', 1), data.get('supplier', ''),
          data.get('purchaseDate', now[:10]), data.get('source', 'api'), now))
    conn.commit()
    conn.close()
    return jsonify({'ok': True, 'id': pid}), 201


@app.route('/api/purchases', methods=['GET'])
@require_auth
@require_role('admin')
def list_purchases():
    """采购记录列表"""
    conn = get_db()
    keyword = request.args.get('keyword', '')
    limit = int(request.args.get('limit', 50))
    if keyword:
        rows = conn.execute(
            "SELECT * FROM purchase_records WHERE product_name LIKE ? ORDER BY created_at DESC LIMIT ?",
            (f'%{keyword}%', limit)
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT * FROM purchase_records ORDER BY created_at DESC LIMIT ?", (limit,)
        ).fetchall()
    result = []
    for r in rows:
        d = row_to_dict(r)
        d['productId'] = d.pop('product_id', '')
        d['productName'] = d.pop('product_name', '')
        d['unitPrice'] = d.pop('unit_price', 0)
        d['purchaseDate'] = d.pop('purchase_date', '')
        d['createdAt'] = d.pop('created_at', '')
        result.append(d)
    conn.close()
    return jsonify(result)


@app.route('/api/purchases/suggestions', methods=['GET'])
@require_auth
@require_role('admin')
def purchase_suggestions():
    """价格更新建议：对比近3次采购均价 vs 当前产品标准报价"""
    conn = get_db()
    products = conn.execute("SELECT id, name, standard_price, cost_price FROM products").fetchall()
    suggestions = []

    for p in products:
        pid = p['id']
        pname = p['name']
        std_price = p['standard_price']
        cost_price = p['cost_price']

        # 近3次采购记录（按名称匹配）
        records = conn.execute(
            "SELECT unit_price, purchase_date FROM purchase_records WHERE product_name LIKE ? OR product_id=? ORDER BY purchase_date DESC LIMIT 3",
            (f'%{pname}%', pid)
        ).fetchall()

        if len(records) < 1:
            continue

        prices = [r['unit_price'] for r in records]
        avg_price = round(sum(prices) / len(prices), 2)

        # 均价与当前标准报价差异超过10%才建议
        if std_price > 0:
            diff_pct = round((avg_price - std_price) / std_price * 100, 1)
        else:
            diff_pct = 100

        if abs(diff_pct) >= 10:
            suggestions.append({
                'productId': pid,
                'productName': pname,
                'currentPrice': std_price,
                'currentCost': cost_price,
                'recentAvgPrice': avg_price,
                'recentCount': len(records),
                'recentPrices': prices,
                'diffPct': diff_pct,
                'lastPurchaseDate': records[0]['purchase_date'] if records else '',
            })

    conn.close()
    # 按差异绝对值排序
    suggestions.sort(key=lambda x: abs(x['diffPct']), reverse=True)
    return jsonify(suggestions)


@app.route('/api/purchases/apply', methods=['POST'])
@require_auth
@require_role('admin')
def apply_purchase_updates():
    """应用建议价格：更新产品标准报价"""
    data = request.json
    updates = data.get('updates', [])  # [{productId, newPrice, newCost?}]
    if not updates:
        return jsonify({'ok': False, 'error': '无更新数据'}), 400

    conn = get_db()
    now = now_iso()
    count = 0
    for u in updates:
        pid = u.get('productId', '')
        new_price = u.get('newPrice', 0)
        new_cost = u.get('newCost', 0)
        if pid and new_price > 0:
            if new_cost > 0:
                conn.execute(
                    "UPDATE products SET standard_price=?, cost_price=?, updated_at=? WHERE id=?",
                    (new_price, new_cost, now, pid))
            else:
                conn.execute(
                    "UPDATE products SET standard_price=?, updated_at=? WHERE id=?",
                    (new_price, now, pid))
            count += 1

    conn.commit()
    conn.close()
    return jsonify({'ok': True, 'updated': count})


# ==================== 静态页面 ====================
BASE_DIR = os.path.dirname(__file__)

@app.route('/admin', methods=['GET'])
@app.route('/admin.html', methods=['GET'])
def serve_admin():
    """管理端 — admin 专用"""
    return send_from_directory(BASE_DIR, 'admin.html')

@app.route('/', methods=['GET'])
@app.route('/index.html', methods=['GET'])
def serve_frontend():
    """销售端 — sales/manager 使用"""
    frontend_dir = os.path.join(BASE_DIR, '..', 'frontend')
    return send_from_directory(frontend_dir, 'index.html')


@app.route('/logo.svg', methods=['GET'])
def serve_logo_svg():
    return send_from_directory(BASE_DIR, 'logo.svg', mimetype='image/svg+xml')


@app.route('/logo.png', methods=['GET'])
def serve_logo_png():
    return send_from_directory(BASE_DIR, 'logo.png')


@app.route('/logo.ico', methods=['GET'])
def serve_logo_ico():
    return send_from_directory(BASE_DIR, 'logo.ico', mimetype='image/x-icon')


# ==================== 健康检查 ====================
@app.route('/api/health', methods=['GET'])
def health():
    return jsonify({'status': 'ok', 'service': '辛孚营销Agent API', 'version': '3.0'})


if __name__ == '__main__':
    print("🚀 辛孚营销Agent API 启动中...")
    print("📡 端口: 3001")
    print("🔗 地址: http://localhost:3001")
    print("💚 健康检查: http://localhost:3001/api/health")
    app.run(host='0.0.0.0', port=3001, debug=True, use_reloader=False)
