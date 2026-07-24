"""
PythonAnywhere WSGI 入口文件
部署后在 Web 面板中配置此文件路径
"""
import sys
import os

# 切换到项目目录
project_dir = os.path.dirname(os.path.abspath(__file__))
os.chdir(project_dir)
if project_dir not in sys.path:
    sys.path.insert(0, project_dir)

# 初始化数据库
from database import init_db
init_db()

# 导入 Flask 应用（变量名必须是 application）
from main import app as application
