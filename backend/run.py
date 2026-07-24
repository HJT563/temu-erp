"""Temu ERP 启动脚本"""
import sys
import traceback

try:
    from main import app
    from waitress import serve
    print("[启动] 正在启动服务器（生产模式）...")
    # 使用 waitress 作为生产级 WSGI 服务器，在 Windows 上稳定可靠
    serve(app, host="0.0.0.0", port=8001)
except ImportError:
    try:
        print("[启动] 正在启动服务器（开发模式）...")
        app.run(host="0.0.0.0", port=8001, debug=False)
    except Exception as e:
        print(f"[错误] 启动失败: {e}")
        traceback.print_exc()
        input("按任意键退出...")
        sys.exit(1)
except Exception as e:
    print(f"[错误] 启动失败: {e}")
    traceback.print_exc()
    input("按任意键退出...")
    sys.exit(1)
