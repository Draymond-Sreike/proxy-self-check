# 顾客双击「代理自检.exe」（官方 pythonw.exe 改名）时没有参数：这里用同一个 exe 带上 main.py 重新启动一次，自己马上退出。
# 不在这里直接跑 main.py：Python 还没启动完，后台线程会出怪问题。带参数运行时不干预。
import sys, os
if sys.argv == ['']:
    import subprocess
    main = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'main.py')
    subprocess.Popen([sys.executable, main], cwd=os.path.dirname(main), creationflags=0x08000000)
    os._exit(0)
