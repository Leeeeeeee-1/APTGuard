# -*- coding: utf-8 -*-
"""Plain-language explanations for non-technical users (per persistence item)."""

TEMPLATES = {
    "run_key": {
        "what": "这是一个开机自启动设置。",
        "why": "电脑每次开机时会自动运行它指向的程序。",
        "ignore": "如果是恶意程序，它会一直反复启动，很难清干净。",
        "wrong_delete": "删错会导致某个正常软件开机不再自动运行，手动打开即可，一般不影响系统。",
        "self_check": "看它指向的程序路径，正规软件通常在 Program Files，可疑的常在临时或下载目录。",
    },
    "scheduled_task": {
        "what": "这是一个定时任务。",
        "why": "它会在固定时间或条件下自动运行命令。",
        "ignore": "恶意定时任务可以定期重新激活后门。",
        "wrong_delete": "删错会让某个正常的计划(如更新、备份)不再执行。",
        "self_check": "看它运行的命令是否是加密/编码脚本,正常任务一般是明确的程序路径。",
    },
    "service": {
        "what": "这是一个系统服务。",
        "why": "服务在后台持续运行，权限通常较高。",
        "ignore": "恶意服务可长期驻留并随系统启动。",
        "wrong_delete": "停错正常服务可能导致相关功能异常，可先停用观察。",
        "self_check": "看服务对应的 DLL/程序路径是否在系统目录。",
    },
    "wmi": {
        "what": "这是一个 WMI 事件订阅。",
        "why": "它能在特定事件发生时自动执行代码，非常隐蔽。",
        "ignore": "常被高级攻击用于长期潜伏。",
        "wrong_delete": "正常软件很少用它,删除风险通常较低。",
        "self_check": "普通用户几乎用不到,出现即应重点核查。",
    },
    "ifeo": {
        "what": "这是一个映像劫持设置。",
        "why": "它能让你打开 A 程序时实际运行 B 程序。",
        "ignore": "常被用来劫持辅助功能或常用程序执行后门。",
        "wrong_delete": "删除调试器设置通常是安全的。",
        "self_check": "正常情况下这里几乎不该有 Debugger 值。",
    },
    "appinit": {
        "what": "这是 AppInit_DLLs 设置。",
        "why": "里面列出的 DLL 会被加载进每个使用 user32.dll 的程序(几乎所有带界面的程序)。",
        "ignore": "恶意 DLL 会跟着每个程序启动,能窃取输入、篡改界面或接管进程。",
        "wrong_delete": "正常系统上它是空的;个别旧的安全/输入法软件会用它,清空后它们的部分功能可能失效。",
        "self_check": "看 DLL 路径是否在 Windows 系统目录或可信软件的安装目录,以及是否有数字签名。",
    },
    "active_setup": {
        "what": "这是一个 Active Setup 组件的 StubPath 命令。",
        "why": "它会在每个用户第一次登录时自动执行一次,常用于装软件,也被拿来做隐蔽的持久化。",
        "ignore": "每新建一个用户配置,恶意命令都会再跑一遍。",
        "wrong_delete": "删掉正常组件的 StubPath 会让某个软件对新用户少做一次初始化,通常可以重新安装修复。",
        "self_check": "看命令指向的程序在不在 Program Files 或 System32;出现临时目录、脚本宿主、网址都要警惕。",
    },
    "boot_execute": {
        "what": "这是会话管理器的开机执行列表(BootExecute 等)。",
        "why": "里面的程序在 Windows 还没完全启动时就运行,权限很高,默认只有磁盘检查 autocheck autochk *。",
        "ignore": "开机早期运行的恶意程序很难被一般杀毒软件发现。",
        "wrong_delete": "改错可能让系统开机自检失败或无法启动,请只恢复为默认值,不要随意删。",
        "self_check": "与默认值 autocheck autochk * 对比,多出来的每一项都要查来源。",
    },
    "appcert": {
        "what": "这是 AppCertDLLs 设置。",
        "why": "里面的 DLL 会被加载进每个调用 CreateProcess 的程序,在干净的系统上这个键根本不存在。",
        "ignore": "每启动一个新进程,恶意 DLL 都会跟进去。",
        "wrong_delete": "正常情况下无人使用,删除风险很低。",
        "self_check": "确认键里的 DLL 路径和签名;不认识的就当可疑。",
    },
    "winlogon": {
        "what": "这是 Winlogon 登录设置(Shell、Userinit、Taskman)被改了。",
        "why": "它们决定用户登录时系统运行哪些程序。",
        "ignore": "每次登录恶意程序都会被拉起来,而且常带着登录用户的权限。",
        "wrong_delete": "还原为默认值(explorer.exe 和 userinit.exe)是安全的;随意清空会导致无法登录桌面。",
        "self_check": "Shell 应只有 explorer.exe,Userinit 应只有 userinit.exe,Taskman 通常不存在。",
    },
    "startup_folder": {
        "what": "这是启动文件夹里的一项。",
        "why": "放在里面的程序或快捷方式会在用户登录时自动运行。",
        "ignore": "恶意程序会在每次登录时重新启动。",
        "wrong_delete": "移走正常的快捷方式只会让对应软件不再自动启动,手动打开即可。",
        "self_check": "快捷方式要看它指向哪里;可执行文件和脚本直接核对来源和哈希。",
    },
    "lsa": {
        "what": "这是 LSA 里的一个非默认安全包。",
        "why": "LSA 管登录和凭据,里面的包会接触明文口令或哈希。",
        "ignore": "恶意的包可以在每次登录时窃取凭据。",
        "wrong_delete": "删错系统自带的包会导致无法登录,所以本工具不自动改,需要手动并先备份。",
        "self_check": "与系统默认包(kerberos、msv1_0、schannel、wdigest、tspkg、pku2u 等)对比,多出来的才是疑点。",
    },
}


def explain(kind):
    return TEMPLATES.get(kind, {
        "what": "这是一个可疑的持久化项。",
        "why": "它可能让恶意程序在系统中长期存在。",
        "ignore": "不处理可能导致反复感染。",
        "wrong_delete": "处置前请确认它不是正常软件使用的。",
        "self_check": "核对它指向的程序路径与来源。",
    })
