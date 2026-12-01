# -*- mode: python ; coding: utf-8 -*-
# PyInstaller spec for a single-file APTGuard.exe.
# Build: pyinstaller --clean --noconfirm APTGuard.spec

block_cipher = None

a = Analysis(
    ['main.py'],
    pathex=[],
    binaries=[],
    datas=[
        ('aptguard/web/*', 'aptguard/web'),
        ('config.example.json', '.'),
        ('iocs.example.json', '.'),
    ],
    hiddenimports=[
        'scapy.layers.inet', 'scapy.layers.inet6', 'scapy.layers.dns',
        'flask', 'winreg',
        # imported inside functions (aitools.procs, execute); named so the EXE always has it
        'psutil',
        # read by aptguard.aitools (Continue's YAML configs, ATR rules); named here so the build
        # does not depend on PyInstaller seeing the function-level import
        'yaml',
    ],
    hookspath=[],
    runtime_hooks=[],
    excludes=['tkinter', 'matplotlib', 'numpy.testing'],
    cipher=block_cipher,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name='APTGuard',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    runtime_tmpdir=None,
    console=True,
)
