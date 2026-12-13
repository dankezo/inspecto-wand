# PyInstaller spec for InspectoWand.exe (bonus packaging path).
# The .bat launchers are the primary install route; this exe is for
# people who prefer a single double-click binary with no Python.
#
# One-file, windowed, gem icon embedded, version info attached.
# One-file justified: single download, double-click, done - the small
# unpack-on-start cost is fine for a tray-style companion. UPX off:
# packed binaries trip antivirus heuristics far more often.
# Build on Windows:  build-exe.bat   (or the GitHub Actions workflow)
import os

ROOT = os.path.abspath(SPECPATH)

a = Analysis(
    [os.path.join(ROOT, "inspecto_wand.py")],
    pathex=[ROOT],
    binaries=[],
    datas=[
        (os.path.join(ROOT, "assets", "wand-gem.ico"), "assets"),
        (os.path.join(ROOT, "assets", "wand-gem-64.png"), "assets"),
    ],
    hiddenimports=["certifi", "inspecto_setup", "wand_install",
                   "inspecto_companion"],
    hookspath=[],
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="InspectoWand",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    runtime_tmpdir=None,
    console=False,  # windowed: no console window behind the GUI
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=os.path.join(ROOT, "assets", "wand-gem.ico"),
    version=os.path.join(ROOT, "version_info.txt"),
)
