# requirements_check.py
import subprocess
import sys
import importlib

# Map pip package name → importable module name
_PACKAGES = {
    "scikit-learn": "sklearn",
    "numpy":        "numpy",
    "colorama":     "colorama",
    "plyer":        "plyer",
    "pyyaml":       "yaml",
    "requests":     "requests",
    "geoip2":       "geoip2",
    "PyQt6":        "PyQt6",
    "pyqtgraph":    "pyqtgraph",
}

# Windows-only packages
_WIN_PACKAGES = {
    "python-evtx":  "Evtx",
    "pywin32":      "win32evtlog",
}


def install_package(package: str):
    print(f"[INFO] Installing: {package} …")
    subprocess.check_call([sys.executable, "-m", "pip", "install", package, "--quiet"])
    print(f"[OK]   {package} installed.")


def check_requirements():
    """
    Check (and optionally install) all required packages.
    """
    packages = _PACKAGES.copy()
    if sys.platform == "win32":
        packages.update(_WIN_PACKAGES)

    missing = []
    for pip_name, import_name in packages.items():
        try:
            importlib.import_module(import_name)
        except ImportError:
            missing.append(pip_name)

    if missing:
        print(f"[INFO] Missing packages: {', '.join(missing)}")
        for pkg in missing:
            try:
                install_package(pkg)
            except subprocess.CalledProcessError as e:
                print(f"[ERROR] Failed to install {pkg}: {e}")
                sys.exit(1)
    else:
        print("[OK] All requirements satisfied.")


if __name__ == "__main__":
    print(f"[INFO] Checking required Python packages for {sys.platform}…")
    check_requirements()
