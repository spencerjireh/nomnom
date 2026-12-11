"""The code under test, as one namespace.

The suite runs against either form nomnom ships in:

- the package (default), where `nomnom` is a view over every submodule, so
  `monkeypatch.setattr(nomnom, "name", ...)` replaces `name` in each module
  that defines or imports it;
- the generated single file (`NOMNOM_TEST_TARGET=single`), loaded from the
  repo root as an ordinary module.
"""

from __future__ import annotations

import importlib
import importlib.util
import os
import pkgutil
import sys
from collections import ChainMap
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent


class _Namespace:
    """Attribute access across every module of the package."""

    __slots__ = ("_modules",)

    def __init__(self, modules):
        object.__setattr__(self, "_modules", modules)

    @property
    def __dict__(self):
        # pytest's monkeypatch reads the old value from here.
        return ChainMap(*[vars(m) for m in self._modules])

    def __getattr__(self, name):
        for mod in self._modules:
            if name in vars(mod):
                return vars(mod)[name]
        raise AttributeError(name)

    def __setattr__(self, name, value):
        owners = [m for m in self._modules if name in vars(m)]
        if not owners:
            raise AttributeError(name)
        for mod in owners:
            setattr(mod, name, value)

    def __delattr__(self, name):
        owners = [m for m in self._modules if name in vars(m)]
        if not owners:
            raise AttributeError(name)
        for mod in owners:
            delattr(mod, name)


def _load_package():
    import nomnom as pkg

    names = sorted(m.name for m in pkgutil.walk_packages(pkg.__path__, "nomnom."))
    modules = [importlib.import_module(n) for n in names if not n.endswith("__main__")]
    return _Namespace(modules)


def _load_single():
    spec = importlib.util.spec_from_file_location("nomnom_single", _ROOT / "nomnom.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules["nomnom_single"] = module
    spec.loader.exec_module(module)
    return module


TARGET = os.environ.get("NOMNOM_TEST_TARGET", "package")
nomnom = _load_single() if TARGET == "single" else _load_package()
