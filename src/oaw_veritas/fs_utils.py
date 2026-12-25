# -*- coding: utf-8 -*-
from __future__ import annotations

import os
import pathlib
import shutil


def safe_copy_file(src: pathlib.Path, dst: pathlib.Path) -> bool:
    if not src.is_file():
        return False
    dst.parent.mkdir(parents=True, exist_ok=True)
    try:
        if dst.exists() and os.path.samefile(src, dst):
            return False
    except OSError:
        pass
    try:
        if src.resolve() == dst.resolve():
            return False
        shutil.copy2(src, dst)
        return True
    except shutil.SameFileError:
        return False
