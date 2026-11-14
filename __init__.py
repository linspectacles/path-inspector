def create_applet(parent=None):
    from .path_inspector.applet import create_applet as _create
    return _create(parent)

__all__ = ["create_applet"]
