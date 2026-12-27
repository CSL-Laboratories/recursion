"""The composition boundary: plugins provide plain registry() values, never core imports."""
from collections.abc import Mapping

from .surface import Application


def compose(client, door, hosts, origins, *, plugins=()):
    required, panels = {}, []
    for plugin in plugins:
        if not isinstance(plugin, Mapping):
            raise ValueError("plugin must be a mapping")
        routes = plugin.get("required", {})
        if not isinstance(routes, Mapping):
            raise ValueError("required must be a mapping")
        for cls, subjects in routes.items():
            if type(cls) is not str or not cls:
                raise ValueError("invalid route class")
            if isinstance(subjects, (str, bytes)):
                raise ValueError("expected a collection of subjects")
            try:
                items = iter(subjects)
            except TypeError as exc:
                raise ValueError("expected an iterable of subjects") from exc
            target = required.setdefault(cls, [])
            for subject in items:
                if type(subject) is not str or not subject:
                    raise ValueError("invalid route subject")
                target.append(subject)
        plugin_panels = plugin.get("panels", ())
        if isinstance(plugin_panels, (str, bytes)):
            raise ValueError("expected a collection of panels")
        try:
            panels.extend(plugin_panels)
        except TypeError as exc:
            raise ValueError("expected an iterable of panels") from exc
    return Application(client, door, hosts, origins, required=required, panels=panels)
