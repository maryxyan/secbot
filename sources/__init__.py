"""Source plugin registry for secbot."""

from .nvd import plugin as nvd_plugin
from .kev import plugin as kev_plugin
from .vendor import plugin as vendor_plugin
from .cveorg import plugin as cveorg_plugin

PLUGINS = (nvd_plugin, kev_plugin, vendor_plugin, cveorg_plugin)

