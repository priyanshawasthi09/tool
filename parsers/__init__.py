"""
Scanner Output Parsers
"""
from .base import BaseParser
from .trivy import TrivyParser
from .openvas import OpenVASParser
from .nmap import NmapParser
from .nuclei import NucleiParser

__all__ = [
    'BaseParser',
    'TrivyParser',
    'OpenVASParser',
    'NmapParser',
    'NucleiParser',
]
