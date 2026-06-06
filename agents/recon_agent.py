"""
Agente de Reconocimiento para Bug Bounty.
Combina herramientas de recon pasivo y activo.
"""

import asyncio
import httpx
from typing import Any, Dict, List, Optional
from dataclasses import dataclass, field
from loguru import logger

import sys
import os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tools import SubfinderTool, HttpxTool


@dataclass
class ReconResult:
    """Resultado del reconocimiento"""
    domain: str
    subdomains: List[str] = field(default_factory=list)
    alive_hosts: List[str] = field(default_factory=list)
    historical_urls: List[str] = field(default_factory=list)
    js_files: List[str] = field(default_factory=list)
    shodan_data: Dict[str, Any] = field(default_factory=dict)
    metadata: Dict[str, Any] = field(default_factory=dict)


class ReconAgent:
    """
    Agente de reconocimiento pasivo + activo para bug bounty.
    Respeta el scope del programa.
    """
    
    def __init__(
        self,
        use_wsl: bool = True,
        wsl_distro: str = "Ubuntu",
        shodan_api_key: Optional[str] = None
    ):
        self.logger = logger.bind(agent="recon")
        self.use_wsl = use_wsl
        self.wsl_distro = wsl_distro
        self.shodan_api_key = shodan_api_key
        
        # Inicializar herramientas
        self.subfinder = SubfinderTool(use_wsl, wsl_distro)
        self.httpx = HttpxTool(use_wsl, wsl_distro)
    
    async def run(
        self,
        domain: str,
        scope: Optional[List[str]] = None
    ) -> ReconResult:
        """
        Ejecuta reconocimiento completo.
        
        Args:
            domain: Dominio principal
            scope: Lista de patrones de scope (ej: *.example.com, api.example.com)
        """
        self.logger.info(f"Iniciando reconocimiento: {domain}")
        
        result = ReconResult(domain=domain)
        
        # Ejecutar en paralelo para ahorrar tiempo
        tasks = [
            self._subfinder_enum(domain),
            self._wayback_urls(domain),
            self._find_js_files_passive(domain),
        ]
        
        if self.shodan_api_key:
            tasks.append(self._check_shodan(domain))
        
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        # Procesar resultados
        subdomains_result = results[0] if not isinstance(results[0], Exception) else []
        wayback_result = results[1] if not isinstance(results[1], Exception) else []
        js_result = results[2] if not isinstance(results[2], Exception) else []
        shodan_result = results[3] if len(results) > 3 and not isinstance(results[3], Exception) else {}
        
        result.subdomains = subdomains_result
        result.historical_urls = wayback_result
        result.js_files = js_result
        result.shodan_data = shodan_result
        
        # Probar qué subdominios están vivos
        if result.subdomains:
            alive_result = await self._probe_hosts(result.subdomains)
            result.alive_hosts = alive_result
        
        # Filtrar por scope si se proporciona
        if scope:
            result.subdomains = self._filter_scope(result.subdomains, scope)
            result.alive_hosts = self._filter_scope(result.alive_hosts, scope)
            result.js_files = self._filter_scope(result.js_files, scope)
        
        result.metadata = {
            "total_subdomains": len(subdomains_result),
            "alive_hosts": len(result.alive_hosts),
            "historical_urls": len(result.historical_urls),
            "js_files_found": len(result.js_files),
            "out_of_scope": len(subdomains_result) - len(result.subdomains) if scope else 0
        }
        
        self.logger.info(
            f"Recon completado: {result.metadata['alive_hosts']} hosts vivos, "
            f"{result.metadata['js_files_found']} archivos JS"
        )
        
        return result
    
    async def _subfinder_enum(self, domain: str) -> List[str]:
        """Enumeración de subdominios con subfinder"""
        try:
            result = await self.subfinder.run(domain)
            if result.success:
                return result.metadata.get("subdomains", [])
        except Exception as e:
            self.logger.error(f"Error en subfinder: {e}")
        return []
    
    async def _wayback_urls(self, domain: str) -> List[str]:
        """
        URLs históricas de Wayback Machine.
        Endpoints que ya no están en la UI actual.
        """
        try:
            url = (
                f"http://web.archive.org/cdx/search/cdx?"
                f"url=*.{domain}/*&output=text&fl=original&collapse=urlkey"
            )
            
            async with httpx.AsyncClient(timeout=60) as client:
                r = await client.get(url)
                if r.status_code == 200:
                    urls = list(set(r.text.strip().split("\n")))
                    # Filtrar solo URLs con potencial interés
                    interesting = self._filter_interesting_urls(urls)
                    return interesting[:500]  # Limitar
        except Exception as e:
            self.logger.error(f"Error Wayback: {e}")
        return []
    
    async def _find_js_files_passive(self, domain: str) -> List[str]:
        """Busca archivos JS desde wayback y fuentes pasivas"""
        try:
            # Obtener URLs históricas y filtrar por .js
            url = (
                f"http://web.archive.org/cdx/search/cdx?"
                f"url=*.{domain}/*.js&output=text&fl=original&collapse=urlkey"
            )
            
            async with httpx.AsyncClient(timeout=60) as client:
                r = await client.get(url)
                if r.status_code == 200:
                    js_files = [
                        u.strip() for u in r.text.strip().split("\n")
                        if u.strip().endswith('.js')
                    ]
                    return list(set(js_files))[:100]
        except Exception as e:
            self.logger.error(f"Error buscando JS: {e}")
        return []
    
    async def _check_shodan(self, domain: str) -> Dict[str, Any]:
        """Consulta Shodan API para información del host"""
        if not self.shodan_api_key:
            return {}
        
        try:
            async with httpx.AsyncClient(timeout=30) as client:
                r = await client.get(
                    f"https://api.shodan.io/dns/domain/{domain}?key={self.shodan_api_key}"
                )
                if r.status_code == 200:
                    return r.json()
        except Exception as e:
            self.logger.error(f"Error Shodan: {e}")
        return {}
    
    async def _probe_hosts(self, hosts: List[str]) -> List[str]:
        """Verifica qué hosts están vivos con httpx"""
        if not hosts:
            return []
        
        try:
            result = await self.httpx.run(
                hosts[:200],  # Limitar para no saturar
                follow_redirects=True,
                status_code=True,
                title=True,
                tech_detect=True
            )
            
            if result.success:
                return result.metadata.get("hosts", [])
        except Exception as e:
            self.logger.error(f"Error httpx: {e}")
        return []
    
    def _filter_scope(self, items: List[str], scope_patterns: List[str]) -> List[str]:
        """Filtra items según patrones de scope"""
        filtered = []
        for item in items:
            for pattern in scope_patterns:
                # Soportar wildcards simples
                if pattern.startswith("*."):
                    suffix = pattern[2:]
                    if item.endswith(suffix) or suffix in item:
                        filtered.append(item)
                        break
                elif pattern in item:
                    filtered.append(item)
                    break
        return filtered
    
    def _filter_interesting_urls(self, urls: List[str]) -> List[str]:
        """Filtra URLs con potencial interés para bug bounty"""
        interesting_patterns = [
            'api', 'admin', 'internal', 'dev', 'test', 'staging',
            'v1', 'v2', 'graphql', 'rest', 'ws', 'websocket',
            'config', 'env', 'backup', 'dump', 'sql', 'db',
            '.git', '.env', 'swagger', 'openapi', 'actuator',
            'debug', 'trace', 'health', 'metrics', 'prometheus'
        ]
        
        filtered = []
        for url in urls:
            url_lower = url.lower()
            if any(pattern in url_lower for pattern in interesting_patterns):
                filtered.append(url)
        
        return filtered
